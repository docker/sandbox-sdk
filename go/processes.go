package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/docker/sandbox-sdk/go/internal/wire"
)

// ProcessStatus is the lifecycle status of a process.
type ProcessStatus string

const (
	ProcessStatusRunning ProcessStatus = "running"
	ProcessStatusExited  ProcessStatus = "exited"
)

// ProcessTerminalSize is the size of a pseudo-terminal in character cells.
type ProcessTerminalSize struct{ Rows, Cols int }

// Cmd is a command to run in a sandbox, shaped after os/exec.Cmd.
// Env entries have the form "KEY=value" (last value wins on duplicates).
// Stdin, Stdout, and Stderr are used by Run (Stdin also by Output/CombinedOutput, Stderr by Output);
// Console attaches a terminal on Start/Run and is mutually exclusive with Stdin, Stdout, and Stderr.
type Cmd struct {
	Args    []string
	Env     []string
	Dir     string
	User    string
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	Console Console

	sandbox       *Sandbox
	err           error
	needsTerminal bool
}

// Command returns a Cmd to run name with args in the sandbox.
func (s *Sandbox) Command(name string, args ...string) *Cmd {
	return &Cmd{sandbox: s, Args: append([]string{name}, args...)}
}

// String returns the command and its arguments joined by spaces.
func (c *Cmd) String() string {
	return strings.Join(c.Args, " ")
}

func (c *Cmd) check(method string) error {
	switch {
	case c.sandbox == nil:
		return fmt.Errorf("sandbox: %s on a Cmd without a sandbox: make it with Command on a non-nil *Sandbox", method)
	case c.err != nil:
		return fmt.Errorf("sandbox: %s: %w", method, c.err)
	case len(c.Args) == 0 || c.Args[0] == "":
		return fmt.Errorf("sandbox: %s needs a command name", method)
	case c.Console != nil && c.Stdin != nil:
		return refuseCmd(method, "Stdin is set beside Console")
	case c.Console != nil && c.Stdout != nil:
		return refuseCmd(method, "Stdout is set beside Console")
	case c.Console != nil && c.Stderr != nil:
		return refuseCmd(method, "Stderr is set beside Console")
	case c.Console != nil && !reflect.ValueOf(c.Console).Comparable():
		return refuseCmd(method, fmt.Sprintf("Console %T is not comparable, as Process.AttachConsole requires", c.Console))
	}
	if _, err := parseEnv(c.Env); err != nil {
		return refuseCmd(method, err.Error())
	}
	return nil
}

func parseEnv(entries []string) (map[string]string, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	env := make(map[string]string, len(entries))
	for _, entry := range entries {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || key == "" {
			return nil, fmt.Errorf("invalid Env entry %q: expected KEY=value", entry)
		}
		env[key] = value
	}
	return env, nil
}

// refuseCmd is the error of a call that the fields of its Cmd do not fit, returned before any request; it matches ErrInvalidArgument.
func refuseCmd(method, reason string) error {
	return fmt.Errorf("%w: %s: %s", ErrInvalidArgument, method, reason)
}

// ProcessOption is accepted by Cmd.Start, Cmd.Run, Cmd.Output and Cmd.CombinedOutput; a CallOption is also a ProcessOption.
type ProcessOption interface{ applyStart(*startOptions) }

type startOptions struct {
	calls []CallOption
	label string
	tag   string
	pty   *ProcessTerminalSize

	console       Console
	consolePassed bool
}

func collectStartOptions(opts []ProcessOption) startOptions {
	var collected startOptions
	for _, opt := range opts {
		opt.applyStart(&collected)
	}
	return collected
}

type startOption func(*startOptions)

func (f startOption) applyStart(o *startOptions) { f(o) }

func (o CallOption) applyStart(s *startOptions) { s.calls = append(s.calls, o) }

// WithProcessLabel sets the label of a started process.
func WithProcessLabel(label string) ProcessOption {
	return startOption(func(o *startOptions) { o.label = label })
}

// WithProcessTag sets the tag of a started process for filtering with ListProcessesOptions.Tag.
func WithProcessTag(tag string) ProcessOption {
	return startOption(func(o *startOptions) { o.tag = tag })
}

// WithProcessPTY allocates a pseudo-terminal of the given initial size for the process.
func WithProcessPTY(size ProcessTerminalSize) ProcessOption {
	return startOption(func(o *startOptions) { o.pty = &size })
}

// WithProcessConsole sets Cmd.Console to console, so Start and Run allocate a pseudo-terminal sized from it and attach it.
func WithProcessConsole(console Console) ProcessOption {
	return startOption(func(o *startOptions) { o.console, o.consolePassed = console, true })
}

func (c *Cmd) setConsoleFrom(opts []ProcessOption) {
	if collected := collectStartOptions(opts); collected.consolePassed {
		c.Console = collected.console
	}
}

func nilIfBlank(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

const largeAnswerLimit = 16 << 20

// ProcessInfo is a snapshot of a process.
type ProcessInfo struct {
	ID        string
	SandboxID string
	PID       int
	Status    ProcessStatus
	ExitCode  *int
	Label     string
	Tag       string
	CreatedAt time.Time
	ETag      string
	// LastStreamSequence is the stream sequence of the last output chunk; 0 before any output.
	LastStreamSequence uint64
	// ReceiptKind is the API's receipt kind for the process.
	ReceiptKind string
}

type processState struct {
	info               ProcessInfo
	lastStreamSequence string
}

// Process is a handle to a sandbox process; safe for concurrent use.
type Process struct {
	sandbox *Sandbox
	id      string
	state   atomic.Pointer[processState]
	console *consoleBinding
}

func (p *Process) ID() string { return p.id }

func (p *Process) Status() ProcessStatus { return p.current().info.Status }

func (p *Process) current() processState {
	if state := p.state.Load(); state != nil {
		return *state
	}
	return processState{}
}

func (p *Process) Info() ProcessInfo {
	info := p.current().info
	if info.ExitCode != nil {
		code := *info.ExitCode
		info.ExitCode = &code
	}
	return info
}

func (p *Process) String() string {
	if p.state.Load() == nil {
		return ""
	}
	return fmt.Sprintf("%s (%s)", p.id, p.Status())
}

type wireProcess struct {
	id, sandboxID       string
	label, status, etag string
	lastStreamSequence  string
	tag, receiptKind    *string
	pid, exitCode       *int32
	createdAt           *time.Time
}

func processStateOf(w wireProcess) (*processState, error) {
	lastStreamSequence, err := strconv.ParseUint(w.lastStreamSequence, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("sandbox: decode answer: %w", err)
	}
	info := ProcessInfo{
		ID: w.id, SandboxID: w.sandboxID, Status: ProcessStatus(w.status), Label: w.label, Tag: valueOf(w.tag),
		CreatedAt: valueOf(w.createdAt), ETag: w.etag, PID: int(valueOf(w.pid)),
		LastStreamSequence: lastStreamSequence, ReceiptKind: valueOf(w.receiptKind),
	}
	if w.exitCode != nil {
		code := int(*w.exitCode)
		info.ExitCode = &code
	}
	return &processState{info: info, lastStreamSequence: w.lastStreamSequence}, nil
}

func (s *Sandbox) newProcess(state *processState) *Process {
	p := &Process{sandbox: s, id: state.info.ID}
	p.state.Store(state)
	return p
}

func decodeProcessState(resp *response, sandboxID string) (*processState, error) {
	var p wire.Process
	if err := resp.decode(&p); err != nil {
		return nil, err
	}
	etag := valueOf(p.Etag)
	if etag == "" {
		etag = strings.Trim(resp.header.Get("ETag"), `"`)
	}
	return processStateOf(wireProcess{
		id: p.Id, sandboxID: sandboxID, label: p.Label, status: string(p.Status), etag: etag, tag: p.Tag, receiptKind: p.ReceiptKind,
		pid: p.Pid, exitCode: p.ExitCode, createdAt: p.CreatedAt, lastStreamSequence: p.LastStreamSequence,
	})
}

func processPath(sandboxID, processID string) string {
	return sandboxPath(sandboxID) + "/processes/" + url.PathEscape(processID)
}

// Start starts the command and returns a handle to the running process.
// With a PTY (WithProcessPTY, WithProcessConsole or Console), TERM defaults to xterm-256color unless set in Env.
// With Console set, Start binds the console under ctx and Process.Wait waits for it to be restored.
func (c *Cmd) Start(ctx context.Context, opts ...ProcessOption) (*Process, error) {
	c.setConsoleFrom(opts)
	if err := c.check("Cmd.Start"); err != nil {
		return nil, err
	}
	if c.Console != nil {
		if err := c.sandbox.client.features.require(ctx, "process.interact"); err != nil {
			return nil, err
		}
	}
	process := startOptions{pty: c.consoleSize()}
	for _, opt := range opts {
		opt.applyStart(&process)
	}
	if c.needsTerminal && process.pty == nil {
		return nil, errNeedsTerminal("Cmd.Start")
	}
	call, err := resolve(process.calls)
	if err != nil {
		return nil, err
	}
	env, err := c.wireEnv(process.pty != nil)
	if err != nil {
		return nil, refuseCmd("Cmd.Start", err.Error())
	}
	start := wire.ProcessStartRequest{
		Cmd: c.Args, Env: env, User: nilIfBlank(c.User), WorkingDir: nilIfBlank(c.Dir),
		Label: nilIfBlank(process.label), Tag: nilIfBlank(process.tag),
	}
	if process.pty != nil {
		start.Pty = &wire.ProcessPty{InitialSize: &wire.ProcessTerminalSize{Rows: int64(process.pty.Rows), Cols: int64(process.pty.Cols)}}
	}
	body, err := json.Marshal(start)
	if err != nil {
		return nil, fmt.Errorf("sandbox: encode process start request: %w", err)
	}
	resp, err := c.sandbox.action(ctx, "process.start", request{
		method: http.MethodPost, path: sandboxPath(c.sandbox.ID()) + "/processes", body: body, idempotencyKey: call.idempotencyKey,
	})
	if err != nil {
		return nil, err
	}
	state, err := decodeProcessState(resp, c.sandbox.ID())
	if err != nil {
		return nil, err
	}
	started := c.sandbox.newProcess(state)
	if c.Console != nil {
		started.bindConsole(ctx, c.Console)
	}
	return started, nil
}

const defaultTerminalType = "xterm-256color"

func (c *Cmd) wireEnv(onPTY bool) (*map[string]string, error) {
	env, err := parseEnv(c.Env)
	if err != nil {
		return nil, err
	}
	if _, set := env["TERM"]; onPTY && !set {
		if env == nil {
			env = make(map[string]string, 1)
		}
		env["TERM"] = defaultTerminalType
	}
	return nilIfNoEntries(env), nil
}

func (c *Cmd) consoleSize() *ProcessTerminalSize {
	if c.Console == nil {
		return nil
	}
	return new(c.Console.Size())
}

// Process reads a process of the sandbox by id.
func (s *Sandbox) Process(ctx context.Context, id string) (*Process, error) {
	resp, err := s.action(ctx, "process.get", request{method: http.MethodGet, path: processPath(s.ID(), id)})
	if err != nil {
		return nil, err
	}
	state, err := decodeProcessState(resp, s.ID())
	if err != nil {
		return nil, err
	}
	return s.newProcess(state), nil
}

// Refresh reloads the process state from the API.
func (p *Process) Refresh(ctx context.Context) error {
	resp, err := p.sandbox.action(ctx, "process.get", request{method: http.MethodGet, path: processPath(p.sandbox.ID(), p.id)})
	if err != nil {
		return err
	}
	state, err := decodeProcessState(resp, p.sandbox.ID())
	if err != nil {
		return err
	}
	p.replaceState(state)
	return nil
}

// replaceState stores next unless the handle holds an exited state and next is not exited: exited is terminal, so a read that overlapped the exit cannot undo it.
func (p *Process) replaceState(next *processState) {
	for {
		current := p.state.Load()
		if current != nil && current.info.Status == ProcessStatusExited && next.info.Status != ProcessStatusExited {
			return
		}
		if p.state.CompareAndSwap(current, next) {
			return
		}
	}
}

// ProcessOrder orders a process list.
type ProcessOrder string

const (
	ProcessOrderCreatedAtAsc  ProcessOrder = "created_at asc"
	ProcessOrderCreatedAtDesc ProcessOrder = "created_at desc"
)

// ListProcessesOptions filters and orders Processes / ProcessesPage.
type ListProcessesOptions struct {
	Tag     string
	Status  ProcessStatus
	OrderBy ProcessOrder
	Limit   int
}

func (o ListProcessesOptions) query(pageCursor string) (url.Values, error) {
	for _, value := range []string{o.Tag, string(o.Status)} {
		if strings.Contains(value, ",") {
			return nil, fmt.Errorf("sandbox: filter value %q contains a comma", value)
		}
	}
	query := url.Values{}
	var terms []string
	if o.Tag != "" {
		terms = append(terms, "tag="+o.Tag)
	}
	if o.Status != "" {
		terms = append(terms, "status="+string(o.Status))
	}
	if len(terms) > 0 {
		query.Set("filter", strings.Join(terms, ","))
	}
	if o.OrderBy != "" {
		query.Set("order_by", string(o.OrderBy))
	}
	if o.Limit > 0 {
		query.Set("limit", strconv.Itoa(o.Limit))
	}
	if pageCursor != "" {
		query.Set("page_cursor", pageCursor)
	}
	return query, nil
}

// ProcessesPage returns one page of processes (empty pageCursor starts at the first page).
func (s *Sandbox) ProcessesPage(ctx context.Context, opts ListProcessesOptions, pageCursor string) (Page[*Process], error) {
	query, err := opts.query(pageCursor)
	if err != nil {
		return Page[*Process]{}, err
	}
	resp, err := s.action(ctx, "process.list", request{method: http.MethodGet, path: sandboxPath(s.ID()) + "/processes", query: query})
	if err != nil {
		return Page[*Process]{}, err
	}
	var list wire.ProcessList
	if err := resp.decode(&list); err != nil {
		return Page[*Process]{}, err
	}
	page := Page[*Process]{NextPageCursor: valueOf(list.NextPageCursor), TotalCount: list.TotalCount}
	for _, item := range list.Processes {
		state, err := processStateOf(wireProcess{
			id: item.Id, sandboxID: s.ID(), label: item.Label, status: string(item.Status), etag: valueOf(item.Etag), tag: item.Tag, receiptKind: item.ReceiptKind,
			pid: item.Pid, exitCode: item.ExitCode, createdAt: item.CreatedAt, lastStreamSequence: item.LastStreamSequence,
		})
		if err != nil {
			return Page[*Process]{}, err
		}
		page.Items = append(page.Items, s.newProcess(state))
	}
	return page, nil
}

// Processes lazily iterates over matching processes of the sandbox.
func (s *Sandbox) Processes(ctx context.Context, opts ListProcessesOptions) iter.Seq2[*Process, error] {
	return pages(ctx, func(ctx context.Context, pageCursor string) (Page[*Process], error) {
		return s.ProcessesPage(ctx, opts, pageCursor)
	})
}

// ProcessExit is the exit status of a process.
type ProcessExit struct {
	ExitCode int
	Reason   string
}

// Wait polls until the process exits (and any bound console is restored) and returns its ProcessExit.
func (p *Process) Wait(ctx context.Context) (ProcessExit, error) {
	if err := p.console.wait(ctx); err != nil {
		return ProcessExit{}, err
	}
	features := p.sandbox.client.features
	if err := features.require(ctx, "process.get_output"); err != nil {
		return ProcessExit{}, err
	}
	current := p.state.Load()
	if current.info.Status == ProcessStatusExited {
		return p.exitFromOutput(ctx, current.lastStreamSequence)
	}
	if err := features.require(ctx, "process.get"); err != nil {
		return ProcessExit{}, err
	}
	tr := p.sandbox.client.tr
	etag := current.info.ETag
	for {
		if err := sleep(ctx, 0); err != nil {
			return ProcessExit{}, err
		}
		resp, err := tr.do(ctx, request{method: http.MethodGet, path: processPath(p.sandbox.ID(), p.id), ifNoneMatch: quoted(etag)})
		if err != nil {
			return ProcessExit{}, err
		}
		if resp.status != http.StatusNotModified {
			read, err := decodeProcessState(resp, p.sandbox.ID())
			if err != nil {
				return ProcessExit{}, err
			}
			etag = read.info.ETag
			if read.info.Status == ProcessStatusExited {
				exit, err := p.exitFromOutput(ctx, read.lastStreamSequence)
				if err != nil {
					return ProcessExit{}, err
				}
				p.replaceState(read)
				return exit, nil
			}
		}
		if err := sleep(ctx, tr.pollInterval); err != nil {
			return ProcessExit{}, err
		}
	}
}

func (p *Process) exitFromOutput(ctx context.Context, lastSequence string) (ProcessExit, error) {
	query := url.Values{"max_bytes": {strconv.Itoa(outputPageBytes)}}
	if lastSequence != "" && lastSequence != "0" {
		query.Set("resume_from", lastSequence)
	}
	resp, err := p.sandbox.client.tr.do(ctx, request{
		method: http.MethodGet, path: processPath(p.sandbox.ID(), p.id) + "/output", query: query, maxBody: largeAnswerLimit,
	})
	if err != nil {
		return ProcessExit{}, err
	}
	var page wire.ProcessOutput
	if err := resp.decode(&page); err != nil {
		return ProcessExit{}, err
	}
	if page.Exited == nil {
		return ProcessExit{}, fmt.Errorf("sandbox: process %s has exited but its output reports no exit", p.id)
	}
	return ProcessExit{ExitCode: int(page.Exited.ExitCode), Reason: valueOf(page.Exited.Reason)}, nil
}

const outputPageBytes = 512 << 10

// OutputStream identifies the stream an output chunk came from.
type OutputStream string

const (
	OutputStreamStdout OutputStream = "stdout"
	OutputStreamStderr OutputStream = "stderr"
	OutputStreamPTY    OutputStream = "pty"
)

// ProcessOutputChunk is one chunk of process output; StreamSequence can be passed to resume after it.
type ProcessOutputChunk struct {
	Stream         OutputStream
	Data           []byte
	StreamSequence uint64
}

// ProcessOutput is the output returned by ReadOutput.
type ProcessOutput struct {
	// Position is the last stream sequence returned; pass it as from to read subsequent output.
	Position uint64
	// Exited is non-nil once the process has exited and all output has been read.
	Exited *ProcessExit

	chunks []ProcessOutputChunk
}

// Combined returns all chunks joined in the order received.
func (o ProcessOutput) Combined() []byte {
	return o.joined(func(OutputStream) bool { return true })
}

// Stdout returns the stdout chunks joined (empty for PTY processes, which write to the pty stream).
func (o ProcessOutput) Stdout() []byte {
	return o.joined(func(s OutputStream) bool { return s == OutputStreamStdout })
}

// Stderr returns the stderr chunks joined (empty for PTY processes, which write to the pty stream).
func (o ProcessOutput) Stderr() []byte {
	return o.joined(func(s OutputStream) bool { return s == OutputStreamStderr })
}

func (o ProcessOutput) joined(keep func(OutputStream) bool) []byte {
	var data []byte
	for _, chunk := range o.chunks {
		if keep(chunk.Stream) {
			data = append(data, chunk.Data...)
		}
	}
	return data
}

// ReadOutput returns the output written after stream sequence from (0 for the beginning) without waiting for more.
// Returns partial output alongside any error (including ErrOutputLost if retained output was evicted).
func (p *Process) ReadOutput(ctx context.Context, from uint64) (ProcessOutput, error) {
	output := ProcessOutput{Position: from}
	if err := p.sandbox.client.features.require(ctx, "process.get_output"); err != nil {
		return output, err
	}
	cursor := from
	positioned := from > 0
	received := from > 0
	for {
		page, err := p.readOutputPage(ctx, cursor, positioned)
		if err != nil {
			return output, err
		}
		caughtUp := true
		for _, chunk := range page.Chunks {
			sequence, err := strconv.ParseUint(chunk.StreamSequence, 10, 64)
			if err != nil {
				return output, fmt.Errorf("sandbox: decode answer: %w", err)
			}
			if received && sequence <= output.Position {
				continue
			}
			output.chunks = append(output.chunks, ProcessOutputChunk{Stream: OutputStream(chunk.Stream), Data: chunk.Data, StreamSequence: sequence})
			output.Position, received, caughtUp = sequence, true, false
		}
		next, err := strconv.ParseUint(page.NextResumeFrom, 10, 64)
		if err != nil {
			return output, fmt.Errorf("sandbox: decode answer: %w", err)
		}
		cursor, positioned = next, true
		if caughtUp {
			if page.Exited != nil {
				output.Exited = &ProcessExit{ExitCode: int(page.Exited.ExitCode), Reason: valueOf(page.Exited.Reason)}
			}
			return output, nil
		}
	}
}

func (p *Process) readOutputPage(ctx context.Context, cursor uint64, positioned bool) (wire.ProcessOutput, error) {
	query := url.Values{"max_bytes": {strconv.Itoa(outputPageBytes)}}
	if cursor > 0 {
		query.Set("resume_from", strconv.FormatUint(cursor, 10))
	}
	resp, err := p.sandbox.client.tr.do(ctx, request{method: http.MethodGet, path: processPath(p.sandbox.ID(), p.id) + "/output", query: query, maxBody: largeAnswerLimit})
	if err != nil {
		if apiErr := (*Error)(nil); cursor > 0 && errors.As(err, &apiErr) && apiErr.Code == ErrorCodeFailedPrecondition {
			err = fmt.Errorf("%w: %w", ErrOutputLost, err)
		}
		return wire.ProcessOutput{}, err
	}
	var page wire.ProcessOutput
	if err := resp.decode(&page); err != nil {
		return wire.ProcessOutput{}, err
	}
	if err := checkRetention(page.Retention, cursor, positioned); err != nil {
		return wire.ProcessOutput{}, err
	}
	return page, nil
}

func checkRetention(retention *wire.ProcessOutputRetention, position uint64, positioned bool) error {
	if retention == nil || !positioned {
		return nil
	}
	oldest, err := strconv.ParseUint(retention.OldestAvailableCursor, 10, 64)
	if err != nil {
		return fmt.Errorf("sandbox: decode answer: %w", err)
	}
	if oldest > position {
		return fmt.Errorf("%w: output before sequence %d is no longer retained", ErrOutputLost, oldest)
	}
	return nil
}

// Signal is a signal sent to a process.
type Signal string

const (
	SignalTerm Signal = "term"
	SignalKill Signal = "kill"
	SignalInt  Signal = "int"
	SignalHup  Signal = "hup"
	SignalQuit Signal = "quit"
	SignalUsr1 Signal = "usr1"
	SignalUsr2 Signal = "usr2"
)

// Signal sends a signal to the process.
func (p *Process) Signal(ctx context.Context, signal Signal) error {
	body, err := json.Marshal(wire.ProcessSignalRequest{Signal: wire.ProcessSignalName(signal)})
	if err != nil {
		return fmt.Errorf("sandbox: encode signal request: %w", err)
	}
	_, err = p.sandbox.action(ctx, "process.signal", request{
		method: http.MethodPost, path: processPath(p.sandbox.ID(), p.id) + "/signal", body: body,
	})
	return err
}
