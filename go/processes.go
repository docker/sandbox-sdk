package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/docker/sandbox-sdk/go/internal/wire"
)

// ProcessStatus is the status of a process; values the SDK does not know are kept as received.
type ProcessStatus string

// The statuses the API documents.
const (
	ProcessStatusRunning ProcessStatus = "running"
	ProcessStatusExited  ProcessStatus = "exited"
)

// ProcessTerminalSize is the size of a pseudo-terminal in character cells.
type ProcessTerminalSize struct{ Rows, Cols int }

// Cmd is a command to run in a sandbox, made by Sandbox.Command or by KitCommands; Env, WorkingDir and User are the API's env, working_dir and user, sent when not empty, and Stdout and Stderr receive the output of Run, a nil writer discarding its stream.
// Console, when set, is the terminal of the process: Start and Run start it on a pseudo-terminal of the console's size and bind the console to it; it must be comparable, as for Process.AttachConsole; Stdout and Stderr must be nil, and Exec, Output and CombinedOutput refuse it.
// No call changes it, so it can run again. As with os/exec, its fields must not be modified while a call of it runs; assigning new values between runs is fine.
type Cmd struct {
	Env        map[string]string
	WorkingDir string
	User       string
	Stdout     io.Writer
	Stderr     io.Writer
	Console    Console

	sandbox       *Sandbox
	args          []string
	err           error
	needsTerminal bool
}

// Command returns the command name with its arguments, to run in the sandbox with Exec, Start, Run, Output or CombinedOutput.
func (s *Sandbox) Command(name string, args ...string) *Cmd {
	return &Cmd{sandbox: s, args: append([]string{name}, args...)}
}

func (c *Cmd) check(method string) error {
	switch {
	case c.sandbox == nil:
		return fmt.Errorf("sandbox: %s on a Cmd without a sandbox: make it with Command on a non-nil *Sandbox", method)
	case c.err != nil:
		return fmt.Errorf("sandbox: %s: %w", method, c.err)
	case len(c.args) == 0 || c.args[0] == "":
		return fmt.Errorf("sandbox: %s needs a command name", method)
	case c.Console != nil && c.Stdout != nil:
		return refuseCmd(method, "Stdout is set beside Console")
	case c.Console != nil && c.Stderr != nil:
		return refuseCmd(method, "Stderr is set beside Console")
	case c.Console != nil && !reflect.ValueOf(c.Console).Comparable():
		return refuseCmd(method, fmt.Sprintf("Console %T is not comparable, as Process.AttachConsole requires", c.Console))
	}
	return nil
}

// refuseCmd is the error of a call that the fields of its Cmd do not fit, returned before any request; it matches ErrInvalidArgument.
func refuseCmd(method, reason string) error {
	return fmt.Errorf("%w: %s: %s", ErrInvalidArgument, method, reason)
}

// StartOption adjusts one call of Cmd.Start; a CallOption such as WithIdempotencyKey is one too.
type StartOption interface{ applyStart(*startOptions) }

type startOptions struct {
	calls []CallOption
	label string
	tag   string
	pty   *ProcessTerminalSize
}

type startOption func(*startOptions)

func (f startOption) applyStart(o *startOptions) { f(o) }

func (o CallOption) applyStart(s *startOptions) { s.calls = append(s.calls, o) }

// WithLabel sets the label of a started process.
func WithLabel(label string) StartOption {
	return startOption(func(o *startOptions) { o.label = label })
}

// WithTag sets the tag of a started process, the exact value ProcessListOptions.Tag finds it by.
func WithTag(tag string) StartOption {
	return startOption(func(o *startOptions) { o.tag = tag })
}

// WithPTY gives a started process a pseudo-terminal of the given initial size.
func WithPTY(size ProcessTerminalSize) StartOption {
	return startOption(func(o *startOptions) { o.pty = &size })
}

func nilIfBlank(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

const largeAnswerLimit = 16 << 20

// ProcessExecResult is the outcome of Exec; Incomplete reports that the deployment's output cap cut the output, as the API's incomplete does.
type ProcessExecResult struct {
	ExitCode   int
	Stdout     []byte
	Stderr     []byte
	Incomplete bool
}

// Exec runs the command to completion with a single request and returns its exit code and output; a non-zero exit code is a result, not an error.
// The request is retried only once after a 401. Above the deployment's output cap it returns the partial result with Incomplete set and no error; Run, Output and CombinedOutput have no cap.
// Console must be nil, since exec has no pseudo-terminal.
func (c *Cmd) Exec(ctx context.Context) (ProcessExecResult, error) {
	if err := c.checkTerminal("Cmd.Exec", nil); err != nil {
		return ProcessExecResult{}, err
	}
	if c.Console != nil {
		return ProcessExecResult{}, refuseCmd("Cmd.Exec", "Console is set, and exec has no pseudo-terminal")
	}
	body, err := json.Marshal(wire.ProcessExecRequest{
		Cmd: c.args, Env: nilIfNoEntries(c.Env), User: nilIfBlank(c.User), WorkingDir: nilIfBlank(c.WorkingDir),
	})
	if err != nil {
		return ProcessExecResult{}, fmt.Errorf("sandbox: encode exec request: %w", err)
	}
	resp, err := c.sandbox.action(ctx, "process.exec", request{method: http.MethodPost, path: sandboxPath(c.sandbox.ID()) + "/exec", body: body, single: true, maxBody: largeAnswerLimit})
	if err != nil {
		return ProcessExecResult{}, err
	}
	var executed wire.ProcessExecResult
	if err := resp.decode(&executed); err != nil {
		return ProcessExecResult{}, err
	}
	result := ProcessExecResult{ExitCode: int(executed.ExitCode), Stdout: executed.Stdout, Stderr: executed.Stderr, Incomplete: executed.Incomplete}
	return result, nil
}

// ProcessInfo is the state of a process when it was read; ETag is its revision without quotes and PID is 0 when unknown.
type ProcessInfo struct {
	ID        string
	PID       int
	Status    ProcessStatus
	ExitCode  *int
	Label     string
	Tag       string
	CreatedAt time.Time
	ETag      string
}

type processState struct {
	info               ProcessInfo
	lastStreamSequence string
}

// Process is a live handle to a process: it holds the state last read and replaces it when Refresh or Wait succeeds; it is safe for concurrent use.
type Process struct {
	sandbox *Sandbox
	id      string
	state   atomic.Pointer[processState]
	console *consoleBinding
}

// ID is the id of the process.
func (p *Process) ID() string { return p.id }

// Status is the status of the process as last read.
func (p *Process) Status() ProcessStatus { return p.current().info.Status }

func (p *Process) current() processState {
	if state := p.state.Load(); state != nil {
		return *state
	}
	return processState{}
}

// Info is a copy of the state last read.
func (p *Process) Info() ProcessInfo {
	info := p.current().info
	if info.ExitCode != nil {
		code := *info.ExitCode
		info.ExitCode = &code
	}
	return info
}

// String is the id and the status of the process as last read, such as "p1 (running)"; empty for a zero Process.
func (p *Process) String() string {
	if p.state.Load() == nil {
		return ""
	}
	return fmt.Sprintf("%s (%s)", p.id, p.Status())
}

type wireProcess struct {
	id, label, status, etag string
	lastStreamSequence      string
	tag                     *string
	pid, exitCode           *int32
	createdAt               *time.Time
}

func processStateOf(w wireProcess) *processState {
	info := ProcessInfo{
		ID: w.id, Status: ProcessStatus(w.status), Label: w.label, Tag: valueOf(w.tag),
		CreatedAt: valueOf(w.createdAt), ETag: w.etag, PID: int(valueOf(w.pid)),
	}
	if w.exitCode != nil {
		code := int(*w.exitCode)
		info.ExitCode = &code
	}
	return &processState{info: info, lastStreamSequence: w.lastStreamSequence}
}

func (s *Sandbox) newProcess(state *processState) *Process {
	p := &Process{sandbox: s, id: state.info.ID}
	p.state.Store(state)
	return p
}

func decodeProcessState(resp *response) (*processState, error) {
	var p wire.Process
	if err := resp.decode(&p); err != nil {
		return nil, err
	}
	etag := valueOf(p.Etag)
	if etag == "" {
		etag = strings.Trim(resp.header.Get("ETag"), `"`)
	}
	return processStateOf(wireProcess{
		id: p.Id, label: p.Label, status: string(p.Status), etag: etag, tag: p.Tag,
		pid: p.Pid, exitCode: p.ExitCode, createdAt: p.CreatedAt, lastStreamSequence: p.LastStreamSequence,
	}), nil
}

func processPath(sandboxID, processID string) string {
	return sandboxPath(sandboxID) + "/processes/" + url.PathEscape(processID)
}

// Start starts the command and returns as soon as the process has started; the request carries an Idempotency-Key and is retried by the client's RetryPolicy.
// A process on a pseudo-terminal, from WithPTY or Console, has TERM=xterm-256color unless Env sets TERM. With Console set, the pseudo-terminal has the console's size, which WithPTY replaces.
// With Console set, Start binds the console to the process in the background, as Process.AttachConsole does, under ctx: when ctx ends before the exit, the console is restored and the process keeps running. Process.Wait returns once the console is restored. Where the deployment does not serve process.interact, Start with Console returns ErrNotSupported before the start.
func (c *Cmd) Start(ctx context.Context, opts ...StartOption) (*Process, error) {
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
	start := wire.ProcessStartRequest{
		Cmd: c.args, Env: c.wireEnv(process.pty != nil), User: nilIfBlank(c.User), WorkingDir: nilIfBlank(c.WorkingDir),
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
	state, err := decodeProcessState(resp)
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

func (c *Cmd) wireEnv(onPTY bool) *map[string]string {
	if _, set := c.Env["TERM"]; onPTY && !set {
		env := map[string]string{"TERM": defaultTerminalType}
		maps.Copy(env, c.Env)
		return &env
	}
	return nilIfNoEntries(c.Env)
}

func (c *Cmd) consoleSize() *ProcessTerminalSize {
	if c.Console == nil {
		return nil
	}
	return new(c.Console.Size())
}

// GetProcess reads a process of the sandbox.
func (s *Sandbox) GetProcess(ctx context.Context, id string) (*Process, error) {
	resp, err := s.action(ctx, "process.get", request{method: http.MethodGet, path: processPath(s.ID(), id)})
	if err != nil {
		return nil, err
	}
	state, err := decodeProcessState(resp)
	if err != nil {
		return nil, err
	}
	return s.newProcess(state), nil
}

// Refresh reads the process again and replaces the state of the handle; a handle that holds an exited state keeps it.
func (p *Process) Refresh(ctx context.Context) error {
	resp, err := p.sandbox.action(ctx, "process.get", request{method: http.MethodGet, path: processPath(p.sandbox.ID(), p.id)})
	if err != nil {
		return err
	}
	state, err := decodeProcessState(resp)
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

// ProcessOrder is an ordering of a process list.
type ProcessOrder string

// The orderings of a process list.
const (
	ProcessOrderCreatedAtAsc  ProcessOrder = "created_at asc"
	ProcessOrderCreatedAtDesc ProcessOrder = "created_at desc"
)

// ProcessListOptions filters, orders and sizes the pages of a process list; the zero value lists everything.
type ProcessListOptions struct {
	Tag     string
	Status  ProcessStatus
	OrderBy ProcessOrder
	// Limit is the number of items per page; zero leaves it to the deployment.
	Limit int
}

func (o ProcessListOptions) query(pageCursor string) (url.Values, error) {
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

// ListProcessesPage reads one page of the processes of the sandbox; an empty pageCursor reads the first.
func (s *Sandbox) ListProcessesPage(ctx context.Context, opts ProcessListOptions, pageCursor string) (Page[*Process], error) {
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
		page.Items = append(page.Items, s.newProcess(processStateOf(wireProcess{
			id: item.Id, label: item.Label, status: string(item.Status), etag: valueOf(item.Etag), tag: item.Tag,
			pid: item.Pid, exitCode: item.ExitCode, createdAt: item.CreatedAt, lastStreamSequence: item.LastStreamSequence,
		})))
	}
	return page, nil
}

// ListProcesses iterates over the processes of the sandbox, fetching a page only when the loop asks for more items; an error ends the iteration.
func (s *Sandbox) ListProcesses(ctx context.Context, opts ProcessListOptions) iter.Seq2[*Process, error] {
	return pages(ctx, func(ctx context.Context, pageCursor string) (Page[*Process], error) {
		return s.ListProcessesPage(ctx, opts, pageCursor)
	})
}

// ProcessExit is how a process ended; Reason is empty when the source does not report one.
type ProcessExit struct {
	ExitCode int
	Reason   string
}

// Wait returns how the process ended, reading it every poll interval until it has exited, or until the context ends.
// Once the process has exited it reads the output once after its last sequence for the exit code and reason; a handle that has exited skips the polling.
// When it succeeds, the handle holds the exited state; a failed Wait leaves the handle unchanged.
// On a process that Cmd.Start bound to a console, Wait first waits for the console to be restored: a read or write error of the console, ErrNoPTY or a connection lost after the retries that ended the binding is its error, and a panic of the console is raised again; an end of Start's context on its own is not an error, and a restore failure of the console joined to it is.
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
			read, err := decodeProcessState(resp)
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

// OutputStream is the stream an output chunk came from.
type OutputStream string

// The streams of a process.
const (
	OutputStreamStdout OutputStream = "stdout"
	OutputStreamStderr OutputStream = "stderr"
	OutputStreamPTY    OutputStream = "pty"
)

// ProcessOutputChunk is a piece of the output of a process; StreamSequence orders the chunks and is the position to resume after.
type ProcessOutputChunk struct {
	Stream         OutputStream
	Data           []byte
	StreamSequence uint64
}

// ProcessOutput is the output ReadOutput read, where it ends, and how the process ended once its output is complete.
type ProcessOutput struct {
	// Position is where this output ends: pass it as from to read or follow what comes after.
	Position uint64
	// Exited is set when the process has ended and this is all of its output.
	Exited *ProcessExit

	chunks []ProcessOutputChunk
}

// Combined is the data of every chunk joined in the order received, the pty stream of a pseudo-terminal included, in a new slice.
func (o ProcessOutput) Combined() []byte {
	return o.joined(func(OutputStream) bool { return true })
}

// Stdout is the data of the stdout chunks joined, in a new slice; it is empty on a pseudo-terminal, whose output is the pty stream.
func (o ProcessOutput) Stdout() []byte {
	return o.joined(func(s OutputStream) bool { return s == OutputStreamStdout })
}

// Stderr is the data of the stderr chunks joined, in a new slice; it is empty on a pseudo-terminal, whose output is the pty stream.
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

// ReadOutput returns the output after the chunk whose stream sequence is from (0 starts from the beginning) that the process has written so far, without waiting for more.
// It reads pages at once until one holds no new chunk, so a process that writes as fast as the pages are read keeps it reading until the context ends or a read fails; Exited is set when that page reports the exit, and the handle is not changed.
// Position is the stream sequence of the last chunk returned, or from when none was; a later ReadOutput or FollowOutput from it returns only what is new.
// Once it holds a position, output that was discarded above it is an error that matches ErrOutputLost; with any error it returns the output read before it.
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

// Signal is a signal that can be sent to a process.
type Signal string

// The signals the API accepts.
const (
	SignalTerm Signal = "term"
	SignalKill Signal = "kill"
	SignalInt  Signal = "int"
	SignalHup  Signal = "hup"
	SignalQuit Signal = "quit"
	SignalUsr1 Signal = "usr1"
	SignalUsr2 Signal = "usr2"
)

// Signal sends a signal to the process; the request takes no Idempotency-Key, so a transport error is not retried.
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
