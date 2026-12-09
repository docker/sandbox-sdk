package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"sync"

	"golang.org/x/term"
)

const consoleReadBytes = 32 << 10

// ctrlZ is the byte of Ctrl-Z, which Go's reader of a Windows console reports as the end of input.
const ctrlZ = 0x1A

// readKeepingCtrlZ turns a zero-byte end of input into the byte of Ctrl-Z when the input is a console, so that Ctrl-Z reaches the process; a pipe or a file still ends.
func readKeepingCtrlZ(read func([]byte) (int, error), isConsole bool, p []byte) (int, error) {
	n, err := read(p)
	if isConsole && n == 0 && errors.Is(err, io.EOF) && len(p) > 0 {
		p[0] = ctrlZ
		return 1, nil
	}
	return n, err
}

// ErrNoPTY matches the error of AttachConsole on a process without a pseudo-terminal, and of running a kit command that needs one without it.
var ErrNoPTY = errors.New("sandbox: the process has no pseudo-terminal")

// Console is a terminal that AttachConsole binds to a process: what Read returns is sent as stdin, and the output is written to it.
// The SDK reads a Console other than CurrentConsole() only while an AttachConsole runs on it, one Read at a time. Input read but not yet sent when AttachConsole returns, the result of the Read still in flight included, goes to the next AttachConsole on the same console if one runs when that Read returns, and is dropped otherwise: input that arrives while no AttachConsole runs may be lost.
// Read must return, with an error, once the console is closed; the SDK then keeps nothing for the console. A panic of a Read that returns while no AttachConsole runs is not recovered.
// A Console must be comparable, such as a pointer or a struct of comparable fields, since the next AttachConsole on the same console takes the result of the Read still in flight: consoles are matched by equality, so two equal Console values are one console.
type Console interface {
	io.Reader
	io.Writer
	// Size is the current size of the terminal.
	Size() ProcessTerminalSize
	// MakeRaw puts the terminal in raw mode, so that every key, Ctrl-C included, goes to the process; restore undoes it.
	MakeRaw() (restore func() error, err error)
	// Resizes sends the new size each time the terminal is resized, until ctx ends.
	Resizes(ctx context.Context) <-chan ProcessTerminalSize
}

// CurrentConsole is the terminal of the calling process, the same Console on every call: standard input and output, with the size of standard output, 24 rows and 80 columns when that is not a terminal.
// Once it has been attached, the SDK reads standard input for the life of the program and hands what it reads to the next AttachConsole: the program must not read os.Stdin itself after that.
func CurrentConsole() Console { return currentConsole{} }

type currentConsole struct{}

func (currentConsole) Read(p []byte) (int, error) { return readStandardInput(p) }

func (currentConsole) Write(p []byte) (int, error) { return os.Stdout.Write(p) }

func (currentConsole) Size() ProcessTerminalSize { return currentTerminalSize() }

func (currentConsole) Resizes(ctx context.Context) <-chan ProcessTerminalSize {
	return watchTerminalSize(ctx)
}

// MakeRaw leaves a standard input that is not a terminal as it is, so that a pipe can feed the process.
func (currentConsole) MakeRaw() (func() error, error) {
	restoreOutput := enableVirtualTerminalOutput()
	stdin := int(os.Stdin.Fd())
	if !term.IsTerminal(stdin) {
		return restoreOutput, nil
	}
	state, err := term.MakeRaw(stdin)
	if err != nil {
		return nil, errors.Join(err, restoreOutput())
	}
	return func() error { return errors.Join(term.Restore(stdin, state), restoreOutput()) }, nil
}

func currentTerminalSize() ProcessTerminalSize {
	cols, rows, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil || rows <= 0 || cols <= 0 {
		return ProcessTerminalSize{Rows: 24, Cols: 80}
	}
	return ProcessTerminalSize{Rows: rows, Cols: cols}
}

// AttachConsole binds the console to a process started with WithPTY until the process exits, and returns its ProcessExit.
// It attaches as Attach does, puts the console in raw mode, sends its size, its resizes and its input (close_stdin at the end of the input), writes the output to it, and restores it before returning or panicking.
// The API does not say whether a process has a pseudo-terminal: when the first output chunk is on stdout or stderr, AttachConsole restores the console and returns ErrNoPTY; a process that writes nothing is waited on in raw mode.
// The SDK reads the console as Console describes: do not read it yourself once it has been attached.
// A Console that is not comparable is refused before attaching. A panic of the console's Read while AttachConsole runs is raised again in the caller's goroutine.
// On a handle whose console Cmd.Start still binds, it is refused before attaching with an error matching ErrInvalidArgument; another handle on the same process is not checked.
func (p *Process) AttachConsole(ctx context.Context, console Console, opts ...AttachOption) (exit ProcessExit, err error) {
	if p.console.running() {
		return ProcessExit{}, fmt.Errorf("%w: Process.AttachConsole: the console that Cmd.Start bound to process %s is still attached", ErrInvalidArgument, p.id)
	}
	return p.attachConsole(ctx, console, opts...)
}

func (p *Process) attachConsole(ctx context.Context, console Console, opts ...AttachOption) (exit ProcessExit, err error) {
	if !reflect.ValueOf(console).Comparable() {
		return ProcessExit{}, fmt.Errorf("sandbox: AttachConsole needs a comparable Console, such as a pointer or a struct of comparable fields, since the next AttachConsole on the same console takes the result of the Read still in flight; %T is not", console)
	}
	attachment, err := p.Attach(ctx, opts...)
	if err != nil {
		return ProcessExit{}, err
	}
	defer func() { _ = attachment.Close() }()
	restore, err := console.MakeRaw()
	if err != nil {
		return ProcessExit{}, fmt.Errorf("sandbox: put the console in raw mode: %w", err)
	}
	if restore == nil {
		restore = func() error { return nil }
	}
	defer func() {
		if errRestore := restore(); errRestore != nil {
			err = errors.Join(err, fmt.Errorf("sandbox: restore the console: %w", errRestore))
		}
	}()
	input := attachInput(console)
	defer input.detach()
	session := &consoleSession{process: p, attachment: attachment, console: console, input: input}
	return session.run(ctx)
}

type consoleSession struct {
	process    *Process
	attachment *Attachment
	console    Console
	input      *consoleInput

	mu      sync.Mutex
	failure *consoleFailure
}

// consoleFailure is why reading the console ended the attachment: a read error, or the value of a panic.
type consoleFailure struct {
	err        error
	panicValue any
}

func (s *consoleSession) run(ctx context.Context) (ProcessExit, error) {
	size := s.console.Size()
	_ = s.attachment.Resize(size)
	sessionCtx, end := context.WithCancel(ctx)
	inputDone := make(chan struct{})
	defer func() {
		end()
		_ = s.attachment.Close()
		<-inputDone
	}()
	go s.forwardResizes(sessionCtx, s.console.Resizes(sessionCtx), size)
	go func() {
		defer close(inputDone)
		s.forwardInput(sessionCtx)
	}()
	for chunk, err := range s.attachment.OutputChunked() {
		if err != nil {
			return ProcessExit{}, s.outcome(err)
		}
		if chunk.Stream != OutputStreamPTY {
			return ProcessExit{}, fmt.Errorf("%w: process %s wrote to %s", ErrNoPTY, s.process.id, chunk.Stream)
		}
		if _, err := s.console.Write(chunk.Data); err != nil {
			return ProcessExit{}, fmt.Errorf("sandbox: write to the console: %w", err)
		}
	}
	exit, err := s.attachment.Wait()
	if err := s.outcome(err); err != nil {
		return ProcessExit{}, err
	}
	return exit, nil
}

// forwardResizes sends the size again if it changed before sizes was registered, then every resize.
func (s *consoleSession) forwardResizes(ctx context.Context, sizes <-chan ProcessTerminalSize, sent ProcessTerminalSize) {
	if size := s.console.Size(); size != sent {
		_ = s.attachment.Resize(size)
	}
	for {
		select {
		case size, ok := <-sizes:
			if !ok || s.attachment.Resize(size) != nil {
				return
			}
		case <-ctx.Done():
			return
		}
	}
}

func (s *consoleSession) forwardInput(ctx context.Context) {
	for {
		read, ok := s.input.next(ctx)
		if !ok {
			return
		}
		switch {
		case read.panicValue != nil:
			s.stop(consoleFailure{panicValue: read.panicValue})
			return
		case errors.Is(read.err, io.EOF):
			_ = s.attachment.endStdin()
			return
		case read.err != nil:
			s.stop(consoleFailure{err: fmt.Errorf("sandbox: read the console: %w", read.err)})
			return
		}
		if written, err := s.attachment.writeStdin(read.data); err != nil {
			s.input.putBack(consoleRead{data: read.data[written:]})
			return
		}
	}
}

func (s *consoleSession) stop(failure consoleFailure) {
	s.mu.Lock()
	s.failure = &failure
	s.mu.Unlock()
	_ = s.attachment.Close()
}

// outcome raises again a panic of the console's Read, and reports a read error of the console in place of the error of the attachment it closed.
func (s *consoleSession) outcome(err error) error {
	s.mu.Lock()
	failure := s.failure
	s.mu.Unlock()
	switch {
	case failure == nil:
		return err
	case failure.panicValue != nil:
		panic(failure.panicValue)
	case err != nil:
		return failure.err
	}
	return nil
}

// consoleInputs holds the reader of each console while an AttachConsole runs on it or its last Read is in flight, so that the next AttachConsole on the console takes over that Read;
// the reader of CurrentConsole() stays for the life of the program.
var (
	consoleInputsMu sync.Mutex
	consoleInputs   = map[Console]*consoleInput{}
)

// consoleRead is one result of the console's Read: data, or the error or the panic value that ended the reads.
type consoleRead struct {
	data       []byte
	err        error
	panicValue any
}

type consoleInput struct {
	console      Console
	readsForever bool
	reads        chan consoleRead
	returned     chan consoleRead

	// attaches counts the AttachConsole calls running on the console and detached is closed when the last one returns; both are guarded by consoleInputsMu.
	attaches int
	detached chan struct{}
}

func attachInput(console Console) *consoleInput {
	consoleInputsMu.Lock()
	defer consoleInputsMu.Unlock()
	in, registered := consoleInputs[console]
	if !registered {
		in = &consoleInput{
			console:      console,
			readsForever: console == CurrentConsole(),
			reads:        make(chan consoleRead),
			returned:     make(chan consoleRead, 1),
		}
		consoleInputs[console] = in
		go in.pump()
	}
	if in.attaches == 0 {
		in.detached = make(chan struct{})
	}
	in.attaches++
	return in
}

func (in *consoleInput) detach() {
	consoleInputsMu.Lock()
	defer consoleInputsMu.Unlock()
	in.attaches--
	if in.attaches == 0 {
		close(in.detached)
	}
}

// attachedOrUnregister returns the channel closed when the last AttachConsole running on the console returns; when none runs, it unregisters the reader and reports false.
func (in *consoleInput) attachedOrUnregister() (detached <-chan struct{}, attached bool) {
	consoleInputsMu.Lock()
	defer consoleInputsMu.Unlock()
	switch {
	case in.readsForever:
		return nil, true
	case in.attaches == 0:
		in.unregisterLocked()
		return nil, false
	}
	return in.detached, true
}

func (in *consoleInput) unregister() {
	consoleInputsMu.Lock()
	defer consoleInputsMu.Unlock()
	in.unregisterLocked()
}

func (in *consoleInput) unregisterLocked() {
	if consoleInputs[in.console] == in {
		delete(consoleInputs, in.console)
	}
}

// pump reads the console while an AttachConsole runs on it and hands each result to one; the error or the panic that ends the reads comes last, after unregistering so that the next attach reads afresh.
// A panic that no AttachConsole is left to raise again is not recovered.
func (in *consoleInput) pump() {
	defer func() {
		value := recover()
		if value == nil {
			return
		}
		in.unregister()
		if !in.deliver(consoleRead{panicValue: value}) {
			panic(value)
		}
	}()
	for {
		if _, attached := in.attachedOrUnregister(); !attached {
			return
		}
		buffer := make([]byte, consoleReadBytes)
		n, err := in.console.Read(buffer)
		if n > 0 && !in.deliver(consoleRead{data: buffer[:n]}) {
			return
		}
		if err != nil {
			in.unregister()
			in.deliver(consoleRead{err: err})
			return
		}
	}
}

// deliver hands read to an AttachConsole running on the console, or to the next one if that one returns first, and reports false, with the reader unregistered, when none is left.
func (in *consoleInput) deliver(read consoleRead) bool {
	for {
		detached, attached := in.attachedOrUnregister()
		if !attached {
			return false
		}
		select {
		case in.reads <- read:
			return true
		case <-detached:
		}
	}
}

func (in *consoleInput) next(ctx context.Context) (consoleRead, bool) {
	select {
	case read := <-in.returned:
		return read, true
	default:
	}
	select {
	case read := <-in.reads:
		return read, true
	case <-ctx.Done():
		return consoleRead{}, false
	}
}

func (in *consoleInput) putBack(read consoleRead) {
	select {
	case in.returned <- read:
	default:
	}
}
