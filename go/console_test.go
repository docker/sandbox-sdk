package sandbox_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sandbox "github.com/docker/sandbox-sdk/go"
)

type scriptedConsole struct {
	input      *io.PipeReader
	keyboard   *io.PipeWriter
	size       sandbox.ProcessTerminalSize
	resizes    chan sandbox.ProcessTerminalSize
	rawErr     error
	readPanic  any
	writePanic any
	readErr    error
	writeErr   error
	written    chan struct{}

	mu       sync.Mutex
	output   strings.Builder
	rawCalls int
	raw      bool
}

func newScriptedConsole(t *testing.T) *scriptedConsole {
	t.Helper()
	input, keyboard := io.Pipe()
	t.Cleanup(func() { _ = keyboard.Close() })
	return &scriptedConsole{
		input: input, keyboard: keyboard,
		size:    sandbox.ProcessTerminalSize{Rows: 24, Cols: 80},
		resizes: make(chan sandbox.ProcessTerminalSize),
		written: make(chan struct{}, 1),
	}
}

func (c *scriptedConsole) Read(p []byte) (int, error) {
	if c.readPanic != nil {
		panic(c.readPanic)
	}
	if c.readErr != nil {
		return 0, c.readErr
	}
	return c.input.Read(p)
}

func (c *scriptedConsole) Write(p []byte) (int, error) {
	if c.writePanic != nil {
		panic(c.writePanic)
	}
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	c.mu.Lock()
	c.output.Write(p)
	c.mu.Unlock()
	select {
	case c.written <- struct{}{}:
	default:
	}
	return len(p), nil
}

func (c *scriptedConsole) Size() sandbox.ProcessTerminalSize { return c.size }

func (c *scriptedConsole) MakeRaw() (func() error, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rawCalls++
	if c.rawErr != nil {
		return nil, c.rawErr
	}
	c.raw = true
	return func() error {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.raw = false
		return nil
	}, nil
}

func (c *scriptedConsole) Resizes(context.Context) <-chan sandbox.ProcessTerminalSize {
	return c.resizes
}

func (c *scriptedConsole) typeIn(text string) {
	go func() { _, _ = c.keyboard.Write([]byte(text)) }()
}

func (c *scriptedConsole) text() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.output.String()
}

func (c *scriptedConsole) waitForOutput(t *testing.T, want string) {
	t.Helper()
	deadline := time.After(fakeSafetyTimeout)
	for !strings.Contains(c.text(), want) {
		select {
		case <-c.written:
		case <-deadline:
			t.Fatalf("console output = %q, want it to contain %q", c.text(), want)
		}
	}
}

func (c *scriptedConsole) rawModeEntries() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rawCalls
}

func (c *scriptedConsole) expectRestored(t *testing.T) {
	t.Helper()
	c.expectRestoredAfter(t, 1)
}

func (c *scriptedConsole) expectRestoredAfter(t *testing.T, entries int) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rawCalls != entries || c.raw {
		t.Fatalf("raw mode entered %d times, still raw: %v; want entered %d times and restored", c.rawCalls, c.raw, entries)
	}
}

type sizeChangingConsole struct {
	*scriptedConsole
	calls atomic.Int32
}

func (c *sizeChangingConsole) Size() sandbox.ProcessTerminalSize {
	if c.calls.Add(1) == 1 {
		return sandbox.ProcessTerminalSize{Rows: 24, Cols: 80}
	}
	return sandbox.ProcessTerminalSize{Rows: 30, Cols: 100}
}

type nothingToRestoreConsole struct{ *scriptedConsole }

func (nothingToRestoreConsole) MakeRaw() (func() error, error) { return nil, nil }

type uncomparableConsole struct {
	*scriptedConsole
	_ []string
}

type signallingConsole struct {
	*scriptedConsole
	reading        chan struct{}
	panicAfterRead any
	inFlight       atomic.Int32
	overlapped     atomic.Bool
}

func newSignallingConsole(t *testing.T) *signallingConsole {
	t.Helper()
	return &signallingConsole{scriptedConsole: newScriptedConsole(t), reading: make(chan struct{}, 1)}
}

func (c *signallingConsole) Read(p []byte) (int, error) {
	if c.inFlight.Add(1) > 1 {
		c.overlapped.Store(true)
	}
	defer c.inFlight.Add(-1)
	select {
	case c.reading <- struct{}{}:
	default:
	}
	n, err := c.scriptedConsole.Read(p)
	if c.panicAfterRead != nil {
		panic(c.panicAfterRead)
	}
	return n, err
}

func exitOnceReading(t *testing.T, reading <-chan struct{}) http.HandlerFunc {
	return acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		ctx, cancel := f.safetyContext()
		defer cancel()
		select {
		case <-reading:
			f.exited(0, "")
		case <-ctx.Done():
		}
	})
}

type consoleResult struct {
	exit sandbox.ProcessExit
	err  error
}

func attachConsoleInBackground(ctx context.Context, process *sandbox.Process, console sandbox.Console) <-chan consoleResult {
	results := make(chan consoleResult, 1)
	go func() {
		exit, err := process.AttachConsole(ctx, console)
		results <- consoleResult{exit, err}
	}()
	return results
}

func attachConsoleRecovering(process *sandbox.Process, console sandbox.Console) (recovered any) {
	defer func() { recovered = recover() }()
	_, _ = process.AttachConsole(context.Background(), console)
	return nil
}

func TestAttachConsoleSendsTheConsoleInputAsStdin(t *testing.T) {
	stdin := make(chan []byte, 1)
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.readFrame()
		stdin <- f.stdinUntil(len("ls\r\x03"))
		f.exited(0, "")
	}))
	console := newScriptedConsole(t)

	results := attachConsoleInBackground(context.Background(), process, console)
	console.typeIn("ls\r\x03")

	if got := string(receive(t, stdin)); got != "ls\r\x03" {
		t.Fatalf("stdin = %q, want %q", got, "ls\r\x03")
	}
	if result := receive(t, results); result.err != nil {
		t.Fatal(result.err)
	}
}

func TestAttachConsoleWritesTheOutputToTheConsole(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("pty", "hello", 1)
		f.chunk("pty", " world", 2)
		f.exited(0, "")
	}))
	console := newScriptedConsole(t)

	result := receive(t, attachConsoleInBackground(context.Background(), process, console))

	if result.err != nil {
		t.Fatal(result.err)
	}
	if got := console.text(); got != "hello world" {
		t.Fatalf("console output = %q, want %q", got, "hello world")
	}
}

func TestAttachConsoleSendsTheConsoleSizeThenEachResize(t *testing.T) {
	frames := make(chan map[string]any, 2)
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		frames <- frameValue(t, f.readFrame())
		frames <- frameValue(t, f.readFrame())
		f.exited(0, "")
	}))
	console := newScriptedConsole(t)

	results := attachConsoleInBackground(context.Background(), process, console)
	first := receive(t, frames)
	console.resizes <- sandbox.ProcessTerminalSize{Rows: 40, Cols: 120}
	second := receive(t, frames)

	resize := func(rows, cols float64) map[string]any {
		return map[string]any{"resize": map[string]any{"rows": rows, "cols": cols}}
	}
	if want := resize(24, 80); !reflect.DeepEqual(first, want) {
		t.Fatalf("first frame = %v, want %v", first, want)
	}
	if want := resize(40, 120); !reflect.DeepEqual(second, want) {
		t.Fatalf("second frame = %v, want %v", second, want)
	}
	if result := receive(t, results); result.err != nil {
		t.Fatal(result.err)
	}
}

func TestAttachConsoleReturnsTheProcessExit(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.exited(7, "")
	}))

	result := receive(t, attachConsoleInBackground(context.Background(), process, newScriptedConsole(t)))

	if want := (sandbox.ProcessExit{ExitCode: 7}); result.err != nil || result.exit != want {
		t.Fatalf("AttachConsole = %+v, %v; want %+v", result.exit, result.err, want)
	}
}

func TestAttachConsoleRestoresTheConsoleWhenTheProcessExits(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, exitImmediately(t))
	console := newScriptedConsole(t)

	result := receive(t, attachConsoleInBackground(context.Background(), process, console))

	if result.err != nil {
		t.Fatal(result.err)
	}
	console.expectRestored(t)
}

func TestAttachConsoleRestoresTheConsoleWhenTheAttachmentFails(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.failure("internal", "", "boom")
	}))
	console := newScriptedConsole(t)

	result := receive(t, attachConsoleInBackground(context.Background(), process, console))

	var apiErr *sandbox.Error
	if !errors.As(result.err, &apiErr) || apiErr.Code != sandbox.ErrorCodeInternal {
		t.Fatalf("err = %v, want an internal error", result.err)
	}
	console.expectRestored(t)
}

func TestAttachConsoleRestoresTheConsoleWhenTheContextEnds(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("pty", "a", 1)
		f.holdUntilClosed()
	}))
	console := newScriptedConsole(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	results := attachConsoleInBackground(ctx, process, console)
	console.waitForOutput(t, "a")
	cancel()
	result := receive(t, results)

	if !errors.Is(result.err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", result.err)
	}
	console.expectRestored(t)
}

func TestAttachConsoleRestoresTheConsoleAndPanicsAgainWhenWritingTheOutputPanics(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("pty", "a", 1)
		f.holdUntilClosed()
	}))
	console := newScriptedConsole(t)
	console.writePanic = "write failed"

	if recovered := attachConsoleRecovering(process, console); recovered != "write failed" {
		t.Fatalf("recovered = %v, want the panic of the console's Write", recovered)
	}
	console.expectRestored(t)
}

func TestAttachConsoleRestoresTheConsoleAndPanicsAgainWhenReadingTheInputPanics(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.holdUntilClosed()
	}))
	console := newScriptedConsole(t)
	console.readPanic = "read failed"

	if recovered := attachConsoleRecovering(process, console); recovered != "read failed" {
		t.Fatalf("recovered = %v, want the panic of the console's Read", recovered)
	}
	console.expectRestored(t)
}

func TestAttachConsoleDoesNotRepeatOutputAcrossAReconnect(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("pty", "a", 1)
			f.drop()
		}),
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.chunk("pty", "a", 1)
			f.chunk("pty", "b", 2)
			f.exited(0, "")
		}),
	)
	console := newScriptedConsole(t)

	result := receive(t, attachConsoleInBackground(context.Background(), process, console))

	if result.err != nil {
		t.Fatal(result.err)
	}
	if got := console.text(); got != "ab" {
		t.Fatalf("console output = %q, want %q", got, "ab")
	}
}

func TestAttachConsoleRefusesAProcessWithoutAPTYAtItsFirstOutput(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("stdout", "x", 1)
		f.holdUntilClosed()
	}))
	console := newScriptedConsole(t)

	result := receive(t, attachConsoleInBackground(context.Background(), process, console))

	if !errors.Is(result.err, sandbox.ErrNoPTY) {
		t.Fatalf("err = %v, want ErrNoPTY", result.err)
	}
	if got := console.text(); got != "" {
		t.Fatalf("console output = %q, want none", got)
	}
	console.expectRestored(t)
}

func TestAttachConsoleSendsCloseStdinAtTheEndOfTheConsoleInput(t *testing.T) {
	frames := make(chan map[string]any, 1)
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.readFrame()
		frames <- frameValue(t, f.readFrame())
		f.exited(0, "")
	}))
	console := newScriptedConsole(t)

	results := attachConsoleInBackground(context.Background(), process, console)
	_ = console.keyboard.Close()

	if got, want := receive(t, frames), map[string]any{"close_stdin": true}; !reflect.DeepEqual(got, want) {
		t.Fatalf("frame = %v, want %v", got, want)
	}
	if result := receive(t, results); result.err != nil {
		t.Fatal(result.err)
	}
}

func TestAttachConsoleLeavesTheConsoleAloneWhenTheAttachIsRefused(t *testing.T) {
	notFound := func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusNotFound, errorEnvelope("not_found", ""))
	}
	process, _ := newInteractAPI(t, interactConfig{processRead: notFound}, answerHandshakeWith(http.StatusNotFound, errorEnvelope("not_found", "")))
	console := newScriptedConsole(t)

	result := receive(t, attachConsoleInBackground(context.Background(), process, console))

	if !errors.Is(result.err, sandbox.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", result.err)
	}
	if got := console.rawModeEntries(); got != 0 {
		t.Fatalf("raw mode entered %d times, want 0", got)
	}
}

func TestAttachConsoleEndsWithTheErrorOfEnteringRawMode(t *testing.T) {
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.holdUntilClosed()
	}))
	errRaw := errors.New("not a terminal")
	console := newScriptedConsole(t)
	console.rawErr = errRaw

	result := receive(t, attachConsoleInBackground(context.Background(), process, console))

	if !errors.Is(result.err, errRaw) {
		t.Fatalf("err = %v, want it to wrap %v", result.err, errRaw)
	}
}

func TestAttachConsoleAttachesTheSameConsoleAgainAfterItReturned(t *testing.T) {
	secondRunning := make(chan struct{})
	stdin := make(chan []byte, 1)
	process, _ := newInteractAPI(t, interactConfig{},
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.exited(0, "")
		}),
		acceptInteract(t, func(f *fakeInteract) {
			f.attach()
			f.readFrame()
			close(secondRunning)
			stdin <- f.stdinUntil(1)
			f.exited(0, "")
		}),
	)
	console := newScriptedConsole(t)

	if first := receive(t, attachConsoleInBackground(context.Background(), process, console)); first.err != nil {
		t.Fatal(first.err)
	}
	results := attachConsoleInBackground(context.Background(), process, console)
	receive(t, secondRunning)
	console.typeIn("x")

	if got := string(receive(t, stdin)); got != "x" {
		t.Fatalf("stdin = %q, want %q", got, "x")
	}
	if result := receive(t, results); result.err != nil {
		t.Fatal(result.err)
	}
	console.expectRestoredAfter(t, 2)
}

func TestAttachConsoleLeavesTheConsoleAsItWasWhenTheContextEndedBeforeTheAttach(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	process, _ := newInteractAPI(t, interactConfig{}, exitImmediately(t))
	console := newScriptedConsole(t)

	_, err := process.AttachConsole(ctx, console)

	if err == nil {
		t.Fatal("err = nil, want the error of the ended context")
	}
	if got := console.rawModeEntries(); got != 0 {
		t.Fatalf("raw mode entered %d times, want 0", got)
	}
}

func TestAttachConsoleGoesOnAfterTheEndOfTheConsoleInputUntilTheProcessExits(t *testing.T) {
	frames := make(chan map[string]any, 1)
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.readFrame()
		frames <- frameValue(t, f.readFrame())
		f.chunk("pty", "after", 1)
		f.exited(4, "")
	}))
	console := newScriptedConsole(t)

	results := attachConsoleInBackground(context.Background(), process, console)
	_ = console.keyboard.Close()

	if got, want := receive(t, frames), map[string]any{"close_stdin": true}; !reflect.DeepEqual(got, want) {
		t.Fatalf("frame = %v, want %v", got, want)
	}
	result := receive(t, results)
	if want := (sandbox.ProcessExit{ExitCode: 4}); result.err != nil || result.exit != want {
		t.Fatalf("AttachConsole = %+v, %v; want %+v", result.exit, result.err, want)
	}
	if got := console.text(); got != "after" {
		t.Fatalf("console output = %q, want %q", got, "after")
	}
}

const consoleChildEnv = "SDK_TEST_CONSOLE_CHILD"

func inConsoleChild() bool { return os.Getenv(consoleChildEnv) != "" }

// runConsoleChild runs the calling test again in a child process whose standard input is input and whose standard output is a pipe, and returns that output once the child passed.
func runConsoleChild(t *testing.T, input string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*fakeSafetyTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
	cmd.Env = append(os.Environ(), consoleChildEnv+"=1")
	cmd.Stdin = strings.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("child %s: %v\nstdout:\n%s\nstderr:\n%s", t.Name(), err, stdout.String(), stderr.String())
	}
	return stdout.String()
}

// runCrashingConsoleChild runs the calling test again in a child process and returns its standard error once the child failed.
func runCrashingConsoleChild(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*fakeSafetyTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
	cmd.Env = append(os.Environ(), consoleChildEnv+"=1")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		t.Fatalf("child %s passed, want it to crash\nstderr:\n%s", t.Name(), stderr.String())
	}
	return stderr.String()
}

func TestAttachConsoleLeavesAPanicOfACustomConsoleReadUnrecoveredWhenNoAttachIsRunning(t *testing.T) {
	const panicValue = "console read failed after the attach"
	if !inConsoleChild() {
		if stderr := runCrashingConsoleChild(t); !strings.Contains(stderr, "panic: "+panicValue) {
			t.Fatalf("child stderr = %q, want the panic of the console's Read", stderr)
		}
		return
	}
	console := newSignallingConsole(t)
	console.panicAfterRead = panicValue
	process, _ := newInteractAPI(t, interactConfig{}, exitOnceReading(t, console.reading))
	if result := receive(t, attachConsoleInBackground(context.Background(), process, console)); result.err != nil {
		t.Fatal(result.err)
	}

	if _, err := console.keyboard.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}

	<-time.After(fakeSafetyTimeout)
	t.Fatal("the program is still running after the panic of the console's Read")
}

func TestCurrentConsoleSizeIs24RowsAnd80ColumnsWhenStandardOutputIsNotATerminal(t *testing.T) {
	if !inConsoleChild() {
		runConsoleChild(t, "")
		return
	}
	if got, want := sandbox.CurrentConsole().Size(), (sandbox.ProcessTerminalSize{Rows: 24, Cols: 80}); got != want {
		t.Fatalf("Size() = %+v, want %+v", got, want)
	}
}

func TestCurrentConsoleMakeRawChangesNothingWhenStandardInputIsNotATerminal(t *testing.T) {
	if !inConsoleChild() {
		runConsoleChild(t, "")
		return
	}
	restore, err := sandbox.CurrentConsole().MakeRaw()
	if err != nil {
		t.Fatalf("MakeRaw: %v", err)
	}
	if err := restore(); err != nil {
		t.Fatalf("restore: %v", err)
	}
}

func TestAttachConsoleCopiesPipedStandardInputAndOutputOfCurrentConsole(t *testing.T) {
	if !inConsoleChild() {
		if got := runConsoleChild(t, "ls; exit\n"); !strings.Contains(got, "listing") {
			t.Fatalf("child output = %q, want it to contain the process output", got)
		}
		return
	}
	stdin := make(chan []byte, 1)
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.readFrame()
		stdin <- f.stdinUntil(len("ls; exit\n"))
		if got := frameValue(t, f.readFrame()); !reflect.DeepEqual(got, map[string]any{"close_stdin": true}) {
			t.Errorf("frame after stdin = %v, want close_stdin", got)
		}
		f.chunk("pty", "listing", 1)
		f.exited(0, "")
	}))

	exit, err := process.AttachConsole(context.Background(), sandbox.CurrentConsole())

	if err != nil || exit != (sandbox.ProcessExit{}) {
		t.Fatalf("AttachConsole = %+v, %v; want exit code 0", exit, err)
	}
	if got := string(receive(t, stdin)); got != "ls; exit\n" {
		t.Fatalf("stdin = %q, want %q", got, "ls; exit\n")
	}
}

func TestAttachConsoleRefusesAConsoleThatIsNotComparableBeforeAttaching(t *testing.T) {
	console := newScriptedConsole(t)
	process, server := newInteractAPI(t, interactConfig{})

	_, err := process.AttachConsole(context.Background(), uncomparableConsole{scriptedConsole: console})

	if err == nil || !strings.Contains(err.Error(), "comparable") {
		t.Fatalf("err = %v, want an error saying a Console must be comparable", err)
	}
	if got := server.handshakeCount(); got != 0 {
		t.Fatalf("%d handshakes, want 0", got)
	}
	if got := console.rawModeEntries(); got != 0 {
		t.Fatalf("raw mode entered %d times, want 0", got)
	}
}

func TestAttachConsoleSendsASizeThatChangedBeforeItsResizesWereRegistered(t *testing.T) {
	console := &sizeChangingConsole{scriptedConsole: newScriptedConsole(t)}
	changed := make(chan struct{}, 1)
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		want := map[string]any{"resize": map[string]any{"rows": float64(30), "cols": float64(100)}}
		for {
			frame := f.readFrame()
			if frame == nil {
				return
			}
			if reflect.DeepEqual(frameValue(t, frame), want) {
				break
			}
		}
		changed <- struct{}{}
		f.exited(0, "")
	}))

	results := attachConsoleInBackground(context.Background(), process, console)

	receive(t, changed)
	if result := receive(t, results); result.err != nil {
		t.Fatal(result.err)
	}
}

func TestAttachConsoleTreatsANilRestoreAsNothingToRestore(t *testing.T) {
	console := nothingToRestoreConsole{newScriptedConsole(t)}
	process, _ := newInteractAPI(t, interactConfig{}, exitImmediately(t))

	result := receive(t, attachConsoleInBackground(context.Background(), process, console))

	if result.err != nil || result.exit != (sandbox.ProcessExit{}) {
		t.Fatalf("AttachConsole = %+v, %v; want exit code 0", result.exit, result.err)
	}
}

func TestAttachConsoleEndsWithTheErrorOfWritingTheOutputAndRestoresTheConsole(t *testing.T) {
	console := newScriptedConsole(t)
	errWrite := errors.New("console gone")
	console.writeErr = errWrite
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("pty", "a", 1)
		f.holdUntilClosed()
	}))

	result := receive(t, attachConsoleInBackground(context.Background(), process, console))

	if !errors.Is(result.err, errWrite) {
		t.Fatalf("err = %v, want the write error", result.err)
	}
	console.expectRestored(t)
}

func TestAttachConsoleEndsWithTheErrorOfReadingTheInputAndRestoresTheConsole(t *testing.T) {
	console := newScriptedConsole(t)
	errRead := errors.New("keyboard gone")
	console.readErr = errRead
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.holdUntilClosed()
	}))

	result := receive(t, attachConsoleInBackground(context.Background(), process, console))

	if !errors.Is(result.err, errRead) {
		t.Fatalf("err = %v, want the read error", result.err)
	}
	console.expectRestored(t)
}

const leakCheckConsoles = 20

const leakCheckLabel = "console-leak-check"

func TestAttachConsoleKeepsNothingForACustomConsoleWhoseReadFailsAfterTheAttach(t *testing.T) {
	expectNothingKeptAfterAttaching(t, func(_ *testing.T, console *signallingConsole) {
		_ = console.keyboard.CloseWithError(errors.New("connection closed"))
	})
}

func TestAttachConsoleKeepsNothingForACustomConsoleTypedIntoAfterTheAttach(t *testing.T) {
	expectNothingKeptAfterAttaching(t, func(t *testing.T, console *signallingConsole) {
		if _, err := console.keyboard.Write([]byte("late")); err != nil {
			t.Fatal(err)
		}
	})
}

// expectNothingKeptAfterAttaching fails unless, once afterAttach ran on every console and the fakes are closed, every console can be garbage collected
// and no goroutine started during an attach remains: a goroutine blocked on a channel nothing else reaches does not keep a console from being collected.
func expectNothingKeptAfterAttaching(t *testing.T, afterAttach func(*testing.T, *signallingConsole)) {
	t.Helper()
	collected := make(chan struct{}, leakCheckConsoles)
	attaches := pprof.Labels(leakCheckLabel, t.Name())
	t.Run("attach every console", func(t *testing.T) {
		for range leakCheckConsoles {
			attachThenForget(t, attaches, collected, afterAttach)
		}
	})
	deadline := time.After(fakeSafetyTimeout)
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for remaining := leakCheckConsoles; remaining > 0 || goroutineLabelled(t.Name()); {
		runtime.GC()
		select {
		case <-collected:
			remaining--
		case <-poll.C:
		case <-deadline:
			t.Fatalf("after their attach returned, %d of %d consoles are still referenced; a goroutine started by an attach remains: %v",
				remaining, leakCheckConsoles, goroutineLabelled(t.Name()))
		}
	}
}

func attachThenForget(t *testing.T, attaches pprof.LabelSet, collected chan<- struct{}, afterAttach func(*testing.T, *signallingConsole)) {
	t.Helper()
	console := newSignallingConsole(t)
	runtime.AddCleanup(console, func(collected chan<- struct{}) { collected <- struct{}{} }, collected)
	process, _ := newInteractAPI(t, interactConfig{}, exitOnceReading(t, console.reading))
	var err error
	pprof.Do(context.Background(), attaches, func(ctx context.Context) {
		_, err = process.AttachConsole(ctx, console)
	})
	if err != nil {
		t.Fatal(err)
	}
	afterAttach(t, console)
}

func goroutineLabelled(test string) bool {
	var profile strings.Builder
	_ = pprof.Lookup("goroutine").WriteTo(&profile, 1)
	return strings.Contains(profile.String(), fmt.Sprintf("%q:%q", leakCheckLabel, test))
}

func TestAttachConsoleHandsTheReadInFlightToTheNextAttachOnTheSameConsole(t *testing.T) {
	console := newSignallingConsole(t)
	secondRunning := make(chan struct{})
	stdin := make(chan []byte, 1)
	process, _ := newInteractAPI(t, interactConfig{}, exitOnceReading(t, console.reading), acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.readFrame()
		close(secondRunning)
		stdin <- f.stdinUntil(len("first second"))
		f.exited(0, "")
	}))
	if first := receive(t, attachConsoleInBackground(context.Background(), process, console)); first.err != nil {
		t.Fatal(first.err)
	}

	second := attachConsoleInBackground(context.Background(), process, console)
	receive(t, secondRunning)
	for _, typed := range []string{"first ", "second"} {
		if _, err := console.keyboard.Write([]byte(typed)); err != nil {
			t.Fatal(err)
		}
	}

	if got := string(receive(t, stdin)); got != "first second" {
		t.Fatalf("stdin of the second attach = %q, want %q", got, "first second")
	}
	if result := receive(t, second); result.err != nil {
		t.Fatal(result.err)
	}
	if console.overlapped.Load() {
		t.Fatal("the console's Read was called while another was in flight")
	}
}

func TestAttachConsoleRefusesAProcessWhoseFirstOutputIsOnStderr(t *testing.T) {
	console := newScriptedConsole(t)
	process, _ := newInteractAPI(t, interactConfig{}, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("stderr", "x", 1)
		f.holdUntilClosed()
	}))

	result := receive(t, attachConsoleInBackground(context.Background(), process, console))

	if !errors.Is(result.err, sandbox.ErrNoPTY) {
		t.Fatalf("err = %v, want ErrNoPTY", result.err)
	}
	if got := console.text(); got != "" {
		t.Fatalf("console output = %q, want nothing", got)
	}
	console.expectRestored(t)
}

func TestStandardInputOfAConsoleTurnsAZeroByteEndOfInputIntoCtrlZ(t *testing.T) {
	p := make([]byte, 8)

	n, err := sandbox.ReadKeepingCtrlZForTest(func([]byte) (int, error) { return 0, io.EOF }, true, p)

	if err != nil || n != 1 || p[0] != 0x1A {
		t.Fatalf("read = %d, %v, first byte %#x; want 1, nil, 0x1a", n, err, p[0])
	}
}

func TestStandardInputOfAPipeKeepsItsEndOfInput(t *testing.T) {
	n, err := sandbox.ReadKeepingCtrlZForTest(func([]byte) (int, error) { return 0, io.EOF }, false, make([]byte, 8))

	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("read = %d, %v; want 0, io.EOF", n, err)
	}
}
