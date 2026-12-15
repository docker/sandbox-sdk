package sandbox_test

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func TestRunWithTheWithProcessConsoleOptionLeavesTheConsoleInCmdConsole(t *testing.T) {
	handle, _ := consoleSandbox(t, attachThenExit)
	console := newScriptedConsole(t)
	cmd := handle.Command("sh")

	_ = cmd.Run(context.Background(), sandbox.WithProcessConsole(console))

	if cmd.Console != sandbox.Console(console) {
		t.Fatalf("Console = %v, want the console passed to WithProcessConsole", cmd.Console)
	}
}

func TestStartWithTheWithProcessConsoleOptionStartsOnAPTYOfTheConsoleSizeWithTerm(t *testing.T) {
	handle, server := consoleSandbox(t, attachThenExit)
	console := newScriptedConsole(t)
	console.size = sandbox.ProcessTerminalSize{Rows: 31, Cols: 97}

	process, err := handle.Command("sh").Start(context.Background(), sandbox.WithProcessConsole(console))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := process.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}

	want := map[string]any{
		"cmd": []any{"sh"}, "env": map[string]any{"TERM": "xterm-256color"},
		"pty": map[string]any{"initial_size": map[string]any{"rows": float64(31), "cols": float64(97)}},
	}
	if got := decodeBody(t, startRequest(t, server.log).body); !reflect.DeepEqual(got, want) {
		t.Fatalf("start body = %v, want %v", got, want)
	}
}

func TestWithProcessPTYBesideWithProcessConsoleSetsTheInitialSizeInEitherOrder(t *testing.T) {
	size := sandbox.ProcessTerminalSize{Rows: 40, Cols: 120}
	orders := map[string][]sandbox.ProcessOption{
		"WithProcessConsole first": {sandbox.WithProcessConsole(newScriptedConsole(t)), sandbox.WithProcessPTY(size)},
		"WithProcessPTY first":     {sandbox.WithProcessPTY(size), sandbox.WithProcessConsole(newScriptedConsole(t))},
	}
	for name, opts := range orders {
		t.Run(name, func(t *testing.T) {
			handle, server := consoleSandbox(t, attachThenExit)

			process, err := handle.Command("sh").Start(context.Background(), opts...)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := process.Wait(context.Background()); err != nil {
				t.Fatal(err)
			}

			want := map[string]any{"initial_size": map[string]any{"rows": float64(40), "cols": float64(120)}}
			if got := decodeBody(t, startRequest(t, server.log).body)["pty"]; !reflect.DeepEqual(got, want) {
				t.Fatalf("pty = %v, want %v", got, want)
			}
		})
	}
}

func TestRunWithTheWithProcessConsoleOptionWritesTheOutputSendsTheInputAndRestoresTheConsole(t *testing.T) {
	stdin := make(chan []byte, 1)
	handle, _ := consoleSandbox(t, func(f *fakeInteract) {
		f.attach()
		f.readFrame()
		stdin <- f.stdinUntil(len("ls\r"))
		f.chunk("pty", "hi", 1)
		f.exited(3, "exited")
	})
	console := newScriptedConsole(t)
	runErr := make(chan error, 1)
	go func() {
		runErr <- handle.Command("sh").Run(context.Background(), sandbox.WithProcessConsole(console))
	}()

	console.typeIn("ls\r")

	if got := string(receive(t, stdin)); got != "ls\r" {
		t.Fatalf("stdin = %q, want %q", got, "ls\r")
	}
	var exitErr *sandbox.ExitError
	if err := receive(t, runErr); !errors.As(err, &exitErr) || exitErr.ProcessExit != exitedThree {
		t.Fatalf("err = %v, want an *ExitError of %+v", err, exitedThree)
	}
	if got := console.text(); got != "hi" {
		t.Fatalf("console output = %q, want %q", got, "hi")
	}
	console.expectRestored(t)
}

func TestWaitOnAProcessStartedWithTheWithProcessConsoleOptionReturnsTheExitOnceTheConsoleIsRestored(t *testing.T) {
	handle, _ := consoleSandbox(t, attachThenExit)
	console := newScriptedConsole(t)

	process, err := handle.Command("sh").Start(context.Background(), sandbox.WithProcessConsole(console))
	if err != nil {
		t.Fatal(err)
	}
	exit, err := process.Wait(context.Background())

	if err != nil || exit != exitedThree {
		t.Fatalf("Wait = %+v, %v; want %+v", exit, err, exitedThree)
	}
	console.expectRestored(t)
}

func TestWithProcessConsoleReplacesTheConsoleTheCmdHolds(t *testing.T) {
	handle, _ := consoleSandbox(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("pty", "hi", 1)
		f.exited(3, "exited")
	})
	held, passed := newScriptedConsole(t), newScriptedConsole(t)
	cmd := onConsole(handle, held)

	_ = cmd.Run(context.Background(), sandbox.WithProcessConsole(passed))

	if cmd.Console != sandbox.Console(passed) {
		t.Fatalf("Console = %v, want the console passed to WithProcessConsole", cmd.Console)
	}
	if got := passed.text(); got != "hi" {
		t.Fatalf("output of the console passed = %q, want %q", got, "hi")
	}
	passed.expectRestored(t)
	if got := held.rawModeEntries(); got != 0 {
		t.Fatalf("the replaced console entered raw mode %d times, want 0", got)
	}
}

func TestWithProcessConsolePassedTwiceBindsTheLastConsole(t *testing.T) {
	handle, _ := consoleSandbox(t, attachThenExit)
	first, last := newScriptedConsole(t), newScriptedConsole(t)

	_ = handle.Command("sh").Run(context.Background(), sandbox.WithProcessConsole(first), sandbox.WithProcessConsole(last))

	last.expectRestored(t)
	if got := first.rawModeEntries(); got != 0 {
		t.Fatalf("the first console entered raw mode %d times, want 0", got)
	}
}

func TestWithProcessConsoleOfNilClearsTheConsoleTheCmdHoldsAndRunsAPlainCommand(t *testing.T) {
	handle, server := consoleSandbox(t, attachThenExit)
	held := newScriptedConsole(t)
	cmd := onConsole(handle, held)

	var exitErr *sandbox.ExitError
	if err := cmd.Run(context.Background(), sandbox.WithProcessConsole(nil)); !errors.As(err, &exitErr) || exitErr.ProcessExit != exitedThree {
		t.Fatalf("err = %v, want an *ExitError of %+v", err, exitedThree)
	}

	if cmd.Console != nil {
		t.Fatalf("Console = %v, want nil", cmd.Console)
	}
	if _, onPTY := decodeBody(t, startRequest(t, server.log).body)["pty"]; onPTY {
		t.Fatalf("start %s with a pty, want a plain command", startRequest(t, server.log).body)
	}
	if got := held.rawModeEntries(); got != 0 {
		t.Fatalf("the cleared console entered raw mode %d times, want 0", got)
	}
}

func TestOutputAndCombinedOutputWithTheWithProcessConsoleOptionAreRefusedAsConsoleIsSetBeforeAnyRequest(t *testing.T) {
	handle, server := consoleSandbox(t)
	opt := sandbox.WithProcessConsole(newScriptedConsole(t))

	_, errOutput := handle.Command("sh").Output(context.Background(), opt)
	_, errCombined := handle.Command("sh").CombinedOutput(context.Background(), opt)

	for name, err := range map[string]error{"Output": errOutput, "CombinedOutput": errCombined} {
		if !errors.Is(err, sandbox.ErrInvalidArgument) || !strings.Contains(err.Error(), "Console is set") {
			t.Errorf("%s err = %v, want ErrInvalidArgument for Console is set", name, err)
		}
	}
	if sent := processRequests(server.log); len(sent) != 0 {
		t.Fatalf("requests = %v", server.log.lines())
	}
}

func TestStdinBesideTheWithProcessConsoleOptionIsRefusedAsBesideConsoleBeforeAnyRequest(t *testing.T) {
	handle, server := consoleSandbox(t)
	opt := sandbox.WithProcessConsole(newScriptedConsole(t))
	cmd := handle.Command("sh")
	cmd.Stdin = &bytes.Buffer{}

	_, errStart := cmd.Start(context.Background(), opt)
	errRun := cmd.Run(context.Background(), opt)

	for name, err := range map[string]error{"Start": errStart, "Run": errRun} {
		if !errors.Is(err, sandbox.ErrInvalidArgument) || !strings.Contains(err.Error(), "Stdin is set beside Console") {
			t.Errorf("%s err = %v, want ErrInvalidArgument for Stdin beside Console", name, err)
		}
	}
	if sent := processRequests(server.log); len(sent) != 0 {
		t.Fatalf("requests = %v", server.log.lines())
	}
}

func TestWithProcessConsoleGivesACommandThatNeedsATerminalItsPseudoTerminal(t *testing.T) {
	handle, server := consoleSandbox(t, attachThenExit)
	cmd := handle.KitCommandsFrom(agentCommands).Interactive()

	var exitErr *sandbox.ExitError
	if err := cmd.Run(context.Background(), sandbox.WithProcessConsole(newScriptedConsole(t))); !errors.As(err, &exitErr) || exitErr.ProcessExit != exitedThree {
		t.Fatalf("err = %v, want an *ExitError of %+v", err, exitedThree)
	}

	if _, onPTY := decodeBody(t, startRequest(t, server.log).body)["pty"]; !onPTY {
		t.Fatalf("start %s without a pty", startRequest(t, server.log).body)
	}
}

func TestStartAndRunWithTheWithProcessConsoleOptionWhereInteractIsNotServedAreErrNotSupportedBeforeTheStart(t *testing.T) {
	features := strings.Replace(sliceFeaturesJSON, `"process.interact":{"served":true}`, `"process.interact":{"served":false}`, 1)
	handle, log := runSandboxWithFeatures(t, features, 200)
	opt := sandbox.WithProcessConsole(newScriptedConsole(t))

	_, errStart := handle.Command("sh").Start(context.Background(), opt)
	runErr := handle.Command("sh").Run(context.Background(), opt)

	if !errors.Is(errStart, sandbox.ErrNotSupported) || !errors.Is(runErr, sandbox.ErrNotSupported) {
		t.Fatalf("Start = %v, Run = %v; want both ErrNotSupported", errStart, runErr)
	}
	if requests := processRequests(log); len(requests) != 0 {
		t.Fatalf("requests = %v", log.lines())
	}
}
