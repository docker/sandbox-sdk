package sandbox_test

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	sandbox "github.com/docker/sandbox-sdk/go"
)

type consoleServer struct {
	log        *requestLog
	handshakes atomic.Int32
}

func consoleSandbox(t *testing.T, scripts ...func(*fakeInteract)) (*sandbox.Sandbox, *consoleServer) {
	t.Helper()
	server := &consoleServer{}
	api, log := newSandboxAPIWithFeatures(t, sliceFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v0/sandboxes/sbx1":
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e1"))
		case r.Method == http.MethodPost && r.URL.Path == "/v0/sandboxes/sbx1/processes":
			writeJSON(w, http.StatusCreated, processJSON("p1", "running", "pe1"))
		case r.Method == http.MethodGet && r.URL.Path == "/v0/sandboxes/sbx1/processes/p1":
			writeJSON(w, http.StatusOK, processJSON("p1", "exited", "pe2"))
		case r.Method == http.MethodGet && r.URL.Path == "/v0/sandboxes/sbx1/processes/p1/output":
			outputPage(``, "5", `{"exit_code":3,"reason":"exited"}`)(w)
		case r.Method == http.MethodPost && r.URL.Path == "/v0/sandboxes/sbx1/processes/p1/signal":
			writeJSON(w, http.StatusOK, `{"_info":"i"}`)
		case r.URL.Path == "/v0/sandboxes/sbx1/processes/p1/interact":
			n := int(server.handshakes.Add(1)) - 1
			if n >= len(scripts) {
				t.Errorf("unexpected handshake number %d", n+1)
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			acceptInteract(t, scripts[n])(w, r)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	server.log = log
	client := newClient(t, api, withToken("t"), sandbox.WithClientPollInterval(0))
	handle, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}
	return handle, server
}

func attachThenExit(f *fakeInteract) {
	f.attach()
	f.exited(3, "exited")
}

func attachAndHold(attached chan<- struct{}) func(*fakeInteract) {
	return func(f *fakeInteract) {
		f.attach()
		close(attached)
		f.holdUntilClosed()
	}
}

func startRequest(t *testing.T, log *requestLog) loggedRequest {
	t.Helper()
	for _, r := range log.all() {
		if r.String() == "POST /v0/sandboxes/sbx1/processes" {
			return r
		}
	}
	t.Fatalf("no start in %v", log.lines())
	return loggedRequest{}
}

func onConsole(handle *sandbox.Sandbox, console sandbox.Console) *sandbox.Cmd {
	cmd := handle.Command("sh")
	cmd.Console = console
	return cmd
}

func waitRecovering(process *sandbox.Process) (recovered any) {
	defer func() { recovered = recover() }()
	_, _ = process.Wait(context.Background())
	return nil
}

var exitedThree = sandbox.ProcessExit{ExitCode: 3, Reason: "exited"}

func TestRunWithAConsoleStartsOnAPTYOfTheConsoleSizeWithTermBindsItAndReturnsTheExitError(t *testing.T) {
	handle, server := consoleSandbox(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("pty", "hi", 1)
		f.exited(3, "exited")
	})
	console := newScriptedConsole(t)
	console.size = sandbox.ProcessTerminalSize{Rows: 31, Cols: 97}

	err := onConsole(handle, console).Run(context.Background())

	var exitErr *sandbox.ExitError
	if !errors.As(err, &exitErr) || exitErr.ProcessExit != exitedThree {
		t.Fatalf("err = %v, want an *ExitError of %+v", err, exitedThree)
	}
	if got := console.text(); got != "hi" {
		t.Fatalf("console output = %q, want %q", got, "hi")
	}
	console.expectRestored(t)
	want := map[string]any{
		"cmd": []any{"sh"}, "env": map[string]any{"TERM": "xterm-256color"},
		"pty": map[string]any{"initial_size": map[string]any{"rows": float64(31), "cols": float64(97)}},
	}
	if got := decodeBody(t, startRequest(t, server.log).body); !reflect.DeepEqual(got, want) {
		t.Fatalf("start body = %v, want %v", got, want)
	}
	if signals := signalsSent(t, server.log); len(signals) != 0 {
		t.Fatalf("signals = %v, want none", signals)
	}
}

func TestStartWithAConsoleAndWithProcessPTYStartsOnThePTYOfWithProcessPTY(t *testing.T) {
	handle, server := consoleSandbox(t, attachThenExit)

	process, err := onConsole(handle, newScriptedConsole(t)).Start(context.Background(), sandbox.WithProcessPTY(sandbox.ProcessTerminalSize{Rows: 40, Cols: 120}))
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
}

func TestWaitOnAProcessStartedWithAConsoleReturnsTheExitOnceTheConsoleIsRestored(t *testing.T) {
	handle, _ := consoleSandbox(t, attachThenExit)
	console := newScriptedConsole(t)

	process, err := onConsole(handle, console).Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	exit, err := process.Wait(context.Background())

	if err != nil || exit != exitedThree {
		t.Fatalf("Wait = %+v, %v; want %+v", exit, err, exitedThree)
	}
	console.expectRestored(t)
}

func TestWaitReturnsTheReadErrorOfTheConsoleThatEndedTheBindingOnEveryCall(t *testing.T) {
	handle, _ := consoleSandbox(t, func(f *fakeInteract) {
		f.attach()
		f.holdUntilClosed()
	})
	console := newScriptedConsole(t)
	console.readErr = errors.New("browser socket closed")

	process, err := onConsole(handle, console).Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, errFirst := process.Wait(context.Background())
	_, errSecond := process.Wait(context.Background())

	if !errors.Is(errFirst, console.readErr) || !errors.Is(errSecond, console.readErr) {
		t.Fatalf("Wait errors = %v, %v; want both to match the console's read error", errFirst, errSecond)
	}
	console.expectRestored(t)
}

func TestWaitRaisesAgainThePanicOfTheConsoleOfStart(t *testing.T) {
	handle, _ := consoleSandbox(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("pty", "a", 1)
		f.holdUntilClosed()
	})
	console := newScriptedConsole(t)
	console.writePanic = "write failed"

	process, err := onConsole(handle, console).Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if recovered := waitRecovering(process); recovered != "write failed" {
		t.Fatalf("recovered = %v, want the panic of the console's Write", recovered)
	}
	console.expectRestored(t)
}

func TestStartWithAConsoleRestoresItWhenItsContextEndsLeavesTheProcessRunningAndWaitThenReturnsTheExit(t *testing.T) {
	attached := make(chan struct{})
	handle, server := consoleSandbox(t, attachAndHold(attached))
	console := newScriptedConsole(t)
	ctx, cancel := context.WithCancel(context.Background())

	process, err := onConsole(handle, console).Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	receive(t, attached)
	cancel()
	exit, err := process.Wait(context.Background())

	if err != nil || exit != exitedThree {
		t.Fatalf("Wait = %+v, %v; want %+v", exit, err, exitedThree)
	}
	console.expectRestored(t)
	if signals := signalsSent(t, server.log); len(signals) != 0 {
		t.Fatalf("signals = %v, want none", signals)
	}
}

func TestAttachConsoleIsRefusedOnTheHandleWhileTheConsoleOfStartIsBound(t *testing.T) {
	attached := make(chan struct{})
	handle, server := consoleSandbox(t, attachAndHold(attached))
	console := newScriptedConsole(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	process, err := onConsole(handle, console).Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	receive(t, attached)
	_, err = process.AttachConsole(context.Background(), console)

	if !errors.Is(err, sandbox.ErrInvalidArgument) {
		t.Fatalf("err = %v, want one matching ErrInvalidArgument", err)
	}
	if got := server.handshakes.Load(); got != 1 {
		t.Fatalf("handshakes = %d, want only the one of Start", got)
	}
	cancel()
	if _, err := process.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestRunWithAConsoleKillsTheProcessOnceWhenItsContextEndsAndRestoresTheConsole(t *testing.T) {
	attached := make(chan struct{})
	handle, server := consoleSandbox(t, attachAndHold(attached))
	console := newScriptedConsole(t)
	ctx, cancel := context.WithCancel(context.Background())
	results := make(chan error, 1)

	go func() { results <- onConsole(handle, console).Run(ctx) }()
	receive(t, attached)
	cancel()
	err := receive(t, results)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if signals := signalsSent(t, server.log); !reflect.DeepEqual(signals, []string{"kill"}) {
		t.Fatalf("signals = %v, want one kill", signals)
	}
	console.expectRestored(t)
}

func TestRunWithAConsoleLeavesTheCmdUnchangedAndRunsAgain(t *testing.T) {
	handle, server := consoleSandbox(t, attachThenExit, attachThenExit)
	console := newScriptedConsole(t)
	cmd := onConsole(handle, console)
	cmd.Env = []string{"LANG=C.UTF-8"}

	for run := 1; run <= 2; run++ {
		var exitErr *sandbox.ExitError
		if err := cmd.Run(context.Background()); !errors.As(err, &exitErr) || exitErr.ExitCode != 3 {
			t.Fatalf("run %d: err = %v, want an *ExitError with code 3", run, err)
		}
	}

	if want := []string{"LANG=C.UTF-8"}; !reflect.DeepEqual(cmd.Env, want) || cmd.Console != sandbox.Console(console) {
		t.Fatalf("Cmd = Env %v, Console %v; want them unchanged", cmd.Env, cmd.Console)
	}
	if got := server.handshakes.Load(); got != 2 {
		t.Fatalf("handshakes = %d, want 2", got)
	}
	console.expectRestoredAfter(t, 2)
}

func TestStartAndRunWithAConsoleWhereInteractIsNotServedAreErrNotSupportedBeforeTheStart(t *testing.T) {
	features := strings.Replace(sliceFeaturesJSON, `"process.interact":{"served":true}`, `"process.interact":{"served":false}`, 1)
	handle, log := runSandboxWithFeatures(t, features, http.StatusOK)
	cmd := onConsole(handle, newScriptedConsole(t))

	_, errStart := cmd.Start(context.Background())
	runErr := cmd.Run(context.Background())

	if !errors.Is(errStart, sandbox.ErrNotSupported) || !errors.Is(runErr, sandbox.ErrNotSupported) {
		t.Fatalf("Start = %v, Run = %v; want both ErrNotSupported", errStart, runErr)
	}
	if requests := processRequests(log); len(requests) != 0 {
		t.Fatalf("requests = %v", log.lines())
	}
}

var errRestore = errors.New("terminal left raw")

type restoreFailingConsole struct{ *scriptedConsole }

func (c restoreFailingConsole) MakeRaw() (func() error, error) {
	restore, err := c.scriptedConsole.MakeRaw()
	if err != nil {
		return nil, err
	}
	return func() error {
		_ = restore()
		return errRestore
	}, nil
}

type heldRestoreConsole struct {
	*scriptedConsole
	restoring chan struct{}
	release   chan struct{}
}

func (c heldRestoreConsole) MakeRaw() (func() error, error) {
	restore, err := c.scriptedConsole.MakeRaw()
	if err != nil {
		return nil, err
	}
	return func() error {
		close(c.restoring)
		<-c.release
		return restore()
	}, nil
}

func TestWaitReturnsTheRestoreFailureOfTheConsoleWhenStartsContextEnded(t *testing.T) {
	attached := make(chan struct{})
	handle, _ := consoleSandbox(t, attachAndHold(attached))
	console := restoreFailingConsole{newScriptedConsole(t)}
	ctx, cancel := context.WithCancel(context.Background())

	process, err := onConsole(handle, console).Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	receive(t, attached)
	cancel()
	_, err = process.Wait(context.Background())

	if !errors.Is(err, errRestore) {
		t.Fatalf("err = %v, want the restore failure of the console", err)
	}
}

func TestWaitReturnsAReadErrorOfTheConsoleThatEndsTheBindingAsStartsContextEnds(t *testing.T) {
	handle, _ := consoleSandbox(t, func(f *fakeInteract) {
		f.attach()
		f.holdUntilClosed()
	})
	scripted := newScriptedConsole(t)
	scripted.readErr = errors.New("browser socket closed")
	console := heldRestoreConsole{scriptedConsole: scripted, restoring: make(chan struct{}), release: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())

	process, err := onConsole(handle, console).Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	receive(t, console.restoring)
	cancel()
	close(console.release)
	_, err = process.Wait(context.Background())

	if !errors.Is(err, scripted.readErr) {
		t.Fatalf("err = %v, want the console's read error", err)
	}
	scripted.expectRestored(t)
}

func TestWaitReturnsErrNoPTYWhenTheProcessOfStartHasNoPTY(t *testing.T) {
	handle, _ := consoleSandbox(t, func(f *fakeInteract) {
		f.attach()
		f.chunk("stdout", "x", 1)
		f.holdUntilClosed()
	})
	console := newScriptedConsole(t)

	process, err := onConsole(handle, console).Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, err = process.Wait(context.Background())

	if !errors.Is(err, sandbox.ErrNoPTY) {
		t.Fatalf("err = %v, want ErrNoPTY", err)
	}
	console.expectRestored(t)
}

func TestWaitWhoseContextEndsBeforeTheBindingReturnsItsErrorAndALaterWaitReturnsTheExit(t *testing.T) {
	attached := make(chan struct{})
	release := make(chan struct{})
	handle, _ := consoleSandbox(t, func(f *fakeInteract) {
		f.attach()
		close(attached)
		<-release
		f.exited(3, "exited")
	})
	console := newScriptedConsole(t)

	process, err := onConsole(handle, console).Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	receive(t, attached)
	waitCtx, endWait := context.WithCancel(context.Background())
	endWait()
	_, errEarly := process.Wait(waitCtx)
	close(release)
	exit, err := process.Wait(context.Background())

	if !errors.Is(errEarly, context.Canceled) {
		t.Fatalf("first Wait err = %v, want context.Canceled", errEarly)
	}
	if err != nil || exit != exitedThree {
		t.Fatalf("second Wait = %+v, %v; want %+v", exit, err, exitedThree)
	}
	console.expectRestored(t)
}
