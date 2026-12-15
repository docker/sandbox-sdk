package sandbox_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	sandbox "github.com/docker/sandbox-sdk/go"
)

var errWriter = errors.New("writer refused")

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

type cancellingWriter struct{ cancel context.CancelFunc }

func (w cancellingWriter) Write(p []byte) (int, error) {
	w.cancel()
	return len(p), nil
}

func runSandboxWithFeatures(t *testing.T, features string, signalStatus int, handshakes ...http.HandlerFunc) (*sandbox.Sandbox, *requestLog) {
	t.Helper()
	interact := handshakesInOrder(t, handshakes...)
	api, log := newSandboxAPIWithFeatures(t, features, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v0/sandboxes/sbx1":
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e1"))
		case r.Method == http.MethodPost && r.URL.Path == "/v0/sandboxes/sbx1/processes":
			writeJSON(w, http.StatusCreated, processJSON("p1", "running", "pe1"))
		case r.Method == http.MethodGet && r.URL.Path == "/v0/sandboxes/sbx1/processes/p1":
			writeJSON(w, http.StatusOK, processJSON("p1", "running", "pe1"))
		case r.Method == http.MethodGet && r.URL.Path == "/v0/sandboxes/sbx1/processes/p1/interact":
			interact(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/v0/sandboxes/sbx1/processes/p1/signal":
			if signalStatus == http.StatusOK {
				writeJSON(w, http.StatusOK, `{"_info":"i"}`)
				return
			}
			writeJSON(w, signalStatus, errorEnvelope("internal", ""))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	client := newClient(t, api, withToken("t"), sandbox.WithClientPollInterval(time.Hour),
		sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 3, MaxDelay: time.Hour}))
	handle, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}
	return handle, log
}

func runSandbox(t *testing.T, handshakes ...http.HandlerFunc) (*sandbox.Sandbox, *requestLog) {
	t.Helper()
	return runSandboxWithFeatures(t, sliceFeaturesJSON, http.StatusOK, handshakes...)
}

type sessionStep func(*fakeInteract)

func attachedSession(t *testing.T, steps ...sessionStep) http.HandlerFunc {
	return acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		for _, step := range steps {
			step(f)
		}
	})
}

func chunkStep(stream, data string, sequence int) sessionStep {
	return func(f *fakeInteract) { f.chunk(stream, data, sequence) }
}

func exitedStep(code int, reason string) sessionStep {
	return func(f *fakeInteract) { f.exited(code, reason) }
}

func failureStep(code, reason, message string) sessionStep {
	return func(f *fakeInteract) { f.failure(code, reason, message) }
}

func dropStep(f *fakeInteract) { f.drop() }

func holdStep(f *fakeInteract) { f.holdUntilClosed() }

func signalsSent(t *testing.T, log *requestLog) []string {
	t.Helper()
	var signals []string
	for _, r := range processRequests(log) {
		if strings.HasSuffix(r.path, "/signal") {
			signals = append(signals, decodeBody(t, r.body)["signal"].(string))
		}
	}
	return signals
}

func stdoutThenExit(t *testing.T, code int, reason string) http.HandlerFunc {
	return attachedSession(t, chunkStep("stdout", "a", 1), exitedStep(code, reason))
}

func TestRunWritesEachStreamToItsWriterAndSendsNoSignal(t *testing.T) {
	handle, log := runSandbox(t, attachedSession(t, chunkStep("stdout", "a", 1), chunkStep("stderr", "b", 2), exitedStep(0, "")))
	var stdout, stderr bytes.Buffer
	cmd := handle.Command("sh")
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	err := cmd.Run(context.Background())

	if err != nil || stdout.String() != "a" || stderr.String() != "b" {
		t.Fatalf("err = %v, stdout = %q, stderr = %q", err, stdout.String(), stderr.String())
	}
	if signals := signalsSent(t, log); len(signals) != 0 {
		t.Fatalf("signals = %v", signals)
	}
}

func TestRunWithOneWriterForBothStreamsKeepsTheOrderReceived(t *testing.T) {
	handle, _ := runSandbox(t, attachedSession(t, chunkStep("stdout", "a", 1), chunkStep("stderr", "b", 2), chunkStep("stdout", "c", 3), exitedStep(0, "")))
	var both bytes.Buffer
	cmd := handle.Command("sh")
	cmd.Stdout, cmd.Stderr = &both, &both

	if err := cmd.Run(context.Background()); err != nil || both.String() != "abc" {
		t.Fatalf("err = %v, output = %q", err, both.String())
	}
}

func TestRunWithNilWritersDiscardsTheOutput(t *testing.T) {
	handle, _ := runSandbox(t, attachedSession(t, chunkStep("stdout", "a", 1), chunkStep("stderr", "b", 2), exitedStep(0, "")))

	if err := handle.Command("sh").Run(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestRunNonZeroExitIsAnExitErrorWithCodeAndReason(t *testing.T) {
	handle, _ := runSandbox(t, attachedSession(t, exitedStep(3, "exited")))

	err := handle.Command("sh").Run(context.Background())

	var exitErr *sandbox.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode != 3 || exitErr.Reason != "exited" || exitErr.Stderr != nil {
		t.Fatalf("err = %v", err)
	}
	if want := "sandbox: process exited with code 3 (exited)"; err.Error() != want {
		t.Fatalf("message = %q, want %q", err.Error(), want)
	}
}

func TestRunSendsTheProcessOptionsAndAnIdempotencyKey(t *testing.T) {
	handle, log := runSandbox(t, attachedSession(t, exitedStep(0, "")))

	err := handle.Command("sh").Run(context.Background(), sandbox.WithProcessLabel("build"), sandbox.WithProcessTag("s1"),
		sandbox.WithProcessPTY(sandbox.ProcessTerminalSize{Rows: 24, Cols: 80}), sandbox.WithIdempotencyKey("k1"))

	if err != nil {
		t.Fatal(err)
	}
	start := processRequests(log)[0]
	want := map[string]any{
		"cmd": []any{"sh"}, "label": "build", "tag": "s1", "env": map[string]any{"TERM": "xterm-256color"},
		"pty": map[string]any{"initial_size": map[string]any{"rows": float64(24), "cols": float64(80)}},
	}
	if got := decodeBody(t, start.body); !reflect.DeepEqual(got, want) {
		t.Fatalf("body = %v, want %v", got, want)
	}
	if got := start.header.Get("Idempotency-Key"); got != "k1" {
		t.Fatalf("Idempotency-Key = %q", got)
	}
}

func TestRunSendsThePTYStreamToStdout(t *testing.T) {
	handle, _ := runSandbox(t, attachedSession(t, chunkStep("pty", "a", 1), exitedStep(0, "")))
	var stdout, stderr bytes.Buffer
	cmd := handle.Command("sh")
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	if err := cmd.Run(context.Background()); err != nil || stdout.String() != "a" || stderr.Len() != 0 {
		t.Fatalf("err = %v, stdout = %q, stderr = %q", err, stdout.String(), stderr.String())
	}
}

func TestRunWriterErrorReturnsItAndSendsOneKill(t *testing.T) {
	handle, log := runSandbox(t, stdoutThenExit(t, 0, ""))
	cmd := handle.Command("sh")
	cmd.Stdout = failingWriter{errWriter}

	err := cmd.Run(context.Background())

	if !errors.Is(err, errWriter) {
		t.Fatalf("err = %v, want the writer's error", err)
	}
	if signals := signalsSent(t, log); !reflect.DeepEqual(signals, []string{"kill"}) {
		t.Fatalf("signals = %v", signals)
	}
}

func TestRunShortWriteIsErrShortWriteAndSendsOneKill(t *testing.T) {
	handle, log := runSandbox(t, stdoutThenExit(t, 0, ""))
	cmd := handle.Command("sh")
	cmd.Stdout = shortWriter{}

	err := cmd.Run(context.Background())

	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("err = %v, want io.ErrShortWrite", err)
	}
	if signals := signalsSent(t, log); !reflect.DeepEqual(signals, []string{"kill"}) {
		t.Fatalf("signals = %v", signals)
	}
}

func TestRunContextEndedWhileFollowingReturnsTheContextErrorAndSendsOneKill(t *testing.T) {
	handle, log := runSandbox(t, attachedSession(t, chunkStep("stdout", "a", 1), holdStep))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := handle.Command("sh")
	cmd.Stdout = cancellingWriter{cancel}

	err := cmd.Run(ctx)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if signals := signalsSent(t, log); !reflect.DeepEqual(signals, []string{"kill"}) {
		t.Fatalf("signals = %v", signals)
	}
}

func TestRunLostOutputIsErrOutputLostAndSendsOneKill(t *testing.T) {
	handle, log := runSandbox(t,
		attachedSession(t, chunkStep("stdout", "a", 1), dropStep),
		attachedSession(t, failureStep("failed_precondition", "", "gone")))

	err := handle.Command("sh").Run(context.Background())

	if !errors.Is(err, sandbox.ErrOutputLost) {
		t.Fatalf("err = %v, want ErrOutputLost", err)
	}
	if signals := signalsSent(t, log); !reflect.DeepEqual(signals, []string{"kill"}) {
		t.Fatalf("signals = %v", signals)
	}
}

func TestRunFailedKillDoesNotReplaceTheError(t *testing.T) {
	handle, _ := runSandboxWithFeatures(t, sliceFeaturesJSON, http.StatusInternalServerError, stdoutThenExit(t, 0, ""))
	cmd := handle.Command("sh")
	cmd.Stdout = failingWriter{errWriter}

	err := cmd.Run(context.Background())

	if !errors.Is(err, errWriter) || errors.Is(err, sandbox.ErrInternal) {
		t.Fatalf("err = %v, want the writer's error alone", err)
	}
}

func TestRunWhereSignalIsNotServedSendsNoKill(t *testing.T) {
	features := strings.Replace(sliceFeaturesJSON, `"process.signal":{"served":true}`, `"process.signal":{"served":false}`, 1)
	handle, log := runSandboxWithFeatures(t, features, http.StatusOK, stdoutThenExit(t, 0, ""))
	cmd := handle.Command("sh")
	cmd.Stdout = failingWriter{errWriter}

	err := cmd.Run(context.Background())

	if !errors.Is(err, errWriter) {
		t.Fatalf("err = %v, want the writer's error", err)
	}
	if signals := signalsSent(t, log); len(signals) != 0 {
		t.Fatalf("signals = %v", signals)
	}
}

func TestRunFailedStartReturnsItsErrorWithoutFollowing(t *testing.T) {
	handle, log := processSandbox(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusBadRequest, errorEnvelope("invalid_argument", ""))
	})

	err := handle.Command("sh").Run(context.Background())

	if !errors.Is(err, sandbox.ErrInvalidArgument) {
		t.Fatalf("err = %v, want ErrInvalidArgument", err)
	}
	if lines := log.lines(); len(processRequests(log)) != 1 {
		t.Fatalf("requests = %v", lines)
	}
	for _, request := range log.all() {
		if strings.HasSuffix(request.path, "/interact") {
			t.Fatalf("followed a process that did not start: %v", log.lines())
		}
	}
}

func TestRunOutputAndCombinedOutputRefuseAZeroCmdAndAnEmptyNameBeforeAnyRequest(t *testing.T) {
	handle, log := processSandbox(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	commands := map[string]*sandbox.Cmd{"an empty name": handle.Command(""), "a Cmd Command did not make": {}}
	calls := map[string]func(*sandbox.Cmd) error{
		"Cmd.Run":            func(c *sandbox.Cmd) error { return c.Run(context.Background()) },
		"Cmd.Output":         func(c *sandbox.Cmd) error { _, err := c.Output(context.Background()); return err },
		"Cmd.CombinedOutput": func(c *sandbox.Cmd) error { _, err := c.CombinedOutput(context.Background()); return err },
	}
	for name, cmd := range commands {
		for method, call := range calls {
			t.Run(name+" "+method, func(t *testing.T) {
				err := call(cmd)

				if err == nil || !strings.Contains(err.Error(), method) || len(processRequests(log)) != 0 {
					t.Fatalf("err = %v, requests = %v", err, log.lines())
				}
			})
		}
	}
}

func TestOutputReturnsStdoutAndLeavesTheCmdUnchanged(t *testing.T) {
	handle, _ := runSandbox(t,
		attachedSession(t, chunkStep("stdout", "a", 1), chunkStep("stderr", "b", 2), exitedStep(0, "")),
		attachedSession(t, chunkStep("stdout", "a", 1), exitedStep(0, "")))
	cmd := handle.Command("sh")

	first, err := cmd.Output(context.Background())
	if err != nil || string(first) != "a" || cmd.Stdout != nil || cmd.Stderr != nil {
		t.Fatalf("output = %q, err = %v, stdout = %v, stderr = %v", first, err, cmd.Stdout, cmd.Stderr)
	}
	second, err := cmd.Output(context.Background())
	if err != nil || string(second) != "a" {
		t.Fatalf("second output = %q, err = %v", second, err)
	}
}

func TestOutputExitErrorCarriesStderrWhenStderrIsNil(t *testing.T) {
	handle, _ := runSandbox(t, attachedSession(t, chunkStep("stdout", "a", 1), chunkStep("stderr", "b", 2), exitedStep(3, "exited")))

	out, err := handle.Command("sh").Output(context.Background())

	var exitErr *sandbox.ExitError
	if !errors.As(err, &exitErr) || string(exitErr.Stderr) != "b" || string(out) != "a" {
		t.Fatalf("output = %q, err = %v", out, err)
	}
}

func TestOutputWithStderrSetWritesItThereAndLeavesExitErrorStderrNil(t *testing.T) {
	handle, _ := runSandbox(t, attachedSession(t, chunkStep("stdout", "a", 1), chunkStep("stderr", "b", 2), exitedStep(3, "exited")))
	var stderr bytes.Buffer
	cmd := handle.Command("sh")
	cmd.Stderr = &stderr

	_, err := cmd.Output(context.Background())

	var exitErr *sandbox.ExitError
	if !errors.As(err, &exitErr) || exitErr.Stderr != nil || stderr.String() != "b" {
		t.Fatalf("err = %v, stderr = %q", err, stderr.String())
	}
}

func TestOutputWithStdoutSetIsRefusedBeforeAnyRequest(t *testing.T) {
	handle, log := processSandbox(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	cmd := handle.Command("sh")
	cmd.Stdout = io.Discard

	_, err := cmd.Output(context.Background())

	if err == nil || len(processRequests(log)) != 0 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestCombinedOutputReturnsEveryStreamInTheOrderReceived(t *testing.T) {
	handle, _ := runSandbox(t, attachedSession(t, chunkStep("stdout", "a", 1), chunkStep("stderr", "b", 2), chunkStep("stdout", "c", 3), exitedStep(0, "")))

	out, err := handle.Command("sh").CombinedOutput(context.Background())

	if err != nil || string(out) != "abc" {
		t.Fatalf("output = %q, err = %v", out, err)
	}
}

func TestCombinedOutputWithAWriterSetIsRefusedBeforeAnyRequest(t *testing.T) {
	handle, log := processSandbox(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	setters := map[string]func(*sandbox.Cmd){
		"Stdout": func(c *sandbox.Cmd) { c.Stdout = io.Discard },
		"Stderr": func(c *sandbox.Cmd) { c.Stderr = io.Discard },
	}
	for name, set := range setters {
		t.Run(name, func(t *testing.T) {
			cmd := handle.Command("sh")
			set(cmd)

			_, err := cmd.CombinedOutput(context.Background())

			if err == nil || len(processRequests(log)) != 0 {
				t.Fatalf("err = %v, requests = %v", err, log.lines())
			}
		})
	}
}

func TestRunFailureFrameReturnsItAndSendsOneKill(t *testing.T) {
	handle, log := runSandbox(t, attachedSession(t, failureStep("unavailable", "", "down")))

	err := handle.Command("sh").Run(context.Background())

	if !errors.Is(err, sandbox.ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
	if signals := signalsSent(t, log); !reflect.DeepEqual(signals, []string{"kill"}) {
		t.Fatalf("signals = %v", signals)
	}
}

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

func TestOutputCopiesStdinAndClosesItOnEOF(t *testing.T) {
	handle, _ := runSandbox(t, acceptInteract(t, func(f *fakeInteract) {
		f.attach()
		got := f.stdinUntil(len("hello"))
		if frame := f.readFrame(); frame["close_stdin"] == nil {
			t.Errorf("frame = %v, want close_stdin", frame)
		}
		f.chunk("stdout", string(got), 1)
		f.exited(0, "")
	}))
	cmd := handle.Command("cat")
	cmd.Stdin = strings.NewReader("hello")

	out, err := cmd.Output(context.Background())

	if err != nil || string(out) != "hello" {
		t.Fatalf("output = %q, err = %v", out, err)
	}
}

func TestRunStdinReadErrorReturnsItAndSendsOneKill(t *testing.T) {
	errReader := errors.New("reader refused")
	handle, log := runSandbox(t, attachedSession(t, holdStep))
	cmd := handle.Command("cat")
	cmd.Stdin = failingReader{errReader}

	err := cmd.Run(context.Background())

	if !errors.Is(err, errReader) {
		t.Fatalf("err = %v, want the reader's error", err)
	}
	if signals := signalsSent(t, log); !reflect.DeepEqual(signals, []string{"kill"}) {
		t.Fatalf("signals = %v", signals)
	}
}

func TestRunWhereInteractIsNotServedIsErrNotSupportedBeforeTheStart(t *testing.T) {
	features := strings.Replace(sliceFeaturesJSON, `"process.interact":{"served":true`, `"process.interact":{"served":false`, 1)
	handle, log := runSandboxWithFeatures(t, features, http.StatusOK)

	err := handle.Command("sh").Run(context.Background())

	if !errors.Is(err, sandbox.ErrNotSupported) {
		t.Fatalf("err = %v, want ErrNotSupported", err)
	}
	if requests := processRequests(log); len(requests) != 0 {
		t.Fatalf("requests = %v", log.lines())
	}
}

func TestRunReturnsAtTheExitWithoutWaitingForThePollInterval(t *testing.T) {
	handle, _ := runSandbox(t, stdoutThenExit(t, 0, ""))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := handle.Command("sh").Run(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestRunTwoFailedDialsReturnTheErrorAndSendOneKill(t *testing.T) {
	handle, log := runSandbox(t, refusedHandshake(), refusedHandshake())

	err := handle.Command("sh").Run(context.Background())

	if err == nil || !strings.Contains(err.Error(), "2 dials failed") {
		t.Fatalf("err = %v", err)
	}
	if signals := signalsSent(t, log); !reflect.DeepEqual(signals, []string{"kill"}) {
		t.Fatalf("signals = %v", signals)
	}
}

func TestCombinedOutputNonZeroExitIsAnExitErrorWithoutStderr(t *testing.T) {
	handle, _ := runSandbox(t, attachedSession(t, chunkStep("stdout", "a", 1), chunkStep("stderr", "b", 2), exitedStep(3, "")))

	out, err := handle.Command("sh").CombinedOutput(context.Background())

	var exitErr *sandbox.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode != 3 || exitErr.Stderr != nil || string(out) != "ab" {
		t.Fatalf("output = %q, err = %v", out, err)
	}
}
