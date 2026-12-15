package sandbox_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func processSandbox(t *testing.T, handler http.HandlerFunc, opts ...sandbox.CloudOption) (*sandbox.Sandbox, *requestLog) {
	t.Helper()
	return processSandboxWithAuth(t, handler, withToken("t"), opts...)
}

func processSandboxWithAuth(t *testing.T, handler http.HandlerFunc, auth sandbox.Auth, opts ...sandbox.CloudOption) (*sandbox.Sandbox, *requestLog) {
	t.Helper()
	api, log := newSandboxAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v0/sandboxes/sbx1" {
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e1"))
			return
		}
		handler(w, r)
	})
	client := newClient(t, api, auth, append([]sandbox.CloudOption{sandbox.WithClientPollInterval(0)}, opts...)...)
	handle, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}
	return handle, log
}

func processRequests(log *requestLog) []loggedRequest {
	var out []loggedRequest
	for _, r := range log.all() {
		if r.path != "/v0/sandboxes/sbx1" {
			out = append(out, r)
		}
	}
	return out
}

func hasHeader(r loggedRequest, name string) bool {
	_, ok := r.header[http.CanonicalHeaderKey(name)]
	return ok
}

func queryOf(t *testing.T, r loggedRequest) url.Values {
	t.Helper()
	values, err := url.ParseQuery(r.query)
	if err != nil {
		t.Fatal(err)
	}
	return values
}

func processJSON(id, status, etag string) string {
	exit := ""
	if status == "exited" {
		exit = `"exit_code":3,`
	}
	return `{"id":"` + id + `","pid":42,"status":"` + status + `",` + exit + `"last_stream_sequence":"5","label":"build","tag":"s1","etag":"` + etag + `","_info":"A process."}`
}

func answerUnavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "0")
	writeJSON(w, http.StatusServiceUnavailable, errorEnvelope("unavailable", ""))
}

func answerInOrder(t *testing.T, answers ...func(w http.ResponseWriter)) http.HandlerFunc {
	t.Helper()
	var served atomic.Int32
	return func(w http.ResponseWriter, _ *http.Request) {
		i := int(served.Add(1)) - 1
		if i >= len(answers) {
			t.Errorf("unexpected request number %d", i+1)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		answers[i](w)
	}
}

func jsonAnswer(status int, body string) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) { writeJSON(w, status, body) }
}

func notModified(w http.ResponseWriter) { w.WriteHeader(http.StatusNotModified) }

func TestStartSendsTheCommandWithItsFieldsAndReturnsTheProcess(t *testing.T) {
	handle, log := processSandbox(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusCreated, processJSON("p1", "running", "pe1"))
	})

	cmd := handle.Command("sh", "-c", "x")
	cmd.Env, cmd.Dir, cmd.User = []string{"A=1", "B=x=y", "A=2", "EMPTY="}, "/w", "agent"

	proc, err := cmd.Start(context.Background())

	if err != nil {
		t.Fatal(err)
	}
	if proc.ID() != "p1" || proc.Status() != sandbox.ProcessStatusRunning {
		t.Fatalf("proc = %s", proc)
	}
	sent := processRequests(log)
	if len(sent) != 1 || sent[0].String() != "POST /v0/sandboxes/sbx1/processes" {
		t.Fatalf("requests = %v", log.lines())
	}
	want := map[string]any{
		"cmd":         []any{"sh", "-c", "x"},
		"env":         map[string]any{"A": "2", "B": "x=y", "EMPTY": ""},
		"working_dir": "/w",
		"user":        "agent",
	}
	if got := decodeBody(t, sent[0].body); !reflect.DeepEqual(got, want) {
		t.Fatalf("body = %v, want %v", got, want)
	}
}

func TestCmdRefusesInvalidEnvEntriesBeforeAnyRequest(t *testing.T) {
	handle, log := processSandbox(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	for _, entry := range []string{"", "NO_EQUALS", "=value"} {
		t.Run(fmt.Sprintf("%q", entry), func(t *testing.T) {
			cmd := handle.Command("true")
			cmd.Env = []string{entry}

			_, err := cmd.Start(context.Background())

			if !errors.Is(err, sandbox.ErrInvalidArgument) {
				t.Fatalf("err = %v, want ErrInvalidArgument", err)
			}
		})
	}
	if len(processRequests(log)) != 0 {
		t.Fatalf("requests = %v", log.lines())
	}
}

func TestCmdStringJoinsArgs(t *testing.T) {
	var zero sandbox.Cmd
	if got := zero.String(); got != "" {
		t.Fatalf("zero.String() = %q, want empty", got)
	}
	var box *sandbox.Sandbox
	if got := box.Command("echo", "hello", "world").String(); got != "echo hello world" {
		t.Fatalf("String() = %q, want %q", got, "echo hello world")
	}
}

func TestStartSendsTheStartRequestWithAnIdempotencyKey(t *testing.T) {
	handle, log := processSandbox(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusCreated, processJSON("p1", "running", "pe1"))
	})

	process, err := handle.Command("sh").Start(context.Background(),
		sandbox.WithProcessLabel("build"), sandbox.WithProcessTag("s1"), sandbox.WithProcessPTY(sandbox.ProcessTerminalSize{Rows: 24, Cols: 80}))

	if err != nil {
		t.Fatal(err)
	}
	sent := processRequests(log)
	if len(sent) != 1 || sent[0].String() != "POST /v0/sandboxes/sbx1/processes" {
		t.Fatalf("requests = %v", log.lines())
	}
	want := map[string]any{
		"cmd": []any{"sh"}, "label": "build", "tag": "s1", "env": map[string]any{"TERM": "xterm-256color"},
		"pty": map[string]any{"initial_size": map[string]any{"rows": float64(24), "cols": float64(80)}},
	}
	if got := decodeBody(t, sent[0].body); !reflect.DeepEqual(got, want) {
		t.Fatalf("body = %v, want %v", got, want)
	}
	if !hasHeader(sent[0], "Idempotency-Key") {
		t.Fatal("start carries no Idempotency-Key")
	}
	info := process.Info()
	if info.ID != "p1" || info.PID != 42 || info.Status != sandbox.ProcessStatusRunning || info.Label != "build" || info.Tag != "s1" || info.ETag != "pe1" || info.ExitCode != nil {
		t.Fatalf("info = %+v", info)
	}
}

func TestStartRetriesWithTheSameIdempotencyKey(t *testing.T) {
	handle, log := processSandbox(t, answerInOrder(t,
		answerUnavailable,
		jsonAnswer(http.StatusCreated, processJSON("p1", "running", "pe1")),
	), sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 2, MaxDelay: time.Second}))

	if _, err := handle.Command("sh").Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	sent := processRequests(log)
	if len(sent) != 2 {
		t.Fatalf("requests = %v", log.lines())
	}
	first, second := sent[0].header.Get("Idempotency-Key"), sent[1].header.Get("Idempotency-Key")
	if first == "" || first != second {
		t.Fatalf("keys = %q and %q, want the same non-empty key", first, second)
	}
}

func TestProcessOptionsAreNotCallOptions(t *testing.T) {
	options := map[string]sandbox.ProcessOption{
		"WithProcessLabel": sandbox.WithProcessLabel("x"),
		"WithProcessTag":   sandbox.WithProcessTag("s"),
		"WithProcessPTY":   sandbox.WithProcessPTY(sandbox.ProcessTerminalSize{Rows: 1, Cols: 1}),
	}
	for name, option := range options {
		t.Run(name, func(t *testing.T) {
			if reflect.TypeOf(option).AssignableTo(reflect.TypeFor[sandbox.CallOption]()) {
				t.Fatalf("%s is a CallOption, so sandbox calls would accept it", name)
			}
		})
	}
}

func TestProcessTakesTheETagFromTheHeaderWhenTheBodyHasNone(t *testing.T) {
	handle, _ := processSandbox(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"h1"`)
		writeJSON(w, http.StatusOK, `{"id":"p1","status":"running","label":"","last_stream_sequence":"0","_info":"i"}`)
	})

	process, err := handle.Process(context.Background(), "p1")

	if err != nil {
		t.Fatal(err)
	}
	if got := process.Info().ETag; got != "h1" {
		t.Fatalf("ETag = %q, want h1", got)
	}
}

func TestProcessesSendsFilterOrderAndLimit(t *testing.T) {
	handle, log := processSandbox(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page_cursor") == "c2" {
			writeJSON(w, http.StatusOK, `{"processes":[{"id":"p2","status":"exited","label":"","last_stream_sequence":"0"}],"total_count":2,"_info":"i"}`)
			return
		}
		writeJSON(w, http.StatusOK, `{"processes":[{"id":"p1","status":"exited","label":"","last_stream_sequence":"0"}],"next_page_cursor":"c2","total_count":2,"_info":"i"}`)
	})

	var ids []string
	for process, err := range handle.Processes(context.Background(), sandbox.ListProcessesOptions{
		Tag: "s1", Status: sandbox.ProcessStatusExited, OrderBy: sandbox.ProcessOrderCreatedAtAsc, Limit: 10,
	}) {
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, process.ID())
	}

	if !slices.Equal(ids, []string{"p1", "p2"}) {
		t.Fatalf("ids = %v", ids)
	}
	sent := processRequests(log)
	if len(sent) != 2 || sent[0].path != "/v0/sandboxes/sbx1/processes" {
		t.Fatalf("requests = %v", log.lines())
	}
	want := url.Values{"filter": {"tag=s1,status=exited"}, "order_by": {"created_at asc"}, "limit": {"10"}}
	if got := queryOf(t, sent[0]); !reflect.DeepEqual(got, want) {
		t.Fatalf("first query = %v, want %v", got, want)
	}
	if got := queryOf(t, sent[1]).Get("page_cursor"); got != "c2" {
		t.Fatalf("second page_cursor = %q, want c2", got)
	}
}

func TestProcessesRefusesATagWithAComma(t *testing.T) {
	handle, log := processSandbox(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })

	_, err := handle.ProcessesPage(context.Background(), sandbox.ListProcessesOptions{Tag: "a,b"}, "")

	if err == nil || !strings.Contains(err.Error(), "contains a comma") {
		t.Fatalf("err = %v", err)
	}
	if got := processRequests(log); len(got) != 0 {
		t.Fatalf("requests = %v", log.lines())
	}
}

func TestWaitPollsWithIfNoneMatchUntilTheProcessExits(t *testing.T) {
	handle, log := processSandbox(t, answerInOrder(t,
		jsonAnswer(http.StatusOK, processJSON("p1", "running", "a")),
		notModified,
		jsonAnswer(http.StatusOK, processJSON("p1", "exited", "b")),
		outputPage(``, "5", `{"exit_code":3,"reason":"normal"}`),
	))
	process, err := handle.Process(context.Background(), "p1")
	if err != nil {
		t.Fatal(err)
	}

	status, err := process.Wait(context.Background())

	if err != nil {
		t.Fatal(err)
	}
	if status != (sandbox.ProcessExit{ExitCode: 3, Reason: "normal"}) {
		t.Fatalf("status = %+v", status)
	}
	requests := processRequests(log)
	if len(requests) != 4 {
		t.Fatalf("requests = %v", log.lines())
	}
	polls := requests[1:3]
	for _, poll := range polls {
		if got := poll.header.Get("If-None-Match"); got != `"a"` {
			t.Fatalf("If-None-Match = %q, want %q", got, `"a"`)
		}
	}
}

func TestWaitOnAnExitedHandleReadsOnlyTheExit(t *testing.T) {
	handle, log := processSandbox(t, answerInOrder(t,
		jsonAnswer(http.StatusOK, processJSON("p1", "exited", "a")),
		outputPage(``, "5", `{"exit_code":3,"reason":"normal"}`),
	))
	process, err := handle.Process(context.Background(), "p1")
	if err != nil {
		t.Fatal(err)
	}

	status, err := process.Wait(context.Background())

	if err != nil || status != (sandbox.ProcessExit{ExitCode: 3, Reason: "normal"}) {
		t.Fatalf("status = %+v, err = %v", status, err)
	}
	requests := processRequests(log)
	if len(requests) != 2 || requests[1].path != "/v0/sandboxes/sbx1/processes/p1/output" {
		t.Fatalf("requests = %v", log.lines())
	}
	want := url.Values{"resume_from": {"5"}, "max_bytes": {"524288"}}
	if got := queryOf(t, requests[1]); !reflect.DeepEqual(got, want) {
		t.Fatalf("query = %v, want %v", got, want)
	}
}

func TestWaitWithoutAnExitInTheOutputIsAnError(t *testing.T) {
	handle, _ := processSandbox(t, answerInOrder(t,
		jsonAnswer(http.StatusOK, processJSON("p1", "exited", "a")),
		outputPage(``, "5", ""),
	))
	process, err := handle.Process(context.Background(), "p1")
	if err != nil {
		t.Fatal(err)
	}

	_, err = process.Wait(context.Background())

	if err == nil || !strings.Contains(err.Error(), "reports no exit") {
		t.Fatalf("err = %v", err)
	}
}

func TestWaitReturnsTheContextErrorWhenTheContextEnds(t *testing.T) {
	handle, _ := processSandbox(t, answerInOrder(t, jsonAnswer(http.StatusOK, processJSON("p1", "running", "a"))))
	process, err := handle.Process(context.Background(), "p1")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err = process.Wait(ctx)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func outputPage(chunks, next, exited string) func(w http.ResponseWriter) {
	body := `{"chunks":[` + chunks + `],"next_resume_from":"` + next + `"`
	if exited != "" {
		body += `,"exited":` + exited
	}
	return jsonAnswer(http.StatusOK, body+`,"_info":"i"}`)
}

func runningProcess(t *testing.T, handler http.HandlerFunc, opts ...sandbox.CloudOption) (*sandbox.Process, *requestLog) {
	t.Helper()
	var first atomic.Bool
	handle, log := processSandbox(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v0/sandboxes/sbx1/processes/p1" && first.CompareAndSwap(false, true) {
			writeJSON(w, http.StatusOK, processJSON("p1", "running", "a"))
			return
		}
		handler(w, r)
	}, opts...)
	process, err := handle.Process(context.Background(), "p1")
	if err != nil {
		t.Fatal(err)
	}
	return process, log
}

func TestSignalSendsTheSignalName(t *testing.T) {
	process, log := runningProcess(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"_info":"i"}`)
	})

	if err := process.Signal(context.Background(), sandbox.SignalTerm); err != nil {
		t.Fatal(err)
	}

	sent := processRequests(log)[1]
	if sent.String() != "POST /v0/sandboxes/sbx1/processes/p1/signal" {
		t.Fatalf("request = %v", sent)
	}
	if got := decodeBody(t, sent.body); !reflect.DeepEqual(got, map[string]any{"signal": "term"}) {
		t.Fatalf("body = %v", got)
	}
	if hasHeader(sent, "Idempotency-Key") {
		t.Fatal("signal carries an Idempotency-Key")
	}
}

func TestProcessCallsAreRefusedWhenTheDeploymentDoesNotServeThem(t *testing.T) {
	features := strings.Replace(sliceFeaturesJSON, `"process.start":{"served":true}`, `"process.start":{"served":false}`, 1)
	api, log := newSandboxAPIWithFeatures(t, features, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v0/sandboxes/sbx1" {
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e1"))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	})
	client := newClient(t, api, withToken("t"))
	handle, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}

	_, err = handle.Command("true").Start(context.Background())

	if !errors.Is(err, sandbox.ErrNotSupported) {
		t.Fatalf("err = %v, want ErrNotSupported", err)
	}
	if slices.Contains(log.lines(), "POST /v0/sandboxes/sbx1/processes") {
		t.Fatal("the start was sent")
	}
}

func hijackAndClose(w http.ResponseWriter, _ *http.Request) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

func TestStartRefusesAnEmptyCommandName(t *testing.T) {
	handle, log := processSandbox(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	commands := map[string]*sandbox.Cmd{"an empty name": handle.Command(""), "a Cmd Command did not make": {}}
	for name, cmd := range commands {
		t.Run(name, func(t *testing.T) {
			_, err := cmd.Start(context.Background())

			if err == nil || len(processRequests(log)) != 0 {
				t.Fatalf("err = %v, requests = %v", err, log.lines())
			}
		})
	}
}

func TestStartSendsACallerSuppliedIdempotencyKey(t *testing.T) {
	handle, log := processSandbox(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusCreated, processJSON("p1", "running", "pe1"))
	})

	if _, err := handle.Command("sh").Start(context.Background(), sandbox.WithIdempotencyKey("k-1")); err != nil {
		t.Fatal(err)
	}

	if got := processRequests(log)[0].header.Get("Idempotency-Key"); got != "k-1" {
		t.Fatalf("Idempotency-Key = %q, want k-1", got)
	}
}

func TestStartRefusesAnInvalidIdempotencyKey(t *testing.T) {
	handle, log := processSandbox(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })

	_, err := handle.Command("sh").Start(context.Background(), sandbox.WithIdempotencyKey("bad key"))

	if err == nil || !strings.Contains(err.Error(), "idempotency key") || len(processRequests(log)) != 0 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestProcessRefreshReplacesTheStateOfTheHandle(t *testing.T) {
	process, _ := runningProcess(t, answerInOrder(t, jsonAnswer(http.StatusOK, processJSON("p1", "exited", "b"))))

	err := process.Refresh(context.Background())

	if err != nil {
		t.Fatal(err)
	}
	if process.Info().ETag != "b" || process.Status() != sandbox.ProcessStatusExited {
		t.Fatalf("refreshed = %+v", process.Info())
	}
}

func TestFailedRefreshLeavesTheHandleUnchanged(t *testing.T) {
	process, _ := runningProcess(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusNotFound, errorEnvelope("not_found", ""))
	})
	before := process.Info()

	err := process.Refresh(context.Background())

	if err == nil {
		t.Fatal("Refresh succeeded, want an error")
	}
	if !reflect.DeepEqual(process.Info(), before) {
		t.Fatalf("info = %+v, want %+v", process.Info(), before)
	}
}

func TestWaitUpdatesTheHandleWithTheExitedState(t *testing.T) {
	handle, _ := processSandbox(t, answerInOrder(t,
		jsonAnswer(http.StatusOK, processJSON("p1", "running", "a")),
		jsonAnswer(http.StatusOK, processJSON("p1", "exited", "b")),
		outputPage(``, "5", `{"exit_code":3,"reason":"normal"}`),
	))
	process, err := handle.Process(context.Background(), "p1")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := process.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}

	info := process.Info()
	if process.Status() != sandbox.ProcessStatusExited || info.ETag != "b" || info.ExitCode == nil || *info.ExitCode != 3 {
		t.Fatalf("info = %+v", info)
	}
}

func TestFailedWaitLeavesTheHandleUnchanged(t *testing.T) {
	process, _ := runningProcess(t, answerInOrder(t,
		jsonAnswer(http.StatusOK, processJSON("p1", "exited", "b")),
		outputPage(``, "5", ""),
	))

	_, err := process.Wait(context.Background())

	if err == nil {
		t.Fatal("Wait succeeded, want an error")
	}
	if process.Status() != sandbox.ProcessStatusRunning || process.Info().ETag != "a" {
		t.Fatalf("info = %+v", process.Info())
	}
}

func TestProcessStringNamesItsIDAndStatus(t *testing.T) {
	process, _ := runningProcess(t, answerInOrder(t))

	if got := process.String(); got != "p1 (running)" {
		t.Fatalf("String() = %q, want %q", got, "p1 (running)")
	}
}

func TestProcessAndProcessesPageReturnFreshHandles(t *testing.T) {
	var gets atomic.Int32
	handle, _ := processSandbox(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/processes") {
			writeJSON(w, http.StatusOK, `{"processes":[{"id":"p1","status":"running","label":"","last_stream_sequence":"0"}],"total_count":1,"_info":"i"}`)
			return
		}
		if gets.Add(1) == 3 {
			writeJSON(w, http.StatusOK, processJSON("p1", "exited", "b"))
			return
		}
		writeJSON(w, http.StatusOK, processJSON("p1", "running", "a"))
	})
	first, err := handle.Process(context.Background(), "p1")
	if err != nil {
		t.Fatal(err)
	}
	second, err := handle.Process(context.Background(), "p1")
	if err != nil {
		t.Fatal(err)
	}
	page, err := handle.ProcessesPage(context.Background(), sandbox.ListProcessesOptions{}, "")
	if err != nil {
		t.Fatal(err)
	}

	if err := first.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	if first == second || first == page.Items[0] || second == page.Items[0] {
		t.Fatal("two reads returned the same handle")
	}
	if first.Status() != sandbox.ProcessStatusExited || second.Status() != sandbox.ProcessStatusRunning || page.Items[0].Status() != sandbox.ProcessStatusRunning {
		t.Fatalf("statuses = %s, %s, %s", first.Status(), second.Status(), page.Items[0].Status())
	}
}

func TestProcessReadersSeeOneWholeStateDuringRefreshes(t *testing.T) {
	var reads atomic.Int64
	handle, _ := processSandbox(t, func(w http.ResponseWriter, _ *http.Request) {
		if reads.Add(1)%2 == 1 {
			writeJSON(w, http.StatusOK, processJSON("p1", "running", "a"))
			return
		}
		writeJSON(w, http.StatusOK, processJSON("p1", "exited", "b"))
	})
	process, err := handle.Process(context.Background(), "p1")
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	torn := make(chan string, 4*200)
	refreshFailed := make(chan error, 4*25)
	for range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 25 {
				if err := process.Refresh(context.Background()); err != nil {
					refreshFailed <- err
				}
			}
		}()
		go func() {
			defer wg.Done()
			for range 200 {
				info := process.Info()
				running := info.Status == sandbox.ProcessStatusRunning && info.ETag == "a" && info.ExitCode == nil
				exited := info.Status == sandbox.ProcessStatusExited && info.ETag == "b" && info.ExitCode != nil && *info.ExitCode == 3
				if !running && !exited {
					torn <- fmt.Sprintf("%+v", info)
				}
			}
		}()
	}
	wg.Wait()
	close(torn)
	close(refreshFailed)

	for err := range refreshFailed {
		t.Error(err)
	}
	for info := range torn {
		t.Errorf("a reader saw a mix of two states: %s", info)
	}
}

const maxStreamSequenceFields = `"last_stream_sequence":"18446744073709551615","receipt_kind":"k1"`

var processReadsOfP1 = map[string]func(t *testing.T, handle *sandbox.Sandbox) *sandbox.Process{
	"start": func(t *testing.T, handle *sandbox.Sandbox) *sandbox.Process {
		process, err := handle.Command("true").Start(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return process
	},
	"get": func(t *testing.T, handle *sandbox.Sandbox) *sandbox.Process {
		process, err := handle.Process(context.Background(), "p1")
		if err != nil {
			t.Fatal(err)
		}
		return process
	},
	"list": func(t *testing.T, handle *sandbox.Sandbox) *sandbox.Process {
		page, err := handle.ProcessesPage(context.Background(), sandbox.ListProcessesOptions{}, "")
		if err != nil || len(page.Items) != 1 {
			t.Fatalf("page = %+v, err = %v", page, err)
		}
		return page.Items[0]
	},
}

func processSandboxAnsweringP1(t *testing.T, process string) *sandbox.Sandbox {
	t.Helper()
	handle, _ := processSandbox(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			writeJSON(w, http.StatusCreated, process)
		case strings.HasSuffix(r.URL.Path, "/processes"):
			writeJSON(w, http.StatusOK, `{"processes":[`+process+`],"total_count":1,"_info":"i"}`)
		default:
			writeJSON(w, http.StatusOK, process)
		}
	})
	return handle
}

func TestEveryProcessReadCarriesTheLastStreamSequenceAndReceiptKind(t *testing.T) {
	process := `{"id":"p1","status":"running","label":"build",` + maxStreamSequenceFields + `,"etag":"e1","_info":"A process."}`
	for name, read := range processReadsOfP1 {
		t.Run(name, func(t *testing.T) {
			handle := processSandboxAnsweringP1(t, process)

			info := read(t, handle).Info()

			if info.LastStreamSequence != math.MaxUint64 || info.ReceiptKind != "k1" {
				t.Fatalf("LastStreamSequence = %d, ReceiptKind = %q", info.LastStreamSequence, info.ReceiptKind)
			}
		})
	}
}

func TestEveryProcessReadCarriesTheIDOfItsSandbox(t *testing.T) {
	for name, read := range processReadsOfP1 {
		t.Run(name, func(t *testing.T) {
			handle := processSandboxAnsweringP1(t, processJSON("p1", "running", "e1"))

			info := read(t, handle).Info()

			if info.SandboxID != "sbx1" {
				t.Fatalf("SandboxID = %q, want sbx1", info.SandboxID)
			}
		})
	}
}

func TestRefreshOfAProcessKeepsTheIDOfItsSandbox(t *testing.T) {
	handle := processSandboxAnsweringP1(t, processJSON("p1", "running", "e1"))
	process, err := handle.Process(context.Background(), "p1")
	if err != nil {
		t.Fatal(err)
	}

	if err := process.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	if got := process.Info().SandboxID; got != "sbx1" {
		t.Fatalf("SandboxID = %q, want sbx1", got)
	}
}

func TestProcessWhoseLastStreamSequenceIsNotADecimalIsAnError(t *testing.T) {
	handle, _ := processSandbox(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"id":"p1","status":"running","label":"","last_stream_sequence":"x","_info":"A process."}`)
	})

	process, err := handle.Process(context.Background(), "p1")

	if err == nil || process != nil {
		t.Fatalf("process = %v, err = %v; want an error and no process", process, err)
	}
}

func TestProcessesPageReturnsItemsCursorAndTotal(t *testing.T) {
	handle, _ := processSandbox(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"processes":[{"id":"p1","status":"running","label":"","last_stream_sequence":"0"}],"next_page_cursor":"c2","total_count":7,"_info":"i"}`)
	})

	page, err := handle.ProcessesPage(context.Background(), sandbox.ListProcessesOptions{}, "")

	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0].ID() != "p1" || page.NextPageCursor != "c2" || page.TotalCount != 7 {
		t.Fatalf("page = %+v", page)
	}
}

func TestSignalIsNotRetriedOnATransportError(t *testing.T) {
	process, log := runningProcess(t, hijackAndClose)

	err := process.Signal(context.Background(), sandbox.SignalTerm)

	if err == nil {
		t.Fatal("Signal succeeded on a closed connection")
	}
	if got := len(processRequests(log)) - 1; got != 1 {
		t.Fatalf("%d signal requests, want 1", got)
	}
}

func TestProcessIsSafeForConcurrentUse(t *testing.T) {
	handle, _ := processSandbox(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/output") {
			writeJSON(w, http.StatusOK, `{"chunks":[],"next_resume_from":"5","exited":{"exit_code":3},"_info":"i"}`)
			return
		}
		writeJSON(w, http.StatusOK, processJSON("p1", "exited", "a"))
	})
	process, err := handle.Process(context.Background(), "p1")
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 24)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = process.Info()
			errs <- process.Refresh(context.Background())
			_, err := process.Wait(context.Background())
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestAnAnswerOverTheLimitIsAClearError(t *testing.T) {
	handle, _ := processSandbox(t, func(w http.ResponseWriter, _ *http.Request) {
		padding := strings.Repeat("x", 2<<20)
		writeJSON(w, http.StatusOK, `{"id":"p1","status":"running","label":"`+padding+`","last_stream_sequence":"0","_info":"i"}`)
	})

	_, err := handle.Process(context.Background(), "p1")

	if err == nil || !strings.Contains(err.Error(), "exceeds the SDK's 1048576-byte limit") || strings.Contains(err.Error(), "decode") {
		t.Fatalf("err = %v", err)
	}
}

func TestRefreshThatReadRunningDoesNotUndoTheExitOfAConcurrentWait(t *testing.T) {
	refreshArrived, refreshReleased := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(refreshReleased) })
	t.Cleanup(release)
	process, _ := runningProcess(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/output"):
			writeJSON(w, http.StatusOK, `{"chunks":[],"next_resume_from":"5","exited":{"exit_code":3},"_info":"i"}`)
		case r.Header.Get("If-None-Match") == "":
			close(refreshArrived)
			<-refreshReleased
			writeJSON(w, http.StatusOK, processJSON("p1", "running", "a2"))
		default:
			writeJSON(w, http.StatusOK, processJSON("p1", "exited", "b"))
		}
	})
	refreshed := make(chan error, 1)
	go func() { refreshed <- process.Refresh(context.Background()) }()
	<-refreshArrived

	if _, err := process.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	release()
	if err := <-refreshed; err != nil {
		t.Fatal(err)
	}

	if info := process.Info(); info.Status != sandbox.ProcessStatusExited || info.ETag != "b" {
		t.Fatalf("info = %+v, want the exited state Wait stored", info)
	}
}

func TestCommandCopiesItsArguments(t *testing.T) {
	handle, log := processSandbox(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusCreated, processJSON("p1", "running", "pe1"))
	})
	args := []string{"-c", "x"}
	cmd := handle.Command("sh", args...)
	args[1] = "changed"

	if _, err := cmd.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	sent := processRequests(log)
	if len(sent) != 1 {
		t.Fatalf("requests = %v", log.lines())
	}
	if got, want := decodeBody(t, sent[0].body)["cmd"], []any{"sh", "-c", "x"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("cmd = %v, want %v", got, want)
	}
}

func TestCmdStartsAgainUnchanged(t *testing.T) {
	handle, log := processSandbox(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusCreated, processJSON("p1", "running", "pe1"))
	})
	cmd := handle.Command("sh")
	cmd.Env = []string{"A=1"}

	for range 2 {
		if _, err := cmd.Start(context.Background(), sandbox.WithProcessLabel("build")); err != nil {
			t.Fatal(err)
		}
	}

	sent := processRequests(log)
	if len(sent) != 2 || !reflect.DeepEqual(decodeBody(t, sent[0].body), decodeBody(t, sent[1].body)) {
		t.Fatalf("requests = %v", log.lines())
	}
}

func TestZeroProcessReadsAsZeroValues(t *testing.T) {
	p := &sandbox.Process{}

	if p.Status() != "" || !reflect.DeepEqual(p.Info(), sandbox.ProcessInfo{}) || p.String() != "" {
		t.Fatalf("Status = %q, Info = %+v, String = %q; want zero values", p.Status(), p.Info(), p.String())
	}
}

func TestCmdOfANilSandboxSaysItHasNoSandbox(t *testing.T) {
	var box *sandbox.Sandbox
	cmd := box.Command("true")

	_, errStart := cmd.Start(context.Background())

	if errStart == nil || !strings.Contains(errStart.Error(), "without a sandbox") {
		t.Errorf("Start: err = %v, want one that says the Cmd is without a sandbox", errStart)
	}
}

func TestReadOutputReadsPagesUntilOneHoldsNoNewChunk(t *testing.T) {
	process, log := runningProcess(t, answerInOrder(t,
		outputPage(`{"stream":"stdout","data":"YQ==","stream_sequence":"1"}`, "1", ""),
		outputPage(`{"stream":"stderr","data":"Yg==","stream_sequence":"2"}`, "2", ""),
		outputPage(``, "2", ""),
	))

	got, err := process.ReadOutput(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}

	if stdout, stderr, combined := string(got.Stdout()), string(got.Stderr()), string(got.Combined()); stdout != "a" || stderr != "b" || combined != "ab" || got.Position != 2 || got.Exited != nil {
		t.Fatalf("stdout %q, stderr %q, combined %q, position %d, exited %+v; want a, b, ab, 2 and no exit", stdout, stderr, combined, got.Position, got.Exited)
	}
	var cursors []string
	for _, r := range processRequests(log)[1:] {
		cursors = append(cursors, queryOf(t, r).Get("resume_from"))
	}
	if !slices.Equal(cursors, []string{"", "1", "2"}) {
		t.Fatalf("resume_from values = %q, want no request after the page with no new chunk", cursors)
	}
}

func TestReadOutputNeverWaitsThePollInterval(t *testing.T) {
	process, _ := runningProcess(t, answerInOrder(t,
		outputPage(`{"stream":"stdout","data":"YQ==","stream_sequence":"1"}`, "1", ""),
		outputPage(``, "1", ""),
	), sandbox.WithClientPollInterval(time.Hour))
	ctx, cancel := context.WithTimeout(context.Background(), fakeSafetyTimeout)
	defer cancel()

	if _, err := process.ReadOutput(ctx, 0); err != nil {
		t.Fatalf("err = %v, want the output at once", err)
	}
}

func TestReadOutputOfAQuietProcessKeepsTheGivenPositionWhateverTheServerCursor(t *testing.T) {
	for _, serverCursor := range []string{"0", "9"} {
		t.Run("next_resume_from "+serverCursor, func(t *testing.T) {
			process, log := runningProcess(t, answerInOrder(t, outputPage(``, serverCursor, "")))

			got, err := process.ReadOutput(context.Background(), 7)
			if err != nil {
				t.Fatal(err)
			}

			if len(got.Combined()) != 0 || got.Position != 7 || got.Exited != nil {
				t.Fatalf("combined %q, position %d, exited %+v; want nothing, 7 and no exit", got.Combined(), got.Position, got.Exited)
			}
			if got, want := queryOf(t, processRequests(log)[1]), (url.Values{"resume_from": {"7"}, "max_bytes": {"524288"}}); !reflect.DeepEqual(got, want) {
				t.Fatalf("query = %v, want %v", got, want)
			}
		})
	}
}

func TestReadOutputReturnsTheLastChunkSequenceAndFollowsTheServerCursor(t *testing.T) {
	process, log := runningProcess(t, answerInOrder(t,
		outputPage(`{"stream":"stdout","data":"YQ==","stream_sequence":"2"}`, "5", ""),
		outputPage(``, "5", ""),
	))

	got, err := process.ReadOutput(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}

	if got.Position != 2 {
		t.Fatalf("Position = %d, want 2, the sequence of the last chunk", got.Position)
	}
	if got := queryOf(t, processRequests(log)[2]).Get("resume_from"); got != "5" {
		t.Fatalf("second request resume_from = %q, want the server's cursor 5", got)
	}
}

func TestReadOutputReportsTheExitOnlyFromThePageWithNoNewChunk(t *testing.T) {
	process, _ := runningProcess(t, answerInOrder(t,
		outputPage(`{"stream":"stdout","data":"YQ==","stream_sequence":"1"}`, "1", `{"exit_code":4}`),
		outputPage(`{"stream":"stdout","data":"Yg==","stream_sequence":"2"}`, "2", `{"exit_code":4}`),
		outputPage(``, "2", `{"exit_code":4,"reason":"exited"}`),
	))

	got, err := process.ReadOutput(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}

	if string(got.Combined()) != "ab" || got.Exited == nil || *got.Exited != (sandbox.ProcessExit{ExitCode: 4, Reason: "exited"}) {
		t.Fatalf("combined %q, exited %+v; want ab and exit code 4 with reason exited", got.Combined(), got.Exited)
	}
}

func TestReadOutputLeavesTheHandleUnchanged(t *testing.T) {
	process, _ := runningProcess(t, answerInOrder(t, outputPage(``, "0", `{"exit_code":0}`)))

	if _, err := process.ReadOutput(context.Background(), 0); err != nil {
		t.Fatal(err)
	}

	if process.Status() != sandbox.ProcessStatusRunning {
		t.Fatalf("status = %s, want running", process.Status())
	}
}

func TestReadOutputBeyondRetentionIsErrOutputLost(t *testing.T) {
	process, _ := runningProcess(t, answerInOrder(t, jsonAnswer(http.StatusOK,
		`{"chunks":[],"next_resume_from":"9","retention":{"oldest_available_cursor":"9","truncated":true},"_info":"i"}`)))

	got, err := process.ReadOutput(context.Background(), 5)

	if !errors.Is(err, sandbox.ErrOutputLost) || got.Position != 5 {
		t.Fatalf("output = %+v, err = %v; want ErrOutputLost with Position 5", got, err)
	}
}

func TestReadOutputRefusedResumeIsErrOutputLost(t *testing.T) {
	process, _ := runningProcess(t, answerInOrder(t, jsonAnswer(http.StatusPreconditionFailed, errorEnvelope("failed_precondition", ""))))

	_, err := process.ReadOutput(context.Background(), 5)

	if !errors.Is(err, sandbox.ErrOutputLost) || !errors.Is(err, sandbox.ErrFailedPrecondition) {
		t.Fatalf("err = %v, want ErrOutputLost and ErrFailedPrecondition", err)
	}
}

func TestReadOutputOnADeploymentThatDoesNotServeItKeepsTheGivenPosition(t *testing.T) {
	features := strings.Replace(sliceFeaturesJSON, `"process.get_output":{"served":true}`, `"process.get_output":{"served":false}`, 1)
	api, _ := newSandboxAPIWithFeatures(t, features, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v0/sandboxes/sbx1":
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e1"))
		case "/v0/sandboxes/sbx1/processes/p1":
			writeJSON(w, http.StatusOK, processJSON("p1", "running", "a"))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	handle, err := newClient(t, api, withToken("t")).Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}
	process, err := handle.Process(context.Background(), "p1")
	if err != nil {
		t.Fatal(err)
	}

	got, err := process.ReadOutput(context.Background(), 7)

	if !errors.Is(err, sandbox.ErrNotSupported) || got.Position != 7 {
		t.Fatalf("position %d, err = %v; want 7 and ErrNotSupported", got.Position, err)
	}
}

func TestReadOutputReturnsTheOutputReadBeforeAnError(t *testing.T) {
	process, _ := runningProcess(t, answerInOrder(t,
		outputPage(`{"stream":"stdout","data":"YQ==","stream_sequence":"1"}`, "1", ""),
		jsonAnswer(http.StatusPreconditionFailed, errorEnvelope("failed_precondition", "")),
	))

	got, err := process.ReadOutput(context.Background(), 0)

	if !errors.Is(err, sandbox.ErrOutputLost) || string(got.Combined()) != "a" || got.Position != 1 {
		t.Fatalf("combined %q, position %d, err = %v; want a, 1 and ErrOutputLost", got.Combined(), got.Position, err)
	}
}

func TestReadOutputDropsAReplayedChunkAtOrBelowTheCursor(t *testing.T) {
	process, _ := runningProcess(t, answerInOrder(t,
		outputPage(`{"stream":"stdout","data":"YQ==","stream_sequence":"3"},{"stream":"stdout","data":"Yg==","stream_sequence":"4"}`, "4", ""),
		outputPage(``, "4", ""),
	))

	got, err := process.ReadOutput(context.Background(), 3)
	if err != nil {
		t.Fatal(err)
	}

	if string(got.Combined()) != "b" || got.Position != 4 {
		t.Fatalf("combined %q, position %d; want b and 4", got.Combined(), got.Position)
	}
}

func TestReadOutputOfAPseudoTerminalIsOnlyInCombined(t *testing.T) {
	process, _ := runningProcess(t, answerInOrder(t,
		outputPage(`{"stream":"pty","data":"YQ==","stream_sequence":"1"}`, "1", ""),
		outputPage(``, "1", ""),
	))

	got, err := process.ReadOutput(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}

	if string(got.Combined()) != "a" || len(got.Stdout()) != 0 || len(got.Stderr()) != 0 {
		t.Fatalf("combined %q, stdout %q, stderr %q; want a, nothing, nothing", got.Combined(), got.Stdout(), got.Stderr())
	}
}

func mixedOutput(t *testing.T) sandbox.ProcessOutput {
	t.Helper()
	process, _ := runningProcess(t, answerInOrder(t,
		outputPage(`{"stream":"stdout","data":"YQ==","stream_sequence":"1"},{"stream":"stderr","data":"Yg==","stream_sequence":"2"},{"stream":"stdout","data":"Yw==","stream_sequence":"3"}`, "3", ""),
		outputPage(``, "3", ""),
	))
	output, err := process.ReadOutput(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	return output
}

func TestProcessOutputJoinsEveryChunkInTheOrderReceived(t *testing.T) {
	if got := string(mixedOutput(t).Combined()); got != "abc" {
		t.Fatalf("Combined() = %q, want abc", got)
	}
}

func TestProcessOutputStdoutAndStderrJoinOneStreamEach(t *testing.T) {
	output := mixedOutput(t)

	if stdout, stderr := string(output.Stdout()), string(output.Stderr()); stdout != "ac" || stderr != "b" {
		t.Fatalf("Stdout() = %q, Stderr() = %q; want ac and b", stdout, stderr)
	}
}

func TestProcessOutputWithoutChunksJoinsToNothing(t *testing.T) {
	var output sandbox.ProcessOutput

	if len(output.Combined()) != 0 || len(output.Stdout()) != 0 || len(output.Stderr()) != 0 {
		t.Fatalf("Combined() = %q, Stdout() = %q, Stderr() = %q; want all empty", output.Combined(), output.Stdout(), output.Stderr())
	}
}

func TestProcessOutputJoinedDataIsANewSliceEachTime(t *testing.T) {
	output := mixedOutput(t)

	output.Combined()[0] = 'x'
	output.Stdout()[0] = 'x'

	if combined, stdout := string(output.Combined()), string(output.Stdout()); combined != "abc" || stdout != "ac" {
		t.Fatalf("Combined() = %q, Stdout() = %q after writing to earlier results; want abc and ac", combined, stdout)
	}
}
