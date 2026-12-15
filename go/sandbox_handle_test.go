package sandbox_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func handleServer(extra http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if extra != nil {
			extra(w, r)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v0/sandboxes":
			createdAs201(w, r)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e2"))
		}
	}
}

func createHandle(t *testing.T, extra http.HandlerFunc, opts ...sandbox.CloudOption) (*sandbox.Sandbox, *requestLog) {
	t.Helper()
	var created atomic.Bool
	client, log := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		if !created.Load() {
			createdAs201(w, r)
			return
		}
		handleServer(extra)(w, r)
	}, opts...)
	box, err := client.Sandboxes.Create(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	created.Store(true)
	return box, log
}

func lastRequest(log *requestLog) loggedRequest {
	requests := log.all()
	return requests[len(requests)-1]
}

func TestUpdateWithClientConcurrencyChecksSendsIfMatchFromTheHandle(t *testing.T) {
	created, log := createHandle(t, nil, sandbox.WithClientConcurrencyChecks())

	if err := created.Update(context.Background(), sandbox.SandboxPatch{DisplayName: "renamed"}); err != nil {
		t.Fatal(err)
	}

	got := lastRequest(log)
	if got.method != http.MethodPatch || got.path != "/v0/sandboxes/sbx1" || got.header.Get("If-Match") != `"e1"` ||
		got.header.Get("Content-Type") != "application/merge-patch+json" || got.header.Get("Idempotency-Key") == "" ||
		!reflect.DeepEqual(decodeBody(t, got.body), decodeBody(t, `{"display_name":"renamed"}`)) {
		t.Fatalf("request = %+v", got)
	}
	if created.Info().ETag != "e2" {
		t.Fatalf("etag = %q, want the ETag of the answer", created.Info().ETag)
	}
}

func TestUpdateWithStaleETagIsAPreconditionFailure(t *testing.T) {
	created, _ := createHandle(t, func(w http.ResponseWriter, r *http.Request) {
		serveError(http.StatusPreconditionFailed, "", errorEnvelope("failed_precondition", ""))(w, r)
	}, sandbox.WithClientConcurrencyChecks())

	err := created.Update(context.Background(), sandbox.SandboxPatch{DisplayName: "renamed"})

	if !errors.Is(err, sandbox.ErrFailedPrecondition) || errors.Is(err, sandbox.ErrConflict) {
		t.Fatalf("error = %v, want ErrFailedPrecondition and not ErrConflict", err)
	}
}

func TestConflictAnswerMatchesErrConflict(t *testing.T) {
	created, _ := createHandle(t, func(w http.ResponseWriter, r *http.Request) {
		serveError(http.StatusConflict, "", errorEnvelope("conflict", ""))(w, r)
	})

	err := created.Update(context.Background(), sandbox.SandboxPatch{DisplayName: "renamed"})

	if !errors.Is(err, sandbox.ErrConflict) {
		t.Fatalf("error = %v, want ErrConflict", err)
	}
}

func TestRefreshReloadsTheSandbox(t *testing.T) {
	created, log := createHandle(t, nil)

	if err := created.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	if got := lastRequest(log); got.method != http.MethodGet || got.path != "/v0/sandboxes/sbx1" || created.Info().ETag != "e2" {
		t.Fatalf("request = %v, etag = %q", got, created.Info().ETag)
	}
}

func TestDeleteIsUnconditionalByDefault(t *testing.T) {
	created, log := createHandle(t, nil)

	if err := created.Delete(context.Background()); err != nil {
		t.Fatal(err)
	}

	got := lastRequest(log)
	if got.method != http.MethodDelete || got.query != "force=true" || got.header.Get("If-Match") != "" || got.header.Get("Idempotency-Key") == "" {
		t.Fatalf("request = %+v", got)
	}
}

func TestDeletingAGoneSandboxSucceeds(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"204": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) },
		"404": serveError(http.StatusNotFound, "", errorEnvelope("not_found", "")),
	}
	for name, answer := range cases {
		t.Run(name, func(t *testing.T) {
			created, _ := createHandle(t, answer)

			if err := created.Delete(context.Background()); err != nil {
				t.Fatalf("Delete = %v", err)
			}
		})
	}
}

func TestDeleteWaitsForTheOperation(t *testing.T) {
	created, log := createHandle(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.Header().Set("Location", "/v0/operations/sandbox-delete-sbx1")
			writeJSON(w, http.StatusAccepted, sandboxJSON("sbx1", "deleting", "e3"))
			return
		}
		writeJSON(w, http.StatusOK, operationJSON("sandbox-delete-sbx1", "sandbox-delete", "/v0/sandboxes/sbx1", "succeeded"))
	})

	if err := created.Delete(context.Background()); err != nil {
		t.Fatal(err)
	}

	want := []string{"POST /v0/sandboxes", "GET /v0/sandboxes/sbx1", "DELETE /v0/sandboxes/sbx1", "GET /v0/operations/sandbox-delete-sbx1"}
	if !slices.Equal(log.lines(), want) {
		t.Fatalf("requests = %v, want %v", log.lines(), want)
	}
}

func TestStopWaitsForTheOperationAndUpdatesTheHandle(t *testing.T) {
	created, log := createHandle(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/stop"):
			w.Header().Set("Location", "/v0/operations/sandbox-stop-sbx1")
			writeJSON(w, http.StatusAccepted, sandboxJSON("sbx1", "stopping", "e3"))
		case strings.HasPrefix(r.URL.Path, "/v0/operations/"):
			writeJSON(w, http.StatusOK, operationJSON("sandbox-stop-sbx1", "sandbox-stop", "/v0/sandboxes/sbx1", "succeeded"))
		default:
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "stopped", "e4"))
		}
	})

	if err := created.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}

	stop := log.all()[2]
	if stop.path != "/v0/sandboxes/sbx1/stop" || stop.header.Get("If-Match") != "" || stop.body != "" || stop.header.Get("Idempotency-Key") == "" {
		t.Fatalf("stop request = %+v", stop)
	}
	if info := created.Info(); info.Status != sandbox.SandboxStatusStopped || info.ETag != "e4" {
		t.Fatalf("info = %+v", info)
	}
}

func TestRenewTimeoutSendsNeitherIdempotencyKeyNorIfMatchUnderConcurrencyChecks(t *testing.T) {
	created, log := createHandle(t, nil, sandbox.WithClientConcurrencyChecks())

	if err := created.RenewTimeout(context.Background(), 10*time.Minute); err != nil {
		t.Fatal(err)
	}

	got := lastRequest(log)
	if got.path != "/v0/sandboxes/sbx1/renew-timeout" || got.header.Get("Idempotency-Key") != "" || got.header.Get("If-Match") != "" ||
		decodeBody(t, got.body)["timeout_seconds"] != float64(600) {
		t.Fatalf("request = %+v", got)
	}
}

func TestTransportErrorIsNotRetriedForAWriteWithoutIdempotencyKey(t *testing.T) {
	client, log := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/renew-timeout") {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
			return
		}
		createdAs201(w, r)
	}, sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 3, Delay: time.Millisecond, MaxDelay: time.Second}))
	created, err := client.Sandboxes.Create(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	err = created.RenewTimeout(context.Background(), time.Minute)

	renews := 0
	for _, line := range log.lines() {
		if strings.HasSuffix(line, "/renew-timeout") {
			renews++
		}
	}
	if err == nil || renews != 1 {
		t.Fatalf("error = %v, renew requests = %d", err, renews)
	}
}

func TestBeginDeleteReturnsBeforeTheOperationIsDone(t *testing.T) {
	created, log := createHandle(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.Header().Set("Location", "/v0/operations/sandbox-delete-sbx1")
			writeJSON(w, http.StatusAccepted, sandboxJSON("sbx1", "deleting", "e3"))
			return
		}
		writeJSON(w, http.StatusOK, operationJSON("sandbox-delete-sbx1", "sandbox-delete", "/v0/sandboxes/sbx1", "succeeded"))
	})

	op, err := created.BeginDelete(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	before := slices.Clone(log.lines())
	_, errWait := op.Wait(context.Background())

	want := []string{"POST /v0/sandboxes", "GET /v0/sandboxes/sbx1", "DELETE /v0/sandboxes/sbx1"}
	if op.State().Status != sandbox.OperationStatusSucceeded || errWait != nil || !slices.Equal(before, want) {
		t.Fatalf("requests before Wait = %v, want %v; wait error = %v", before, want, errWait)
	}
}

func TestOperationStateBeforeTheFirstPollNamesKindAndResource(t *testing.T) {
	created, log := createHandle(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/v0/operations/sandbox-stop-sbx1")
		writeJSON(w, http.StatusAccepted, sandboxJSON("sbx1", "stopping", "e3"))
	})

	op, err := created.BeginStop(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	want := sandbox.OperationState{ID: "sandbox-stop-sbx1", Kind: "sandbox-stop", Resource: "/v0/sandboxes/sbx1", Status: sandbox.OperationStatusRunning}
	if op.State() != want || slices.Contains(log.lines(), "GET /v0/operations/sandbox-stop-sbx1") {
		t.Fatalf("state = %+v, want %+v; requests = %v", op.State(), want, log.lines())
	}
}

func TestOperationStateOfADeleteAnswered204NamesKindAndResourceWithoutAnID(t *testing.T) {
	created, _ := createHandle(t, nil)

	op, err := created.BeginDelete(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	want := sandbox.OperationState{Kind: "sandbox-delete", Resource: "/v0/sandboxes/sbx1", Status: sandbox.OperationStatusSucceeded}
	if op.State() != want {
		t.Fatalf("state = %+v, want %+v", op.State(), want)
	}
}

func callsThatStoreAState() map[string]func(*sandbox.Sandbox) error {
	ctx := context.Background()
	return map[string]func(*sandbox.Sandbox) error{
		"refresh":       func(box *sandbox.Sandbox) error { return box.Refresh(ctx) },
		"update":        func(box *sandbox.Sandbox) error { return box.Update(ctx, sandbox.SandboxPatch{DisplayName: "after"}) },
		"start":         func(box *sandbox.Sandbox) error { return box.Start(ctx) },
		"stop":          func(box *sandbox.Sandbox) error { return box.Stop(ctx) },
		"renew timeout": func(box *sandbox.Sandbox) error { return box.RenewTimeout(ctx, time.Minute) },
	}
}

func TestEveryCallThatSucceedsUpdatesTheHandle(t *testing.T) {
	for name, call := range callsThatStoreAState() {
		t.Run(name, func(t *testing.T) {
			created, _ := createHandle(t, func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, http.StatusOK, `{"id":"sbx1","status":"stopped","etag":"e5","display_name":"after","_info":"A sandbox."}`)
			})

			if err := call(created); err != nil {
				t.Fatal(err)
			}

			if created.Status() != sandbox.SandboxStatusStopped || created.DisplayName() != "after" || created.Info().ETag != "e5" {
				t.Fatalf("handle = %v, ETag %q", created, created.Info().ETag)
			}
		})
	}
}

func TestFailedCallLeavesTheHandleUnchanged(t *testing.T) {
	for name, call := range callsThatStoreAState() {
		t.Run(name, func(t *testing.T) {
			created, _ := createHandle(t, serveError(http.StatusBadRequest, "", errorEnvelope("invalid_argument", "")))
			before := created.Info()

			err := call(created)

			if err == nil || !reflect.DeepEqual(created.Info(), before) {
				t.Fatalf("error = %v, info = %+v, want an error and %+v", err, created.Info(), before)
			}
		})
	}
}

func TestStopWhoseContextEndsWhileWaitingLeavesTheHandleUnchanged(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	created, _ := createHandle(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/stop") {
			w.Header().Set("Location", "/v0/operations/sandbox-stop-sbx1")
			writeJSON(w, http.StatusAccepted, sandboxJSON("sbx1", "stopping", "e3"))
			return
		}
		cancel()
		writeJSON(w, http.StatusOK, operationJSON("sandbox-stop-sbx1", "sandbox-stop", "/v0/sandboxes/sbx1", "running"))
	})
	before := created.Info()

	err := created.Stop(ctx)

	if !errors.Is(err, context.Canceled) || !reflect.DeepEqual(created.Info(), before) {
		t.Fatalf("error = %v, info = %+v, want context.Canceled and %+v", err, created.Info(), before)
	}
}

func TestWaitOfBeginStartOrBeginStopUpdatesTheHandleAndReturnsIt(t *testing.T) {
	begins := map[string]func(*sandbox.Sandbox) (*sandbox.Operation[*sandbox.Sandbox], error){
		"start": func(box *sandbox.Sandbox) (*sandbox.Operation[*sandbox.Sandbox], error) {
			return box.BeginStart(context.Background())
		},
		"stop": func(box *sandbox.Sandbox) (*sandbox.Operation[*sandbox.Sandbox], error) {
			return box.BeginStop(context.Background())
		},
	}
	for name, begin := range begins {
		t.Run(name, func(t *testing.T) {
			created, _ := createHandle(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost:
					w.Header().Set("Location", "/v0/operations/op1")
					writeJSON(w, http.StatusAccepted, sandboxJSON("sbx1", "running", "e3"))
				case strings.HasPrefix(r.URL.Path, "/v0/operations/"):
					writeJSON(w, http.StatusOK, operationJSON("op1", "sandbox-"+name, "/v0/sandboxes/sbx1", "succeeded"))
				default:
					writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e4"))
				}
			})
			op, err := begin(created)
			if err != nil {
				t.Fatal(err)
			}

			waited, err := op.Wait(context.Background())
			if err != nil {
				t.Fatal(err)
			}

			if waited != created || created.Info().ETag != "e4" {
				t.Fatalf("Wait returned %p, want the handle %p; ETag = %q", waited, created, created.Info().ETag)
			}
		})
	}
}

func TestRefreshThatStartedBeforeAStopDoesNotOverwriteTheStoppedState(t *testing.T) {
	refreshArrived := make(chan struct{})
	releaseRefresh := make(chan struct{})
	release := sync.OnceFunc(func() { close(releaseRefresh) })
	created, _ := createHandle(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet:
			close(refreshArrived)
			<-releaseRefresh
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e2"))
		case strings.HasSuffix(r.URL.Path, "/stop"):
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "stopped", "e3"))
		}
	})
	t.Cleanup(release)
	refreshed := make(chan error, 1)
	go func() { refreshed <- created.Refresh(context.Background()) }()
	<-refreshArrived

	if err := created.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	release()
	if err := <-refreshed; err != nil {
		t.Fatal(err)
	}

	if info := created.Info(); info.Status != sandbox.SandboxStatusStopped || info.ETag != "e3" {
		t.Fatalf("info = %+v, want the stopped state the Stop stored", info)
	}
}

func TestConcurrentReadersSeeOneWholeState(t *testing.T) {
	states := []string{
		`{"id":"sbx1","status":"running","etag":"up-1","display_name":"up","_info":"A sandbox."}`,
		`{"id":"sbx1","status":"stopped","etag":"down-1","display_name":"down","_info":"A sandbox."}`,
	}
	var reads atomic.Int32
	created, _ := createHandle(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, states[int(reads.Add(1))%len(states)])
	})
	wholeInfos := map[string]bool{`sbx1 "demo" running e1`: true, `sbx1 "up" running up-1`: true, `sbx1 "down" stopped down-1`: true}

	var refreshes sync.WaitGroup
	for range 4 {
		refreshes.Go(func() {
			for range 25 {
				if err := created.Refresh(context.Background()); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	refreshed := make(chan struct{})
	go func() { refreshes.Wait(); close(refreshed) }()

	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() {
			for {
				info := created.Info()
				seen := fmt.Sprintf("%s %q %s %s", info.ID, info.DisplayName, info.Status, info.ETag)
				if !wholeInfos[seen] {
					t.Errorf("reader saw %s, a mix of states", seen)
					return
				}
				select {
				case <-refreshed:
					return
				default:
				}
			}
		})
	}
	readers.Wait()
}

func TestConcurrencyChecksUseTheETagOfTheCurrentState(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(*sandbox.Sandbox) error{
		"update": func(box *sandbox.Sandbox) error { return box.Update(ctx, sandbox.SandboxPatch{DisplayName: "x"}) },
		"start":  func(box *sandbox.Sandbox) error { return box.Start(ctx) },
		"stop":   func(box *sandbox.Sandbox) error { return box.Stop(ctx) },
		"delete": func(box *sandbox.Sandbox) error { return box.Delete(ctx) },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			created, log := createHandle(t, nil, sandbox.WithClientConcurrencyChecks())
			if err := created.Refresh(ctx); err != nil {
				t.Fatal(err)
			}

			if err := call(created); err != nil {
				t.Fatal(err)
			}

			if got := lastRequest(log).header.Get("If-Match"); got != `"e2"` {
				t.Fatalf("If-Match = %q, want the ETag the refresh read", got)
			}
		})
	}
}

func ifMatchOf(log *requestLog, method string) []string {
	var ifMatch []string
	for _, request := range log.all() {
		if request.method == method && strings.HasPrefix(request.path, "/v0/sandboxes/sbx1") {
			ifMatch = append(ifMatch, request.header.Get("If-Match"))
		}
	}
	return ifMatch
}

func TestSecondUpdateUnderConcurrencyChecksSendsTheETagOfTheFirstAnswer(t *testing.T) {
	var patches atomic.Int32
	created, log := createHandle(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", fmt.Sprintf("e%d", patches.Add(1)+1)))
	}, sandbox.WithClientConcurrencyChecks())
	ctx := context.Background()

	for _, name := range []string{"first", "second"} {
		if err := created.Update(ctx, sandbox.SandboxPatch{DisplayName: name}); err != nil {
			t.Fatal(err)
		}
	}

	if got, want := ifMatchOf(log, http.MethodPatch), []string{`"e1"`, `"e2"`}; !slices.Equal(got, want) {
		t.Fatalf("If-Match of the updates = %v, want %v", got, want)
	}
}

func TestStopAfterStartUnderConcurrencyChecksSendsTheETagOfTheStartedSandbox(t *testing.T) {
	created, log := createHandle(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			w.Header().Set("Location", "/v0/operations/sandbox-"+strings.TrimPrefix(r.URL.Path, "/v0/sandboxes/sbx1/"))
			writeJSON(w, http.StatusAccepted, sandboxJSON("sbx1", "running", "e2"))
		case strings.HasPrefix(r.URL.Path, "/v0/operations/"):
			kind := strings.TrimPrefix(r.URL.Path, "/v0/operations/")
			writeJSON(w, http.StatusOK, operationJSON(kind, kind, "/v0/sandboxes/sbx1", "succeeded"))
		default:
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e3"))
		}
	}, sandbox.WithClientConcurrencyChecks())
	ctx := context.Background()

	if err := created.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := created.Stop(ctx); err != nil {
		t.Fatal(err)
	}

	if got, want := ifMatchOf(log, http.MethodPost), []string{`"e1"`, `"e3"`}; !slices.Equal(got, want) {
		t.Fatalf("If-Match of start then stop = %v, want %v", got, want)
	}
}

func TestAccessorsReadTheStateOfTheHandle(t *testing.T) {
	created, _ := createHandle(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"id":"sbx1","status":"running","etag":"e2","display_name":"demo","_info":"A sandbox."}`)
	})
	if err := created.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	if created.ID() != "sbx1" || created.DisplayName() != "demo" || created.Status() != sandbox.SandboxStatusRunning || created.String() != `sbx1 "demo" (running)` {
		t.Fatalf("ID %q, DisplayName %q, Status %q, String %q", created.ID(), created.DisplayName(), created.Status(), created.String())
	}
}

func TestInfoSharesNoMapOrSliceWithTheHandle(t *testing.T) {
	client, _ := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"id":"sbx1","status":"failed","etag":"e1","kits":[{"ref":"oci://docker.io/acme/agent:1","kind":"workload","args":{"repo":"octocat/Hello-World"}}],"bindings":`+bindingsJSON+`,`+
			`"labels":{"team":"sdk"},"environment":{"A":"1"},"failure":{"reason":"image_pull_failed","message":"no such image"},"_info":"A sandbox."}`)
	})
	box, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}

	changed := box.Info()
	changed.Kits[0].Ref = "changed"
	changed.Kits[0].Args["repo"] = "changed"
	changed.Labels["team"] = "changed"
	changed.Environment["A"] = "changed"
	changed.Failure.Reason = "changed"
	changed.Bindings.Credentials[0].SecretID = "changed"
	changed.Bindings.Volumes[0].VolumeID = "changed"

	info := box.Info()
	if info.Kits[0].Ref != "oci://docker.io/acme/agent:1" || info.Kits[0].Args["repo"] != "octocat/Hello-World" || info.Labels["team"] != "sdk" || info.Environment["A"] != "1" || info.Failure.Reason != "image_pull_failed" || info.Bindings.Credentials[0].SecretID != "sec1" || info.Bindings.Volumes[0].VolumeID != "vol1" {
		t.Fatalf("info = %+v, changed by a copy", info)
	}
}

func TestStopAnsweredWith200KeepsTheBindingsOfTheLastRead(t *testing.T) {
	client, _ := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/stop") {
			writeJSON(w, http.StatusOK, `{"id":"sbx1","status":"stopped","etag":"e2","_info":"A sandbox."}`)
			return
		}
		writeJSON(w, http.StatusOK, `{"id":"sbx1","status":"running","etag":"e1","bindings":`+bindingsJSON+`,"_info":"A sandbox."}`)
	})
	box, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}

	if err := box.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}

	if info := box.Info(); info.Status != sandbox.SandboxStatusStopped || !reflect.DeepEqual(info.Bindings, reportedBindings) {
		t.Fatalf("after a stop answered without bindings: status %q, bindings %+v; want stopped with the bindings of the read", info.Status, info.Bindings)
	}
}

func TestStopKeepsTheBindingsOfARefreshThatStoredWhileItWaited(t *testing.T) {
	stopArrived := make(chan struct{})
	releaseStop := make(chan struct{})
	release := sync.OnceFunc(func() { close(releaseStop) })
	var reads atomic.Int32
	client, _ := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/stop"):
			close(stopArrived)
			<-releaseStop
			writeJSON(w, http.StatusOK, `{"id":"sbx1","status":"stopped","etag":"e3","_info":"A sandbox."}`)
		case reads.Add(1) == 1:
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e1"))
		default:
			writeJSON(w, http.StatusOK, `{"id":"sbx1","status":"running","etag":"e2","bindings":`+bindingsJSON+`,"_info":"A sandbox."}`)
		}
	})
	t.Cleanup(release)
	box, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- box.Stop(context.Background()) }()
	<-stopArrived

	if err := box.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	release()
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}

	if info := box.Info(); info.Status != sandbox.SandboxStatusStopped || !reflect.DeepEqual(info.Bindings, reportedBindings) {
		t.Fatalf("after the stop: status %q, bindings %+v; want stopped with the bindings the refresh stored", info.Status, info.Bindings)
	}
}

func TestZeroSandboxReadsAsZeroValues(t *testing.T) {
	box := &sandbox.Sandbox{}

	if box.ID() != "" || box.DisplayName() != "" || box.Status() != "" || !reflect.DeepEqual(box.Info(), sandbox.SandboxInfo{}) || box.String() != "" {
		t.Fatalf("ID %q, DisplayName %q, Status %q, Info %+v, String %q; want zero values", box.ID(), box.DisplayName(), box.Status(), box.Info(), box.String())
	}
}

func TestRefreshOfAListedHandleReadsTheFullState(t *testing.T) {
	client, _ := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v0/sandboxes" {
			listPages(w, r)
			return
		}
		writeJSON(w, http.StatusOK, `{"id":"a","status":"running","etag":"ea","labels":{"team":"sdk"},"_info":"A sandbox."}`)
	})
	page, err := client.Sandboxes.ListPage(context.Background(), sandbox.ListSandboxesOptions{}, "")
	if err != nil {
		t.Fatal(err)
	}
	listed := page.Items[0]
	partial := listed.Info()

	if err := listed.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	if partial.Labels != nil || listed.Info().Labels["team"] != "sdk" {
		t.Fatalf("labels before Refresh = %v, after = %v", partial.Labels, listed.Info().Labels)
	}
}

func TestListedHandleIsPartialUntilRefreshed(t *testing.T) {
	client, _ := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v0/sandboxes" {
			listPages(w, r)
			return
		}
		writeJSON(w, http.StatusOK, sandboxJSON("a", "running", "ea"))
	})
	page, err := client.Sandboxes.ListPage(context.Background(), sandbox.ListSandboxesOptions{}, "")
	if err != nil {
		t.Fatal(err)
	}
	listed := page.Items[0]
	beforeRefresh := listed.Info().Partial

	if err := listed.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	if !beforeRefresh || listed.Info().Partial {
		t.Fatalf("Partial before Refresh = %t, after = %t; want true then false", beforeRefresh, listed.Info().Partial)
	}
}

func TestSandboxReadByGetIsNotPartial(t *testing.T) {
	client, _ := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e1"))
	})

	got, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}

	if got.Info().Partial {
		t.Fatal("Partial = true, want false")
	}
}

func TestRefreshOfAListedHandleReadsItsPortsAndEndpoint(t *testing.T) {
	client, _ := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v0/sandboxes" {
			listPages(w, r)
			return
		}
		writeJSON(w, http.StatusOK, `{"id":"a","status":"running","etag":"ea",`+portsAndEndpointJSON+`,"_info":"A sandbox."}`)
	})
	page, err := client.Sandboxes.ListPage(context.Background(), sandbox.ListSandboxesOptions{}, "")
	if err != nil {
		t.Fatal(err)
	}
	listed := page.Items[0]
	partial := listed.Info()

	if err := listed.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	refreshed := listed.Info()
	if partial.Ports != nil || partial.Endpoint != nil || !reflect.DeepEqual(refreshed.Ports, reportedPorts) || !reflect.DeepEqual(refreshed.Endpoint, &reportedEndpoint) {
		t.Fatalf("before Refresh: ports %+v, endpoint %+v; after: ports %+v, endpoint %+v", partial.Ports, partial.Endpoint, refreshed.Ports, refreshed.Endpoint)
	}
}

func TestUpdateIsNotOverwrittenByARefreshThatReadTheOlderState(t *testing.T) {
	patchArrived := make(chan struct{})
	releasePatch := make(chan struct{})
	release := sync.OnceFunc(func() { close(releasePatch) })
	created, _ := createHandle(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPatch:
			close(patchArrived)
			<-releasePatch
			writeJSON(w, http.StatusOK, `{"id":"sbx1","status":"running","etag":"e3","display_name":"renamed","_info":"A sandbox."}`)
		case http.MethodGet:
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e2"))
		}
	})
	t.Cleanup(release)
	updated := make(chan error, 1)
	go func() { updated <- created.Update(context.Background(), sandbox.SandboxPatch{DisplayName: "renamed"}) }()
	<-patchArrived

	if err := created.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if created.Info().ETag != "e2" {
		t.Fatalf("ETag after the refresh = %q, want the e2 it read", created.Info().ETag)
	}
	release()
	if err := <-updated; err != nil {
		t.Fatal(err)
	}

	if created.DisplayName() != "renamed" || created.Info().ETag != "e3" {
		t.Fatalf("handle = %v, ETag %q; want the update's state with e3", created, created.Info().ETag)
	}
}

func TestAcceptedStartOrStopThatFailsLeavesTheHandleUnchanged(t *testing.T) {
	calls := map[string]func(*sandbox.Sandbox) error{
		"start": func(box *sandbox.Sandbox) error { return box.Start(context.Background()) },
		"stop":  func(box *sandbox.Sandbox) error { return box.Stop(context.Background()) },
	}
	failures := map[string]struct {
		operationStatus string
		finalRead       http.HandlerFunc
	}{
		"operation failed": {"failed", func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "stopped", "e4"))
		}},
		"final read failed": {"succeeded", serveError(http.StatusInternalServerError, "", errorEnvelope("internal", ""))},
	}
	for callName, call := range calls {
		for failureName, failure := range failures {
			t.Run(callName+" "+failureName, func(t *testing.T) {
				created, _ := createHandle(t, func(w http.ResponseWriter, r *http.Request) {
					switch {
					case r.Method == http.MethodPost:
						w.Header().Set("Location", "/v0/operations/op1")
						writeJSON(w, http.StatusAccepted, sandboxJSON("sbx1", "stopping", "e3"))
					case strings.HasPrefix(r.URL.Path, "/v0/operations/"):
						writeJSON(w, http.StatusOK, operationJSON("op1", "sandbox-"+callName, "/v0/sandboxes/sbx1", failure.operationStatus))
					default:
						failure.finalRead(w, r)
					}
				})
				before := created.Info()

				err := call(created)

				if err == nil || !reflect.DeepEqual(created.Info(), before) {
					t.Fatalf("error = %v, info = %+v, want an error and %+v", err, created.Info(), before)
				}
			})
		}
	}
}

func handleWithoutETag(t *testing.T, opts ...sandbox.CloudOption) (*sandbox.Sandbox, *requestLog) {
	t.Helper()
	client, log := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v0/sandboxes":
			listPages(w, r)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			writeJSON(w, http.StatusOK, sandboxJSON("b", "running", "eb"))
		}
	}, opts...)
	page, err := client.Sandboxes.ListPage(context.Background(), sandbox.ListSandboxesOptions{}, "")
	if err != nil {
		t.Fatal(err)
	}
	withoutETag := page.Items[1]
	if withoutETag.Info().ETag != "" {
		t.Fatalf("listed handle has ETag %q, want none", withoutETag.Info().ETag)
	}
	return withoutETag, log
}

func conditionalCalls() map[string]func(*sandbox.Sandbox) error {
	ctx := context.Background()
	return map[string]func(*sandbox.Sandbox) error{
		"update": func(box *sandbox.Sandbox) error { return box.Update(ctx, sandbox.SandboxPatch{DisplayName: "x"}) },
		"start":  func(box *sandbox.Sandbox) error { return box.Start(ctx) },
		"stop":   func(box *sandbox.Sandbox) error { return box.Stop(ctx) },
		"delete": func(box *sandbox.Sandbox) error { return box.Delete(ctx) },
		"begin start": func(box *sandbox.Sandbox) error {
			_, err := box.BeginStart(ctx)
			return err
		},
		"begin stop": func(box *sandbox.Sandbox) error {
			_, err := box.BeginStop(ctx)
			return err
		},
		"begin delete": func(box *sandbox.Sandbox) error {
			_, err := box.BeginDelete(ctx)
			return err
		},
	}
}

func TestNoCallSendsIfMatchWithoutConcurrencyChecks(t *testing.T) {
	for name, call := range conditionalCalls() {
		t.Run(name, func(t *testing.T) {
			created, log := createHandle(t, nil)

			if err := call(created); err != nil {
				t.Fatal(err)
			}

			if got := lastRequest(log).header.Get("If-Match"); got != "" {
				t.Fatalf("If-Match = %q, want none", got)
			}
		})
	}
}

func TestConcurrencyChecksSendTheHandlesETag(t *testing.T) {
	for name, call := range conditionalCalls() {
		t.Run(name, func(t *testing.T) {
			created, log := createHandle(t, nil, sandbox.WithClientConcurrencyChecks())

			if err := call(created); err != nil {
				t.Fatal(err)
			}

			if got := lastRequest(log).header.Get("If-Match"); got != `"e1"` {
				t.Fatalf("If-Match = %q, want the handle's ETag", got)
			}
		})
	}
}

func TestStaleETagUnderConcurrencyChecksIsAPreconditionFailure(t *testing.T) {
	for name, call := range conditionalCalls() {
		t.Run(name, func(t *testing.T) {
			created, log := createHandle(t, serveError(http.StatusPreconditionFailed, "", errorEnvelope("failed_precondition", "")), sandbox.WithClientConcurrencyChecks())
			before := created.Info()
			sent := len(log.all())

			err := call(created)

			if !errors.Is(err, sandbox.ErrFailedPrecondition) || !reflect.DeepEqual(created.Info(), before) || len(log.all()) != sent+1 {
				t.Fatalf("error = %v, info = %+v, requests = %v, want ErrFailedPrecondition, %+v and one request", err, created.Info(), log.lines(), before)
			}
		})
	}
}

func TestHandleWithoutAnETagUnderConcurrencyChecksIsRefusedBeforeTheRequest(t *testing.T) {
	for name, call := range conditionalCalls() {
		t.Run(name, func(t *testing.T) {
			withoutETag, log := handleWithoutETag(t, sandbox.WithClientConcurrencyChecks())
			before, featureReads := len(log.all()), log.featureHits()

			err := call(withoutETag)

			if err == nil || !strings.Contains(err.Error(), "Refresh") || len(log.all()) != before || log.featureHits() != featureReads {
				t.Fatalf("error = %v, requests = %v, feature reads = %d", err, log.lines(), log.featureHits()-featureReads)
			}
		})
	}
}

func TestUpdateWithoutConcurrencyChecksSendsNoIfMatchAndStoresTheAnswersETag(t *testing.T) {
	created, log := createHandle(t, nil)

	if err := created.Update(context.Background(), sandbox.SandboxPatch{DisplayName: "renamed"}); err != nil {
		t.Fatal(err)
	}

	if got := lastRequest(log); got.method != http.MethodPatch || got.header.Get("If-Match") != "" || created.Info().ETag != "e2" {
		t.Fatalf("request = %+v, etag = %q, want no If-Match and the ETag of the answer", got, created.Info().ETag)
	}
}

func TestUpdateOfAHandleWithoutAnETagIsSentWithoutIfMatchByDefault(t *testing.T) {
	withoutETag, log := handleWithoutETag(t)

	if err := withoutETag.Update(context.Background(), sandbox.SandboxPatch{DisplayName: "x"}); err != nil {
		t.Fatal(err)
	}

	if got := lastRequest(log); got.method != http.MethodPatch || got.header.Get("If-Match") != "" {
		t.Fatalf("request = %+v", got)
	}
}
