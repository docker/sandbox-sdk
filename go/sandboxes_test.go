package sandbox_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func sandboxClient(t *testing.T, handler http.HandlerFunc, opts ...sandbox.CloudOption) (*sandbox.Client, *requestLog) {
	t.Helper()
	api, log := newSandboxAPI(t, handler)
	return newClient(t, api, withToken("t"), append([]sandbox.CloudOption{sandbox.WithClientPollInterval(0)}, opts...)...), log
}

func createdAs201(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e1"))
		return
	}
	w.Header().Set("Location", "/v0/sandboxes/sbx1")
	writeJSON(w, http.StatusCreated, sandboxJSON("sbx1", "running", "e1"))
}

func decodeBody(t *testing.T, body string) map[string]any {
	t.Helper()
	var decoded map[string]any
	if err := json.Unmarshal([]byte(body), &decoded); err != nil {
		t.Fatalf("body %q: %v", body, err)
	}
	return decoded
}

func TestCreateSendsTheSpec(t *testing.T) {
	client, log := sandboxClient(t, createdAs201)
	spec := sandbox.NewSpec(
		sandbox.WithSpecKitArgs("docker.io/acme/agent:1", map[string]string{"model": "m1"}),
		sandbox.WithSpecKitArgs("docker.io/acme/tools:2", map[string]string{"level": "3"}),
		sandbox.WithSpecCredential("github", "sec1"),
		sandbox.WithSpecVolume("/data", "vol1"),
		sandbox.WithSpecPolicyIDs("pol1", "pol2"),
		sandbox.WithSpecPlatform("linux", "arm64"),
		sandbox.WithSpecEnvironment(map[string]string{"A": "1"}),
		sandbox.WithSpecLabels(map[string]string{"team": "sdk"}),
		sandbox.WithSpecCPUs(2),
		sandbox.WithSpecMemoryMiB(4096),
		sandbox.WithSpecTimeout(30*time.Minute),
		sandbox.WithSpecOnTimeout(sandbox.OnTimeoutStop),
	)

	if _, err := client.Sandboxes.Create(context.Background(), sandbox.WithCreateDisplayName("demo"), spec); err != nil {
		t.Fatal(err)
	}

	want := decodeBody(t, `{"display_name":"demo","kits":[{"ref":"docker.io/acme/agent:1","args":{"model":"m1"}},{"ref":"docker.io/acme/tools:2","args":{"level":"3"}}],`+
		`"bindings":{"credentials":[{"service":"github","secret_id":"sec1"}],"volumes":[{"path":"/data","volume_id":"vol1"}]},`+
		`"policy_ids":["pol1","pol2"],"platform":{"os":"linux","architecture":"arm64"},"environment":{"A":"1"},"labels":{"team":"sdk"},`+
		`"resources":{"cpus":2,"memory_mib":4096},"timeout_seconds":1800,"on_timeout":"stop"}`)
	requests := log.all()
	if !slices.Equal(log.lines(), []string{"POST /v0/sandboxes", "GET /v0/sandboxes/sbx1"}) {
		t.Fatalf("requests = %v", log.lines())
	}
	if got := decodeBody(t, requests[0].body); !reflect.DeepEqual(got, want) {
		t.Fatalf("body = %v, want %v", got, want)
	}
}

func TestCreateCarriesAGeneratedIdempotencyKey(t *testing.T) {
	client, log := sandboxClient(t, createdAs201)

	for range 2 {
		if _, err := client.Sandboxes.Create(context.Background()); err != nil {
			t.Fatal(err)
		}
	}

	valid := regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	requests := log.all()
	first, second := requests[0].header.Get("Idempotency-Key"), requests[2].header.Get("Idempotency-Key")
	if !valid.MatchString(first) || !valid.MatchString(second) || first == second {
		t.Fatalf("keys = %q, %q", first, second)
	}
}

func TestCallerSuppliedIdempotencyKeyIsSent(t *testing.T) {
	client, log := sandboxClient(t, createdAs201)

	if _, err := client.Sandboxes.Create(context.Background(), sandbox.WithIdempotencyKey("my-key-1")); err != nil {
		t.Fatal(err)
	}

	if got := log.all()[0].header.Get("Idempotency-Key"); got != "my-key-1" {
		t.Fatalf("Idempotency-Key = %q", got)
	}
}

func TestRetryOfACreateReusesItsIdempotencyKey(t *testing.T) {
	var calls atomic.Int32
	client, log := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			serveError(http.StatusServiceUnavailable, "", errorEnvelope("unavailable", ""))(w, r)
			return
		}
		createdAs201(w, r)
	})

	if _, err := client.Sandboxes.Create(context.Background()); err != nil {
		t.Fatal(err)
	}

	requests := log.all()
	if len(requests) != 3 || requests[0].header.Get("Idempotency-Key") == "" || requests[0].header.Get("Idempotency-Key") != requests[1].header.Get("Idempotency-Key") {
		t.Fatalf("requests = %v", log.lines())
	}
}

func TestCreateAnswered201ReturnsWithoutPolling(t *testing.T) {
	client, log := sandboxClient(t, createdAs201)

	created, err := client.Sandboxes.Create(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(log.lines(), []string{"POST /v0/sandboxes", "GET /v0/sandboxes/sbx1"}) || created.ID() != "sbx1" || created.Info().ETag != "e1" {
		t.Fatalf("requests = %v, sandbox = %+v", log.lines(), created.Info())
	}
}

const readAfterCreateJSON = `{"id":"sbx1","status":"running","etag":"e2","display_name":"demo","created_at":"2026-11-30T10:00:00Z",` +
	`"image_ref":"docker.io/acme/agent@sha256:aa","environment":{"A":"1"},"_info":"A sandbox."}`

func createdAs201ThenRead(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, readAfterCreateJSON)
		return
	}
	createdAs201(w, r)
}

func assertReadAfterCreate(t *testing.T, info sandbox.SandboxInfo) {
	t.Helper()
	createdAt := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	if !info.CreatedAt.Equal(createdAt) || info.ImageRef != "docker.io/acme/agent@sha256:aa" || !maps.Equal(info.Environment, map[string]string{"A": "1"}) || info.ETag != "e2" {
		t.Fatalf("info = %+v", info)
	}
}

func TestCreateAnswered201ReturnsTheSandboxReadAfterIt(t *testing.T) {
	client, log := sandboxClient(t, createdAs201ThenRead)

	created, err := client.Sandboxes.Create(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	want := []string{"POST /v0/sandboxes", "GET /v0/sandboxes/sbx1"}
	if !slices.Equal(log.lines(), want) {
		t.Fatalf("requests = %v, want %v", log.lines(), want)
	}
	assertReadAfterCreate(t, created.Info())
}

func TestWaitOfBeginCreateAnswered201ReturnsTheSandboxReadAfterIt(t *testing.T) {
	client, log := sandboxClient(t, createdAs201ThenRead)
	op, err := client.Sandboxes.BeginCreate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	before := slices.Clone(log.lines())

	created, err := op.Wait(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(before, []string{"POST /v0/sandboxes"}) || !slices.Equal(log.lines(), []string{"POST /v0/sandboxes", "GET /v0/sandboxes/sbx1"}) {
		t.Fatalf("requests before Wait = %v, after = %v", before, log.lines())
	}
	assertReadAfterCreate(t, created.Info())
}

func TestCreateDeletesTheSandboxWhenTheReadAfter201Fails(t *testing.T) {
	client, log := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			serveError(http.StatusInternalServerError, "req-read", errorEnvelope("internal", ""))(w, r)
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			createdAs201(w, r)
		}
	})

	_, err := client.Sandboxes.Create(context.Background())

	var apiErr *sandbox.Error
	if !errors.As(err, &apiErr) || apiErr.RequestID != "req-read" || !slices.Equal(deleteLines(log), []string{"DELETE /v0/sandboxes/sbx1?force=true"}) {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestOperationStateOfACreateAnswered201NamesKindAndResourceWithoutAnID(t *testing.T) {
	client, _ := sandboxClient(t, createdAs201)

	op, err := client.Sandboxes.BeginCreate(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	want := sandbox.OperationState{Kind: "sandbox-create", Resource: "/v0/sandboxes/sbx1", Status: sandbox.OperationStatusSucceeded}
	if op.State() != want {
		t.Fatalf("state = %+v, want %+v", op.State(), want)
	}
}

func acceptedCreate(opStatuses ...string) http.HandlerFunc {
	var polls atomic.Int32
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v0/sandboxes":
			w.Header().Set("Location", "/v0/operations/sandbox-create-sbx1")
			writeJSON(w, http.StatusAccepted, sandboxJSON("sbx1", "creating", "e0"))
		case strings.HasPrefix(r.URL.Path, "/v0/operations/"):
			i := int(polls.Add(1)) - 1
			status := opStatuses[min(i, len(opStatuses)-1)]
			writeJSON(w, http.StatusOK, operationJSON("sandbox-create-sbx1", "sandbox-create", "/v0/sandboxes/sbx1", status))
		default:
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e2"))
		}
	}
}

func TestCreateAnswered202WaitsForTheOperationAndReturnsTheSandbox(t *testing.T) {
	client, log := sandboxClient(t, acceptedCreate("running", "succeeded"))

	created, err := client.Sandboxes.Create(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	want := []string{"POST /v0/sandboxes", "GET /v0/operations/sandbox-create-sbx1", "GET /v0/operations/sandbox-create-sbx1", "GET /v0/sandboxes/sbx1"}
	if !slices.Equal(log.lines(), want) {
		t.Fatalf("requests = %v, want %v", log.lines(), want)
	}
	if info := created.Info(); info.Status != sandbox.SandboxStatusRunning || info.ETag != "e2" {
		t.Fatalf("info = %+v", info)
	}
}

func TestCreateReturnsAHandleWithTheBindingsOfTheReadAfterIt(t *testing.T) {
	for name, create := range map[string]http.HandlerFunc{"201": createdAs201, "202": acceptedCreate("succeeded")} {
		t.Run(name, func(t *testing.T) {
			client, _ := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Path == "/v0/sandboxes/sbx1" {
					writeJSON(w, http.StatusOK, `{"id":"sbx1","status":"running","etag":"e2","bindings":`+bindingsJSON+`,"_info":"A sandbox."}`)
					return
				}
				create(w, r)
			})

			created, err := client.Sandboxes.Create(context.Background())
			if err != nil {
				t.Fatal(err)
			}

			if got := created.Info().Bindings; !reflect.DeepEqual(got, reportedBindings) {
				t.Fatalf("bindings = %+v, want those of the read after the create %+v", got, reportedBindings)
			}
		})
	}
}

func TestCreateReturnsAHandleWithThePortsAndEndpointOfTheReadAfterIt(t *testing.T) {
	for name, create := range map[string]http.HandlerFunc{"201": createdAs201, "202": acceptedCreate("succeeded")} {
		t.Run(name, func(t *testing.T) {
			client, _ := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Path == "/v0/sandboxes/sbx1" {
					writeJSON(w, http.StatusOK, `{"id":"sbx1","status":"running","etag":"e2",`+portsAndEndpointJSON+`,"_info":"A sandbox."}`)
					return
				}
				create(w, r)
			})

			created, err := client.Sandboxes.Create(context.Background())
			if err != nil {
				t.Fatal(err)
			}

			if info := created.Info(); !reflect.DeepEqual(info.Ports, reportedPorts) || !reflect.DeepEqual(info.Endpoint, &reportedEndpoint) {
				t.Fatalf("ports = %+v, endpoint = %+v; want those of the read after the create", info.Ports, info.Endpoint)
			}
		})
	}
}

func TestGetOfASandboxWithoutPortsAndEndpointReportsNeither(t *testing.T) {
	client, _ := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e1"))
	})

	got, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}

	if info := got.Info(); info.Ports != nil || info.Endpoint != nil {
		t.Fatalf("ports = %+v, endpoint = %+v; want neither", info.Ports, info.Endpoint)
	}
}

func TestMutatingTheReturnedPortsAndEndpointLeavesTheHandleUnchanged(t *testing.T) {
	client, _ := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"id":"sbx1","status":"running",`+portsAndEndpointJSON+`,"_info":"A sandbox."}`)
	})
	got, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}
	returned := got.Info()

	returned.Ports[0].URL = "changed"
	returned.Endpoint.URI = "changed"

	if info := got.Info(); !reflect.DeepEqual(info.Ports, reportedPorts) || !reflect.DeepEqual(info.Endpoint, &reportedEndpoint) {
		t.Fatalf("ports = %+v, endpoint = %+v; want the values the API reported", info.Ports, info.Endpoint)
	}
}

func TestBeginCreateReturnsAnOperationWithItsLastKnownState(t *testing.T) {
	client, _ := sandboxClient(t, acceptedCreate("succeeded"))

	op, err := client.Sandboxes.BeginCreate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	before := op.State()
	if _, err := op.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}

	after := op.State()
	if before != (sandbox.OperationState{ID: "sandbox-create-sbx1", Kind: "sandbox-create", Resource: "/v0/sandboxes/sbx1", Status: sandbox.OperationStatusRunning}) {
		t.Fatalf("state before = %+v", before)
	}
	if after != (sandbox.OperationState{ID: "sandbox-create-sbx1", Kind: "sandbox-create", Resource: "/v0/sandboxes/sbx1", Status: sandbox.OperationStatusSucceeded}) {
		t.Fatalf("state after = %+v", after)
	}
}

func TestFailedOperationIsAnOperationError(t *testing.T) {
	handler := acceptedCreate("failed")
	client, _ := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v0/operations/") {
			writeJSON(w, http.StatusOK, `{"id":"sandbox-create-sbx1","kind":"sandbox-create","resource":"/v0/sandboxes/sbx1","status":"failed","done":true,"superseded":false,`+
				`"failure":{"reason":"image_pull_failed","message":"no such image"},"_info":"An operation."}`)
			return
		}
		handler(w, r)
	})

	_, err := client.Sandboxes.Create(context.Background())

	var opErr *sandbox.OperationError
	if !errors.Is(err, sandbox.ErrOperationFailed) || !errors.As(err, &opErr) || opErr.State.Failure == nil || opErr.State.Failure.Reason != "image_pull_failed" {
		t.Fatalf("error = %v", err)
	}
}

func deleteLines(log *requestLog) []string {
	var lines []string
	for _, r := range log.all() {
		if r.method == http.MethodDelete {
			lines = append(lines, r.String()+"?"+r.query)
		}
	}
	return lines
}

func TestCreateDeletesTheSandboxWhenTheLocationIsRefused(t *testing.T) {
	client, log := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Location", "https://elsewhere.example/v0/operations/x")
		writeJSON(w, http.StatusAccepted, sandboxJSON("sbx1", "creating", "e0"))
	})

	_, err := client.Sandboxes.Create(context.Background())

	if err == nil || !strings.Contains(err.Error(), "not an operation of the API host") || !slices.Equal(deleteLines(log), []string{"DELETE /v0/sandboxes/sbx1?force=true"}) {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestCreateDeletesTheSandboxWhenTheOperationFails(t *testing.T) {
	client, log := sandboxClient(t, acceptedCreate("failed"))

	_, err := client.Sandboxes.Create(context.Background())

	if !errors.Is(err, sandbox.ErrOperationFailed) || !slices.Equal(deleteLines(log), []string{"DELETE /v0/sandboxes/sbx1?force=true"}) {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestCreateDeletesTheSandboxWhenItsContextEndsWhileWaiting(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	accepted := acceptedCreate("running")
	client, log := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v0/operations/") {
			cancel()
		}
		accepted(w, r)
	})

	_, err := client.Sandboxes.Create(ctx)

	if !errors.Is(err, context.Canceled) || !slices.Equal(deleteLines(log), []string{"DELETE /v0/sandboxes/sbx1?force=true"}) {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestCreateDeletesTheSandboxWhenPollingFails(t *testing.T) {
	accepted := acceptedCreate("running")
	client, log := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v0/operations/") {
			serveError(http.StatusInternalServerError, "", errorEnvelope("internal", ""))(w, r)
			return
		}
		accepted(w, r)
	})

	_, err := client.Sandboxes.Create(context.Background())

	if err == nil || !slices.Equal(deleteLines(log), []string{"DELETE /v0/sandboxes/sbx1?force=true"}) {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestBeginCreateExposesTheSandboxIDBeforeWaiting(t *testing.T) {
	client, _ := sandboxClient(t, acceptedCreate("succeeded"))

	op, err := client.Sandboxes.BeginCreate(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if op.ResourceID() != "sbx1" {
		t.Fatalf("ResourceID = %q", op.ResourceID())
	}
}

func TestEndedWaitOfBeginCreateDeletesNothingAndCanWaitAgain(t *testing.T) {
	client, log := sandboxClient(t, acceptedCreate("succeeded"))
	op, err := client.Sandboxes.BeginCreate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()

	_, errFirst := op.Wait(ended)
	second, errSecond := op.Wait(context.Background())

	if !errors.Is(errFirst, context.Canceled) || errSecond != nil || second.ID() != "sbx1" || len(deleteLines(log)) != 0 {
		t.Fatalf("first = %v, second = %v (%v), requests = %v", errFirst, second, errSecond, log.lines())
	}
}

func TestFailedBeginCreateOperationDeletesTheSandbox(t *testing.T) {
	client, log := sandboxClient(t, acceptedCreate("failed"))
	op, err := client.Sandboxes.BeginCreate(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	_, err = op.Wait(context.Background())

	if !errors.Is(err, sandbox.ErrOperationFailed) || !slices.Equal(deleteLines(log), []string{"DELETE /v0/sandboxes/sbx1?force=true"}) {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestEveryWaitOnOneOperationReturnsTheSameHandle(t *testing.T) {
	client, log := sandboxClient(t, acceptedCreate("succeeded"))
	op, err := client.Sandboxes.BeginCreate(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	first, err := op.Wait(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	second, err := op.Wait(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	reads := 0
	for _, line := range log.lines() {
		if line == "GET /v0/sandboxes/sbx1" {
			reads++
		}
	}
	if first != second || reads != 1 {
		t.Fatalf("handles %p and %p, requests = %v", first, second, log.lines())
	}
}

func TestOperationStateReportsSuperseded(t *testing.T) {
	accepted := acceptedCreate("running")
	client, _ := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v0/operations/") {
			writeJSON(w, http.StatusOK, `{"id":"sandbox-create-sbx1","kind":"sandbox-create","resource":"/v0/sandboxes/sbx1","status":"failed","done":true,"superseded":true,`+
				`"failure":{"reason":"superseded","message":"replaced"},"_info":"An operation."}`)
			return
		}
		accepted(w, r)
	})
	op, err := client.Sandboxes.BeginCreate(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	_, _ = op.Wait(context.Background())

	if !op.State().Superseded {
		t.Fatalf("state = %+v", op.State())
	}
}

func TestOperationLocationOnTheSameHostIsFollowed(t *testing.T) {
	for name, location := range map[string]func(base string) string{
		"relative": func(string) string { return "/v0/operations/op1" },
		"absolute": func(base string) string { return base + "/v0/operations/op1" },
	} {
		t.Run(name, func(t *testing.T) {
			var base string
			api, log := newSandboxAPI(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost:
					w.Header().Set("Location", location(base))
					writeJSON(w, http.StatusAccepted, sandboxJSON("sbx1", "creating", "e0"))
				case strings.HasPrefix(r.URL.Path, "/v0/operations/"):
					writeJSON(w, http.StatusOK, operationJSON("op1", "sandbox-create", "/v0/sandboxes/sbx1", "succeeded"))
				default:
					writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e2"))
				}
			})
			base = api.URL

			_, err := newClient(t, api, withToken("t"), sandbox.WithClientPollInterval(0)).Sandboxes.Create(context.Background())

			if err != nil || !slices.Contains(log.lines(), "GET /v0/operations/op1") {
				t.Fatalf("error = %v, requests = %v", err, log.lines())
			}
		})
	}
}

func TestUnservedOperationFailsBeforeTheRequest(t *testing.T) {
	features := strings.Replace(sliceFeaturesJSON, `"sandbox.create":{"served":true`, `"sandbox.create":{"served":false`, 1)
	api, log := newSandboxAPIWithFeatures(t, features, createdAs201)

	_, err := newClient(t, api, withToken("t")).Sandboxes.Create(context.Background())

	if !errors.Is(err, sandbox.ErrNotSupported) || len(log.all()) != 0 {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestUnlistedInputFailsBeforeTheRequest(t *testing.T) {
	features := strings.Replace(sliceFeaturesJSON, `"inputs":["bindings.credentials","bindings.volumes","on_timeout","policy_ids"]`, `"inputs":[]`, 1)
	api, log := newSandboxAPIWithFeatures(t, features, createdAs201)

	_, err := newClient(t, api, withToken("t")).Sandboxes.Create(context.Background(), sandbox.WithSpecPolicyIDs("x"))

	if !errors.Is(err, sandbox.ErrNotSupported) || len(log.all()) != 0 {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestFeaturesAreFetchedOnceAcrossCalls(t *testing.T) {
	client, log := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e1"))
	})

	for range 2 {
		if _, err := client.Sandboxes.Get(context.Background(), "sbx1"); err != nil {
			t.Fatal(err)
		}
	}

	if log.featureHits() != 1 {
		t.Fatalf("feature requests = %d, want 1", log.featureHits())
	}
}

func TestGetReturnsTheStateOfTheSandbox(t *testing.T) {
	client, log := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"id":"sbx1","status":"stopped","etag":"e9","display_name":"demo","created_at":"2026-11-19T10:00:00Z",`+
			`"image_ref":"oci://docker.io/acme/agent:1","kits":[{"ref":"oci://docker.io/acme/agent:1","digest":"sha256:aa","kind":"workload","name":"agent","args":{"repo":"octocat/Hello-World"}}],`+
			`"labels":{"team":"sdk"},"environment":{"A":"1"},"on_timeout":"stop",`+portsAndEndpointJSON+`,"_info":"A sandbox."}`)
	})

	got, err := client.Sandboxes.Get(context.Background(), "sbx 1")
	if err != nil {
		t.Fatal(err)
	}

	want := sandbox.SandboxInfo{
		ID: "sbx1", DisplayName: "demo", Status: sandbox.SandboxStatusStopped, ETag: "e9",
		CreatedAt: time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC), ImageRef: "oci://docker.io/acme/agent:1",
		Kits:        []sandbox.SandboxKit{{Ref: "oci://docker.io/acme/agent:1", Digest: "sha256:aa", Kind: sandbox.KitKindWorkload, Name: "agent", Args: map[string]string{"repo": "octocat/Hello-World"}}},
		Environment: map[string]string{"A": "1"}, Labels: map[string]string{"team": "sdk"}, OnTimeout: sandbox.OnTimeoutStop,
		Ports: reportedPorts, Endpoint: &reportedEndpoint,
	}
	if !reflect.DeepEqual(got.Info(), want) {
		t.Fatalf("info = %+v, want %+v", got.Info(), want)
	}
	if requests := log.all(); requests[0].path != "/v0/sandboxes/sbx 1" && requests[0].path != "/v0/sandboxes/sbx%201" {
		t.Fatalf("path = %q", requests[0].path)
	}
}

func TestErrorCarriesTheIdempotencyKeySent(t *testing.T) {
	client, log := sandboxClient(t, serveError(http.StatusGatewayTimeout, "", errorEnvelope("deadline_exceeded", "OUTCOME_UNKNOWN")))

	_, err := client.Sandboxes.Create(context.Background())

	var apiErr *sandbox.Error
	sent := log.all()[0].header.Get("Idempotency-Key")
	if !errors.As(err, &apiErr) || sent == "" || apiErr.IdempotencyKey != sent {
		t.Fatalf("error = %v, key sent = %q", err, sent)
	}
}

func TestMalformedIdempotencyKeyIsRefusedBeforeTheRequest(t *testing.T) {
	client, log := sandboxClient(t, createdAs201)

	_, err := client.Sandboxes.Create(context.Background(), sandbox.WithIdempotencyKey("a b"))

	if err == nil || len(log.all()) != 0 {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestTransportErrorIsRetriedForAKeyedWrite(t *testing.T) {
	var posts atomic.Int32
	client, log := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		if posts.Add(1) == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
			return
		}
		createdAs201(w, r)
	}, sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 2, Delay: time.Millisecond, MaxDelay: time.Second}))

	if _, err := client.Sandboxes.Create(context.Background()); err != nil {
		t.Fatal(err)
	}

	requests := log.all()
	if len(requests) != 3 || requests[0].header.Get("Idempotency-Key") == "" || requests[0].header.Get("Idempotency-Key") != requests[1].header.Get("Idempotency-Key") {
		t.Fatalf("requests = %v", log.lines())
	}
}

func TestUnreachableFeaturesDoNotBlockTheRequest(t *testing.T) {
	api, log := newSandboxAPIWithFeaturesHandler(t, serveError(http.StatusInternalServerError, "", errorEnvelope("internal", "")), createdAs201)

	created, err := newClient(t, api, withToken("t")).Sandboxes.Create(context.Background(), sandbox.WithoutSpecAutomaticBinding())

	if err != nil || created.ID() != "sbx1" || len(log.all()) != 2 {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestRevalidationNoticesAnOperationTheDeploymentStartsServing(t *testing.T) {
	unserved := strings.Replace(sliceFeaturesJSON, `"sandbox.create":{"served":true`, `"sandbox.create":{"served":false`, 1)
	var calls atomic.Int32
	api, log := newSandboxAPIWithFeaturesHandler(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if calls.Add(1) == 1 {
			_, _ = w.Write([]byte(unserved))
			return
		}
		_, _ = w.Write([]byte(strings.Replace(sliceFeaturesJSON, `"etag":"rev-1"`, `"etag":"rev-2"`, 1)))
	}, createdAs201)
	client := newClient(t, api, withToken("t"), sandbox.WithClientFeaturesMaxAge(0))

	_, errFirst := client.Sandboxes.Create(context.Background(), sandbox.WithoutSpecAutomaticBinding())
	_, errSecond := client.Sandboxes.Create(context.Background(), sandbox.WithoutSpecAutomaticBinding())

	featureRequests := log.featuresRequestLog()
	if !errors.Is(errFirst, sandbox.ErrNotSupported) || errSecond != nil || len(featureRequests) != 3 || featureRequests[1].header.Get("If-None-Match") != `"rev-1"` {
		t.Fatalf("first = %v, second = %v, feature requests = %d", errFirst, errSecond, len(featureRequests))
	}
}

func TestDeleteDoesNotReadFeatures(t *testing.T) {
	client, log := sandboxClient(t, handleServer(nil), sandbox.WithClientFeaturesMaxAge(0))
	created, err := client.Sandboxes.Create(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	before := log.featureHits()

	if err := created.Delete(context.Background()); err != nil {
		t.Fatal(err)
	}

	if log.featureHits() != before {
		t.Fatalf("feature requests went from %d to %d during Delete", before, log.featureHits())
	}
}

func TestSpecIsUnchangedWhenTheCallerMutatesAMapItPassed(t *testing.T) {
	client, log := sandboxClient(t, createdAs201)
	env := map[string]string{"A": "1"}
	labels := map[string]string{"team": "sdk"}
	args := map[string]string{"model": "m1"}
	spec := sandbox.NewSpec(sandbox.WithSpecKitArgs("docker.io/acme/agent:1", args), sandbox.WithSpecEnvironment(env), sandbox.WithSpecLabels(labels))

	env["A"], labels["team"], args["model"] = "changed", "changed", "changed"
	if _, err := client.Sandboxes.Create(context.Background(), spec); err != nil {
		t.Fatal(err)
	}

	want := decodeBody(t, `{"kits":[{"ref":"docker.io/acme/agent:1","args":{"model":"m1"}}],"environment":{"A":"1"},"labels":{"team":"sdk"}}`)
	if got := decodeBody(t, log.all()[0].body); !reflect.DeepEqual(got, want) {
		t.Fatalf("body = %v, want %v", got, want)
	}
}

func TestSecondsOfAHugeTimeoutAreClamped(t *testing.T) {
	client, log := sandboxClient(t, createdAs201)

	if _, err := client.Sandboxes.Create(context.Background(), sandbox.WithSpecTimeout(time.Duration(1<<62)), sandbox.WithIdempotencyKey("k")); err != nil {
		t.Fatal(err)
	}

	if got := decodeBody(t, log.all()[0].body)["timeout_seconds"]; got != float64(2147483647) {
		t.Fatalf("timeout_seconds = %v", got)
	}
}

func createBodies(t *testing.T, log *requestLog) []map[string]any {
	t.Helper()
	var bodies []map[string]any
	for _, request := range log.all() {
		if request.method == http.MethodPost && request.path == "/v0/sandboxes" {
			bodies = append(bodies, decodeBody(t, request.body))
		}
	}
	return bodies
}

func TestCreateSendsTheKitsInTheOrderGivenWithTheirArgs(t *testing.T) {
	client, log := sandboxClient(t, createdAs201)

	_, err := client.Sandboxes.Create(context.Background(),
		sandbox.WithSpecKitArgs("docker.io/acme/tools:2", map[string]string{"level": "3"}),
		sandbox.WithSpecKit("docker.io/acme/agent:1"),
		sandbox.WithSpecKit("docker.io/acme/extra:1"))
	if err != nil {
		t.Fatal(err)
	}

	want := decodeBody(t, `{"kits":[{"ref":"docker.io/acme/tools:2","args":{"level":"3"}},{"ref":"docker.io/acme/agent:1"},{"ref":"docker.io/acme/extra:1"}]}`)
	if got := createBodies(t, log); len(got) != 1 || !reflect.DeepEqual(got[0], want) {
		t.Fatalf("bodies = %v, want %v", got, want)
	}
}

func TestCreateWithoutKitsSendsNone(t *testing.T) {
	client, log := sandboxClient(t, createdAs201)

	if _, err := client.Sandboxes.Create(context.Background()); err != nil {
		t.Fatal(err)
	}

	if got := createBodies(t, log); len(got) != 1 || len(got[0]) != 0 {
		t.Fatalf("bodies = %v, want one {}", got)
	}
}

func TestCreateSendsTheDisplayNameOnlyWhenNotEmpty(t *testing.T) {
	cases := map[string]struct {
		opts []sandbox.CreateOption
		want string
	}{
		"no option sends none":                 {nil, `{}`},
		"a name is sent":                       {[]sandbox.CreateOption{sandbox.WithCreateDisplayName("demo")}, `{"display_name":"demo"}`},
		"an empty name sends none":             {[]sandbox.CreateOption{sandbox.WithCreateDisplayName("")}, `{}`},
		"a later name replaces an earlier one": {[]sandbox.CreateOption{sandbox.WithCreateDisplayName("first"), sandbox.WithCreateDisplayName("second")}, `{"display_name":"second"}`},
		"a later empty name clears an earlier": {[]sandbox.CreateOption{sandbox.WithCreateDisplayName("first"), sandbox.WithCreateDisplayName("")}, `{}`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			client, log := sandboxClient(t, createdAs201)

			if _, err := client.Sandboxes.Create(context.Background(), c.opts...); err != nil {
				t.Fatal(err)
			}

			if got, want := createBodies(t, log), decodeBody(t, c.want); len(got) != 1 || !reflect.DeepEqual(got[0], want) {
				t.Fatalf("bodies = %v, want %v", got, want)
			}
		})
	}
}

func TestOptionsBesideASpecApplyOnTopOfItAndLeaveItUnchanged(t *testing.T) {
	client, log := sandboxClient(t, createdAs201)
	spec := sandbox.NewSpec(sandbox.WithSpecKit("docker.io/acme/agent:1"), sandbox.WithSpecLabels(map[string]string{"team": "sdk"}))

	_, errWithMore := client.Sandboxes.Create(context.Background(),
		sandbox.WithSpecLabels(map[string]string{"run": "1"}), spec, sandbox.WithSpecKit("docker.io/acme/tools:2"))
	_, errAlone := client.Sandboxes.Create(context.Background(), spec)

	withMore := decodeBody(t, `{"kits":[{"ref":"docker.io/acme/agent:1"},{"ref":"docker.io/acme/tools:2"}],"labels":{"team":"sdk","run":"1"}}`)
	alone := decodeBody(t, `{"kits":[{"ref":"docker.io/acme/agent:1"}],"labels":{"team":"sdk"}}`)
	bodies := createBodies(t, log)
	if errWithMore != nil || errAlone != nil || len(bodies) != 2 || !reflect.DeepEqual(bodies[0], withMore) || !reflect.DeepEqual(bodies[1], alone) {
		t.Fatalf("errors = %v, %v; bodies = %v, want %v then %v", errWithMore, errAlone, bodies, withMore, alone)
	}
}

func TestConcurrentCreatesAddingAKitToOneSpecSendTheirOwnKits(t *testing.T) {
	client, log := sandboxClient(t, createdAs201)
	spec := sandbox.NewSpec(sandbox.WithSpecKit("docker.io/acme/a:1"), sandbox.WithSpecKit("docker.io/acme/b:1"), sandbox.WithSpecKit("docker.io/acme/c:1"))
	refs := []string{"docker.io/acme/x:1", "docker.io/acme/y:1"}

	var wg sync.WaitGroup
	for _, ref := range refs {
		wg.Go(func() {
			if _, err := client.Sandboxes.Create(context.Background(), spec, sandbox.WithSpecKit(ref)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()

	want := func(ref string) map[string]any {
		return decodeBody(t, `{"kits":[{"ref":"docker.io/acme/a:1"},{"ref":"docker.io/acme/b:1"},{"ref":"docker.io/acme/c:1"},{"ref":"`+ref+`"}]}`)
	}
	bodies := createBodies(t, log)
	inOrder := len(bodies) == 2 && reflect.DeepEqual(bodies[0], want(refs[0])) && reflect.DeepEqual(bodies[1], want(refs[1]))
	swapped := len(bodies) == 2 && reflect.DeepEqual(bodies[0], want(refs[1])) && reflect.DeepEqual(bodies[1], want(refs[0]))
	if !inOrder && !swapped {
		t.Fatalf("bodies = %v", bodies)
	}
}

func TestCreateWithTwoSpecsIsRefusedBeforeTheRequest(t *testing.T) {
	client, log := sandboxClient(t, createdAs201)

	_, err := client.Sandboxes.Create(context.Background(), sandbox.NewSpec(), sandbox.NewSpec())

	if err == nil || len(log.all()) != 0 {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestProcessAndClientOptionsAreNotCreateOptions(t *testing.T) {
	options := map[string]any{
		"WithProcessLabel":       sandbox.WithProcessLabel("x"),
		"WithProcessTag":         sandbox.WithProcessTag("s"),
		"WithProcessPTY":         sandbox.WithProcessPTY(sandbox.ProcessTerminalSize{Rows: 1, Cols: 1}),
		"WithClientPollInterval": sandbox.WithClientPollInterval(time.Second),
		"WithAttachResumeFrom":   sandbox.WithAttachResumeFrom(1),
	}
	for name, option := range options {
		t.Run(name, func(t *testing.T) {
			if reflect.TypeOf(option).Implements(reflect.TypeFor[sandbox.CreateOption]()) {
				t.Fatalf("%s is a CreateOption, so Create would accept it", name)
			}
		})
	}
}

func acceptedDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		w.Header().Set("Location", "/v0/operations/sandbox-delete-sbx1")
		writeJSON(w, http.StatusAccepted, sandboxJSON("sbx1", "deleting", "e3"))
		return
	}
	writeJSON(w, http.StatusOK, operationJSON("sandbox-delete-sbx1", "sandbox-delete", "/v0/sandboxes/sbx1", "succeeded"))
}

func TestDeleteByIDSendsAForcedDeleteWithoutReadingTheSandboxOrTheFeatures(t *testing.T) {
	client, log := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })

	if err := client.Sandboxes.Delete(context.Background(), "sbx1"); err != nil {
		t.Fatal(err)
	}

	requests := log.all()
	if !slices.Equal(log.lines(), []string{"DELETE /v0/sandboxes/sbx1"}) || requests[0].query != "force=true" ||
		requests[0].header.Get("If-Match") != "" || requests[0].header.Get("Idempotency-Key") == "" || log.featureHits() != 0 {
		t.Fatalf("requests = %v, feature requests = %d", requests, log.featureHits())
	}
}

func TestDeleteByIDWaitsForTheOperation(t *testing.T) {
	client, log := sandboxClient(t, acceptedDelete)

	if err := client.Sandboxes.Delete(context.Background(), "sbx1"); err != nil {
		t.Fatal(err)
	}

	want := []string{"DELETE /v0/sandboxes/sbx1", "GET /v0/operations/sandbox-delete-sbx1"}
	if !slices.Equal(log.lines(), want) {
		t.Fatalf("requests = %v, want %v", log.lines(), want)
	}
}

func TestBeginDeleteByIDReturnsBeforeTheOperationIsDone(t *testing.T) {
	client, log := sandboxClient(t, acceptedDelete)

	op, err := client.Sandboxes.BeginDelete(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}
	before := slices.Clone(log.lines())
	_, errWait := op.Wait(context.Background())

	want := []string{"DELETE /v0/sandboxes/sbx1"}
	if op.ResourceID() != "sbx1" || op.State().Status != sandbox.OperationStatusSucceeded || errWait != nil || !slices.Equal(before, want) {
		t.Fatalf("requests before Wait = %v, want %v; resource = %q; status = %s; wait error = %v", before, want, op.ResourceID(), op.State().Status, errWait)
	}
}

func TestDeletingAGoneSandboxByIDSucceeds(t *testing.T) {
	client, _ := sandboxClient(t, serveError(http.StatusNotFound, "", errorEnvelope("not_found", "")))

	if err := client.Sandboxes.Delete(context.Background(), "sbx1"); err != nil {
		t.Fatalf("Delete = %v", err)
	}
}

func TestDeleteByIDSendsTheCallersIdempotencyKey(t *testing.T) {
	client, log := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })

	if err := client.Sandboxes.Delete(context.Background(), "sbx1", sandbox.WithIdempotencyKey("my-key-1")); err != nil {
		t.Fatal(err)
	}

	if got := log.all()[0].header.Get("Idempotency-Key"); got != "my-key-1" {
		t.Fatalf("Idempotency-Key = %q", got)
	}
}

func TestDeleteByIDWithoutAnIDIsRefusedBeforeTheRequest(t *testing.T) {
	client, log := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })

	deleteErr := client.Sandboxes.Delete(context.Background(), "")
	op, errBegin := client.Sandboxes.BeginDelete(context.Background(), "")

	if deleteErr == nil || !strings.Contains(deleteErr.Error(), "sandbox id") || errBegin == nil || op != nil || len(log.all()) != 0 {
		t.Fatalf("Delete error = %v, BeginDelete = %v, %v; requests = %v", deleteErr, op, errBegin, log.lines())
	}
}

func TestDeleteByIDSendsNoIfMatchUnderConcurrencyChecks(t *testing.T) {
	ctx := context.Background()
	deletesByID := map[string]func(*sandbox.Client) error{
		"delete": func(client *sandbox.Client) error { return client.Sandboxes.Delete(ctx, "sbx1") },
		"begin delete": func(client *sandbox.Client) error {
			_, err := client.Sandboxes.BeginDelete(ctx, "sbx1")
			return err
		},
	}
	for name, deleteByID := range deletesByID {
		t.Run(name, func(t *testing.T) {
			client, log := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }, sandbox.WithClientConcurrencyChecks())

			if err := deleteByID(client); err != nil {
				t.Fatal(err)
			}

			if got := log.all()[0].header.Get("If-Match"); got != "" {
				t.Fatalf("If-Match = %q, want none", got)
			}
		})
	}
}

func TestCreateCleanupSendsNoIfMatchUnderConcurrencyChecks(t *testing.T) {
	client, log := sandboxClient(t, acceptedCreate("failed"), sandbox.WithClientConcurrencyChecks())

	_, _ = client.Sandboxes.Create(context.Background())

	var deletes []loggedRequest
	for _, request := range log.all() {
		if request.method == http.MethodDelete {
			deletes = append(deletes, request)
		}
	}
	if len(deletes) != 1 || deletes[0].header.Get("If-Match") != "" {
		t.Fatalf("deletes = %+v", deletes)
	}
}

const portsAndEndpointJSON = `"ports":[{"sandbox_port":8080,"protocol":"tcp","url":"https://8080.sbx1.example"},{"sandbox_port":9000}],` +
	`"endpoint":{"uri":"https://sbx1.example","protocol":"http","api_version":"v1","sandbox_id":"sbx1","audience":"sbx1-audience"}`

var reportedPorts = []sandbox.SandboxPort{
	{Number: 8080, Protocol: sandbox.PortProtocolTCP, URL: "https://8080.sbx1.example"},
	{Number: 9000},
}

var reportedEndpoint = sandbox.SandboxEndpoint{URI: "https://sbx1.example", Protocol: "http", APIVersion: "v1", SandboxID: "sbx1", Audience: "sbx1-audience"}

const bindingsJSON = `{"credentials":[{"service":"github","secret_id":"sec1","outcome":"bound","declared_by":"oci://docker.io/acme/agent:1"},` +
	`{"service":"stripe","outcome":"skipped","declared_by":"oci://docker.io/acme/tools:2"}],` +
	`"volumes":[{"path":"/data","volume_id":"vol1","outcome":"bound","declared_by":"oci://docker.io/acme/agent:1"},` +
	`{"path":"/cache","outcome":"ephemeral","declared_by":"oci://docker.io/acme/agent:1"},{"path":"/state","outcome":"retained","declared_by":"oci://docker.io/acme/tools:2"}]}`

var reportedBindings = sandbox.SandboxBindings{
	Credentials: []sandbox.SandboxCredentialBinding{
		{Service: "github", SecretID: "sec1", Outcome: sandbox.SandboxCredentialBindingOutcomeBound, DeclaredBy: "oci://docker.io/acme/agent:1"},
		{Service: "stripe", Outcome: sandbox.SandboxCredentialBindingOutcomeSkipped, DeclaredBy: "oci://docker.io/acme/tools:2"},
	},
	Volumes: []sandbox.SandboxVolumeBinding{
		{Path: "/data", VolumeID: "vol1", Outcome: sandbox.SandboxVolumeBindingOutcomeBound, DeclaredBy: "oci://docker.io/acme/agent:1"},
		{Path: "/cache", Outcome: sandbox.SandboxVolumeBindingOutcomeEphemeral, DeclaredBy: "oci://docker.io/acme/agent:1"},
		{Path: "/state", Outcome: sandbox.SandboxVolumeBindingOutcomeRetained, DeclaredBy: "oci://docker.io/acme/tools:2"},
	},
}

func TestGetReportsTheBindingsOfBothKinds(t *testing.T) {
	client, _ := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"id":"sbx1","status":"running","etag":"e1","bindings":`+bindingsJSON+`,"_info":"A sandbox."}`)
	})
	box, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}

	if got := box.Info().Bindings; !reflect.DeepEqual(got, reportedBindings) {
		t.Fatalf("bindings = %+v, want %+v", got, reportedBindings)
	}
}

func TestSandboxWithoutBindingsHasZeroBindings(t *testing.T) {
	client, _ := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e1"))
	})
	box, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}

	if got := box.Info().Bindings; !reflect.DeepEqual(got, sandbox.SandboxBindings{}) {
		t.Fatalf("bindings = %+v, want the zero value", got)
	}
}

func TestUnknownBindingOutcomesAreKeptAsReceived(t *testing.T) {
	client, _ := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"id":"sbx1","status":"running","bindings":{"credentials":[{"service":"github","outcome":"pending","declared_by":"oci://docker.io/acme/agent:1"}],`+
			`"volumes":[{"path":"/data","outcome":"mirrored","declared_by":"oci://docker.io/acme/agent:1"}]},"_info":"A sandbox."}`)
	})
	box, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}

	bindings := box.Info().Bindings
	if len(bindings.Credentials) != 1 || bindings.Credentials[0].Outcome != "pending" || len(bindings.Volumes) != 1 || bindings.Volumes[0].Outcome != "mirrored" {
		t.Fatalf("bindings = %+v, want the outcomes pending and mirrored as received", bindings)
	}
}
