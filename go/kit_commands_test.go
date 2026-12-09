package sandbox_test

import (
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

var agentCommands = sandbox.KitCompositionCommands{
	Entrypoint:  []string{"agent"},
	Interactive: []string{"agent", "chat"},
	User:        "1000",
	WorkingDir:  "/home/agent/workspace",
	Sessions: &sandbox.KitCompositionSessions{
		Prompt:   []string{"agent", "-p", "--", "{{.Prompt}}"},
		Resume:   []string{"agent", "--resume", "{{.SessionID}}"},
		Continue: []string{"agent", "--continue"},
		List:     []string{"sh", "-c", "agent sessions"},
	},
	InteractiveSessions: &sandbox.KitCompositionInteractiveSessions{
		Prompt:        []string{"agent", "chat", "--prompt={{.Prompt}}"},
		Resume:        []string{"agent", "chat", "--resume", "{{.SessionID}}"},
		Continue:      []string{"agent", "chat", "--continue"},
		NewSession:    []string{"agent", "chat"},
		SessionPicker: []string{"agent", "pick"},
		List:          []string{"sh", "-c", "agent sessions"},
	},
}

const installedAgentDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

const installedAgentSandboxJSON = `{"id":"sbx1","status":"running","etag":"e1","display_name":"demo","kits":[{"ref":"oci://docker.io/acme/agent:1","digest":"` + installedAgentDigest + `","kind":"workload"}],"_info":"A sandbox."}`

const resolvedCompositionJSON = `{"kits":[{"ref":"oci://docker.io/acme/agent:1","digest":"` + installedAgentDigest + `","kind":"workload","name":"agent"}],"capabilities":[],"warnings":[],"commands":{"entrypoint":["resolved-entry"],"user":"1000"},"_info":"A composition."}`

const movedAgentDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

const movedCompositionJSON = `{"kits":[{"ref":"oci://docker.io/acme/agent:1","digest":"` + movedAgentDigest + `","kind":"workload","name":"agent"}],"capabilities":[],"warnings":[],"commands":{"entrypoint":["moved-entry"],"user":"1000"},"_info":"A composition."}`

var terminal = sandbox.WithPTY(sandbox.ProcessTerminalSize{Rows: 24, Cols: 80})

func kitCommandsClient(t *testing.T, handshakes ...http.HandlerFunc) (*sandbox.Client, *requestLog) {
	t.Helper()
	return kitCommandsClientWith(t, installedAgentSandboxJSON, resolvedCompositionJSON, handshakes...)
}

func reportingSandboxJSON(kits string) string {
	return `{"id":"sbx1","status":"running","etag":"e1","display_name":"demo","kits":[` + kits + `],"_info":"A sandbox."}`
}

func resolveBodyAfter(log *requestLog, before int) (string, bool) {
	for _, r := range log.all()[before:] {
		if r.path == "/v0/kits/resolve" {
			return r.body, true
		}
	}
	return "", false
}

func kitCommandsClientWith(t *testing.T, sandboxBody, resolveBody string, handshakes ...http.HandlerFunc) (*sandbox.Client, *requestLog) {
	t.Helper()
	interact := handshakesInOrder(t, handshakes...)
	api, log := newSandboxAPI(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v0/sandboxes":
			w.Header().Set("Location", "/v0/sandboxes/sbx1")
			writeJSON(w, http.StatusCreated, sandboxBody)
		case r.Method == http.MethodGet && r.URL.Path == "/v0/sandboxes":
			writeJSON(w, http.StatusOK, `{"sandboxes":[`+sandboxBody+`],"total_count":1,"_info":"A page."}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v0/sandboxes/sbx1":
			writeJSON(w, http.StatusOK, sandboxBody)
		case r.Method == http.MethodPost && r.URL.Path == "/v0/kits/resolve":
			writeJSON(w, http.StatusOK, resolveBody)
		case r.Method == http.MethodPost && r.URL.Path == "/v0/sandboxes/sbx1/processes":
			writeJSON(w, http.StatusCreated, processJSON("p1", "running", "pe1"))
		case r.Method == http.MethodGet && r.URL.Path == "/v0/sandboxes/sbx1/processes/p1":
			writeJSON(w, http.StatusOK, processJSON("p1", "running", "pe1"))
		case r.Method == http.MethodGet && r.URL.Path == "/v0/sandboxes/sbx1/processes/p1/interact":
			interact(w, r)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	return newClient(t, api, withToken("t"), sandbox.WithPollInterval(time.Hour)), log
}

func kitCommandsFromAgent(t *testing.T, handshakes ...http.HandlerFunc) (*sandbox.KitCommands, *requestLog) {
	t.Helper()
	client, log := kitCommandsClient(t, handshakes...)
	box, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}
	return box.KitCommandsFrom(agentCommands), log
}

func kitCommandsFrom(t *testing.T, commands sandbox.KitCompositionCommands, handshakes ...http.HandlerFunc) (*sandbox.KitCommands, *requestLog) {
	t.Helper()
	client, log := kitCommandsClient(t, handshakes...)
	box, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}
	return box.KitCommandsFrom(commands), log
}

func startRequests(log *requestLog) []loggedRequest {
	var out []loggedRequest
	for _, r := range log.all() {
		if r.method == http.MethodPost && (strings.HasSuffix(r.path, "/processes") || strings.HasSuffix(r.path, "/exec")) {
			out = append(out, r)
		}
	}
	return out
}

func assertNothingStarted(t *testing.T, log *requestLog) {
	t.Helper()
	if started := startRequests(log); len(started) != 0 {
		t.Fatalf("requests = %v", log.lines())
	}
}

func assertStartedWith(t *testing.T, log *requestLog, wantCmd []string, wantPTY bool) {
	t.Helper()
	started := startRequests(log)
	if len(started) != 1 {
		t.Fatalf("requests = %v", log.lines())
	}
	body := decodeBody(t, started[0].body)
	want := make([]any, len(wantCmd))
	for i, arg := range wantCmd {
		want[i] = arg
	}
	if !reflect.DeepEqual(body["cmd"], want) {
		t.Fatalf("cmd = %v, want %v", body["cmd"], wantCmd)
	}
	if _, hasPTY := body["pty"]; hasPTY != wantPTY {
		t.Fatalf("pty present = %t, want %t", hasPTY, wantPTY)
	}
}

func exitedOK(t *testing.T) http.HandlerFunc { return attachedSession(t, exitedStep(0, "")) }

func TestKitCommandsResolvesEachKitPinnedToTheDigestTheSandboxReportsWithTheArgumentsOfTheCreate(t *testing.T) {
	client, log := kitCommandsClient(t, exitedOK(t))
	box, err := client.Sandboxes.Create(context.Background(), sandbox.WithDisplayName("demo"),
		sandbox.WithKitArgs("docker.io/acme/agent:1", map[string]string{"profile": "ci"}), sandbox.WithoutAutomaticBinding())
	if err != nil {
		t.Fatal(err)
	}

	kitCommands, err := box.KitCommands(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	var resolve loggedRequest
	for _, r := range log.all() {
		if r.path == "/v0/kits/resolve" {
			resolve = r
		}
	}
	want := decodeBody(t, `{"kits":[{"ref":"oci://docker.io/acme/agent@`+installedAgentDigest+`","args":{"profile":"ci"}}]}`)
	if !reflect.DeepEqual(decodeBody(t, resolve.body), want) {
		t.Fatalf("resolve body = %s", resolve.body)
	}
	if err := kitCommands.Entrypoint().Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertStartedWith(t, log, []string{"resolved-entry"}, false)
}

func TestKitCommandsOnAHandleFromBeginCreateResolvesTheKitsOfTheSpec(t *testing.T) {
	client, log := kitCommandsClient(t)
	ctx := context.Background()
	operation, err := client.Sandboxes.BeginCreate(ctx, sandbox.WithDisplayName("demo"),
		sandbox.WithKitArgs("docker.io/acme/agent:1", map[string]string{"profile": "ci"}), sandbox.WithoutAutomaticBinding())
	if err != nil {
		t.Fatal(err)
	}
	box, err := operation.Wait(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := box.KitCommands(ctx); err != nil {
		t.Fatal(err)
	}

	var resolve loggedRequest
	for _, r := range log.all() {
		if r.path == "/v0/kits/resolve" {
			resolve = r
		}
	}
	want := decodeBody(t, `{"kits":[{"ref":"oci://docker.io/acme/agent@`+installedAgentDigest+`","args":{"profile":"ci"}}]}`)
	if !reflect.DeepEqual(decodeBody(t, resolve.body), want) {
		t.Fatalf("resolve body = %s", resolve.body)
	}
}

func TestKitCommandsOfTheDefaultWorkloadResolvesAnEmptyKitList(t *testing.T) {
	client, log := kitCommandsClient(t)
	box, err := client.Sandboxes.Create(context.Background(), sandbox.WithDisplayName("demo"), sandbox.WithoutAutomaticBinding())
	if err != nil {
		t.Fatal(err)
	}

	if _, err := box.KitCommands(context.Background()); err != nil {
		t.Fatal(err)
	}

	for _, r := range log.all() {
		if r.path == "/v0/kits/resolve" && r.body != "{}" {
			t.Fatalf("resolve body = %s", r.body)
		}
	}
}

func TestKitCommandsPinsAKitNamedByAnotherDockerHubHostOnThatHost(t *testing.T) {
	client, log := kitCommandsClient(t)
	ctx := context.Background()
	box, err := client.Sandboxes.Create(ctx, sandbox.WithDisplayName("demo"), sandbox.WithKit("oci://registry-1-stage.docker.io/acme/agent:1"), sandbox.WithoutAutomaticBinding())
	if err != nil {
		t.Fatal(err)
	}

	if _, err := box.KitCommands(ctx); err != nil {
		t.Fatal(err)
	}

	var resolve loggedRequest
	for _, r := range log.all() {
		if r.path == "/v0/kits/resolve" {
			resolve = r
		}
	}
	want := decodeBody(t, `{"kits":[{"ref":"oci://registry-1-stage.docker.io/acme/agent@`+installedAgentDigest+`"}]}`)
	if !reflect.DeepEqual(decodeBody(t, resolve.body), want) {
		t.Fatalf("resolve body = %s", resolve.body)
	}
}

func TestKitCommandsOfAKitTheSandboxDoesNotReportIsRefusedBeforeAnyResolve(t *testing.T) {
	client, log := kitCommandsClient(t)
	ctx := context.Background()
	box, err := client.Sandboxes.Create(ctx, sandbox.WithDisplayName("demo"), sandbox.WithKit("docker.io/acme/other:1"), sandbox.WithoutAutomaticBinding())
	if err != nil {
		t.Fatal(err)
	}
	before := len(log.all())

	_, err = box.KitCommands(ctx)

	if !errors.Is(err, sandbox.ErrConflict) {
		t.Fatalf("err = %v, want one matching ErrConflict", err)
	}
	for _, r := range log.all()[before:] {
		if r.path == "/v0/kits/resolve" {
			t.Fatalf("resolve sent: %s", r.body)
		}
	}
}

func TestKitCommandsOfASandboxCreatedWithoutKitsIsRefusedWhenTheDefaultWorkloadResolvesToAnotherRevision(t *testing.T) {
	client, _ := kitCommandsClientWith(t, installedAgentSandboxJSON, movedCompositionJSON)
	ctx := context.Background()
	box, err := client.Sandboxes.Create(ctx, sandbox.WithDisplayName("demo"), sandbox.WithoutAutomaticBinding())
	if err != nil {
		t.Fatal(err)
	}

	kitCommands, err := box.KitCommands(ctx)

	if !errors.Is(err, sandbox.ErrConflict) || kitCommands != nil {
		t.Fatalf("KitCommands = %v, %v; want no commands and an error matching ErrConflict", kitCommands, err)
	}
}

func TestKitCommandsOfASandboxCreatedWithoutKitsIsRefusedWhenTheSandboxReportsNoWorkload(t *testing.T) {
	client, _ := kitCommandsClientWith(t, sandboxJSON("sbx1", "running", "e1"), resolvedCompositionJSON)
	ctx := context.Background()
	box, err := client.Sandboxes.Create(ctx, sandbox.WithDisplayName("demo"), sandbox.WithoutAutomaticBinding())
	if err != nil {
		t.Fatal(err)
	}

	kitCommands, err := box.KitCommands(ctx)

	if !errors.Is(err, sandbox.ErrConflict) || kitCommands != nil {
		t.Fatalf("KitCommands = %v, %v; want no commands and an error matching ErrConflict", kitCommands, err)
	}
}

func TestKitCommandsIsRefusedWhenThePinnedResolveReportsAnotherDigest(t *testing.T) {
	client, _ := kitCommandsClientWith(t, installedAgentSandboxJSON, movedCompositionJSON)
	ctx := context.Background()
	box, err := client.Sandboxes.Create(ctx, sandbox.WithDisplayName("demo"), sandbox.WithKit("docker.io/acme/agent:1"), sandbox.WithoutAutomaticBinding())
	if err != nil {
		t.Fatal(err)
	}

	kitCommands, err := box.KitCommands(ctx)

	if !errors.Is(err, sandbox.ErrConflict) || kitCommands != nil {
		t.Fatalf("KitCommands = %v, %v; want no commands and an error matching ErrConflict", kitCommands, err)
	}
}

func TestKitCommandsPinsAStagingAndAProductionKitOfTheSameReferenceEachToItsOwnRegistrysDigest(t *testing.T) {
	staging := `{"ref":"oci://registry-1-stage.docker.io/acme/agent:1","digest":"` + movedAgentDigest + `","kind":"workload"}`
	production := `{"ref":"oci://docker.io/acme/agent:1","digest":"` + installedAgentDigest + `","kind":"mixin"}`
	resolved := `{"kits":[{"ref":"oci://docker.io/acme/agent:1","digest":"` + movedAgentDigest + `","kind":"workload","name":"agent"},{"ref":"oci://docker.io/acme/agent:1","digest":"` + installedAgentDigest + `","kind":"mixin","name":"agent"}],"capabilities":[],"warnings":[],"commands":{"entrypoint":["resolved-entry"]},"_info":"A composition."}`
	for name, reported := range map[string]string{"staging first": staging + "," + production, "production first": production + "," + staging} {
		t.Run(name, func(t *testing.T) {
			client, log := kitCommandsClientWith(t, reportingSandboxJSON(reported), resolved)
			ctx := context.Background()
			box, err := client.Sandboxes.Create(ctx, sandbox.WithDisplayName("demo"),
				sandbox.WithKit("oci://registry-1-stage.docker.io/acme/agent:1"), sandbox.WithKit("docker.io/acme/agent:1"), sandbox.WithoutAutomaticBinding())
			if err != nil {
				t.Fatal(err)
			}
			before := len(log.all())

			if _, err := box.KitCommands(ctx); err != nil {
				t.Fatal(err)
			}

			body, _ := resolveBodyAfter(log, before)
			want := decodeBody(t, `{"kits":[{"ref":"oci://registry-1-stage.docker.io/acme/agent@`+movedAgentDigest+`"},{"ref":"oci://docker.io/acme/agent@`+installedAgentDigest+`"}]}`)
			if !reflect.DeepEqual(decodeBody(t, body), want) {
				t.Fatalf("resolve body = %s", body)
			}
		})
	}
}

func TestKitCommandsIsRefusedWhenTwoReportedKitsMatchAKitOnlyThroughAnotherDockerHubHost(t *testing.T) {
	reported := `{"ref":"oci://docker.io/acme/agent:1","digest":"` + installedAgentDigest + `","kind":"workload"},{"ref":"oci://docker.io/acme/agent:1","digest":"` + movedAgentDigest + `","kind":"mixin"}`
	client, log := kitCommandsClientWith(t, reportingSandboxJSON(reported), resolvedCompositionJSON)
	ctx := context.Background()
	box, err := client.Sandboxes.Create(ctx, sandbox.WithDisplayName("demo"), sandbox.WithKit("oci://registry-1-stage.docker.io/acme/agent:1"), sandbox.WithoutAutomaticBinding())
	if err != nil {
		t.Fatal(err)
	}
	before := len(log.all())

	_, err = box.KitCommands(ctx)

	if !errors.Is(err, sandbox.ErrConflict) {
		t.Fatalf("err = %v, want one matching ErrConflict", err)
	}
	if body, sent := resolveBodyAfter(log, before); sent {
		t.Fatalf("resolve sent: %s", body)
	}
}

func TestKitCommandsIsRefusedWhenTheExactReportedKitHasNoDigestEvenIfAnotherDockerHubHostHasOne(t *testing.T) {
	reported := `{"ref":"oci://registry-1-stage.docker.io/acme/agent:1","kind":"workload"},{"ref":"oci://docker.io/acme/agent:1","digest":"` + installedAgentDigest + `","kind":"workload"}`
	client, log := kitCommandsClientWith(t, reportingSandboxJSON(reported), resolvedCompositionJSON)
	ctx := context.Background()
	box, err := client.Sandboxes.Create(ctx, sandbox.WithDisplayName("demo"), sandbox.WithKit("oci://registry-1-stage.docker.io/acme/agent:1"), sandbox.WithoutAutomaticBinding())
	if err != nil {
		t.Fatal(err)
	}
	before := len(log.all())

	_, err = box.KitCommands(ctx)

	if !errors.Is(err, sandbox.ErrConflict) {
		t.Fatalf("err = %v, want one matching ErrConflict", err)
	}
	if body, sent := resolveBodyAfter(log, before); sent {
		t.Fatalf("resolve sent: %s", body)
	}
}

const toolsDigest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

const reportedToolsAndAgentJSON = `{"ref":"oci://docker.io/acme/tools:2","digest":"` + toolsDigest + `","kind":"mixin"},{"ref":"oci://docker.io/acme/agent:1","digest":"` + installedAgentDigest + `","kind":"workload","args":{"profile":"ci"}}`

const resolvedToolsAndAgentJSON = `{"kits":[{"ref":"oci://docker.io/acme/tools:2","digest":"` + toolsDigest + `","kind":"mixin","name":"tools"},{"ref":"oci://docker.io/acme/agent:1","digest":"` + installedAgentDigest + `","kind":"workload","name":"agent"}],"capabilities":[],"warnings":[],"commands":{"entrypoint":["resolved-entry"],"user":"1000"},"_info":"A composition."}`

func TestKitCommandsOnAHandleFromGetResolvesTheReportedKitsInOrderPinnedToTheirDigestsWithTheirArguments(t *testing.T) {
	client, log := kitCommandsClientWith(t, reportingSandboxJSON(reportedToolsAndAgentJSON), resolvedToolsAndAgentJSON, exitedOK(t))
	box, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}

	assertKitCommandsResolveTheReportedKits(t, box, log)
}

func TestKitCommandsOnAHandleFromListResolvesTheReportedKitsInOrderPinnedToTheirDigestsWithTheirArguments(t *testing.T) {
	client, log := kitCommandsClientWith(t, reportingSandboxJSON(reportedToolsAndAgentJSON), resolvedToolsAndAgentJSON, exitedOK(t))
	var box *sandbox.Sandbox
	for item, err := range client.Sandboxes.List(context.Background(), sandbox.SandboxListOptions{}) {
		if err != nil {
			t.Fatal(err)
		}
		box = item
	}

	assertKitCommandsResolveTheReportedKits(t, box, log)
}

func TestKitCommandsOnAHandleFromGetAcceptsThePreviewListingTheKitsInAnotherOrderThanTheSandboxReports(t *testing.T) {
	agentFirst := `{"kits":[{"ref":"oci://docker.io/acme/agent:1","digest":"` + installedAgentDigest + `","kind":"workload","name":"agent"},{"ref":"oci://docker.io/acme/tools:2","digest":"` + toolsDigest + `","kind":"mixin","name":"tools"}],"capabilities":[],"warnings":[],"commands":{"entrypoint":["resolved-entry"],"user":"1000"},"_info":"A composition."}`
	client, log := kitCommandsClientWith(t, reportingSandboxJSON(reportedToolsAndAgentJSON), agentFirst, exitedOK(t))
	box, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}

	assertKitCommandsResolveTheReportedKits(t, box, log)
}

func assertKitCommandsResolveTheReportedKits(t *testing.T, box *sandbox.Sandbox, log *requestLog) {
	t.Helper()
	ctx := context.Background()
	before := len(log.all())

	kitCommands, err := box.KitCommands(ctx)
	if err != nil {
		t.Fatal(err)
	}

	for _, r := range log.all()[before:] {
		if r.method == http.MethodGet && r.path == "/v0/sandboxes/sbx1" {
			t.Fatalf("the sandbox was read again: %v", log.lines())
		}
	}
	body, _ := resolveBodyAfter(log, before)
	want := decodeBody(t, `{"kits":[{"ref":"oci://docker.io/acme/tools@`+toolsDigest+`"},{"ref":"oci://docker.io/acme/agent@`+installedAgentDigest+`","args":{"profile":"ci"}}]}`)
	if !reflect.DeepEqual(decodeBody(t, body), want) {
		t.Fatalf("resolve body = %s", body)
	}
	if err := kitCommands.Entrypoint().Run(ctx); err != nil {
		t.Fatal(err)
	}
	assertStartedWith(t, log, []string{"resolved-entry"}, false)
}

func TestKitCommandsOnAHandleFromGetIsAConflictNamingKitCommandsFromWhenTheSandboxReportsNoKit(t *testing.T) {
	assertConflictBeforeAnyResolve(t, sandboxJSON("sbx1", "running", "e1"))
}

func TestKitCommandsOnAHandleFromGetIsAConflictNamingKitCommandsFromWhenAReportedKitHasNoDigest(t *testing.T) {
	assertConflictBeforeAnyResolve(t, reportingSandboxJSON(`{"ref":"oci://docker.io/acme/tools:2","kind":"mixin"},{"ref":"oci://docker.io/acme/agent:1","digest":"`+installedAgentDigest+`","kind":"workload"}`))
}

func assertConflictBeforeAnyResolve(t *testing.T, sandboxBody string) {
	t.Helper()
	client, log := kitCommandsClientWith(t, sandboxBody, resolvedCompositionJSON)
	ctx := context.Background()
	box, err := client.Sandboxes.Get(ctx, "sbx1")
	if err != nil {
		t.Fatal(err)
	}
	before := len(log.all())

	kitCommands, err := box.KitCommands(ctx)

	if !errors.Is(err, sandbox.ErrConflict) || kitCommands != nil || !strings.Contains(err.Error(), "KitCommandsFrom") {
		t.Fatalf("KitCommands = %v, %v; want no commands and an error matching ErrConflict that names KitCommandsFrom", kitCommands, err)
	}
	if body, sent := resolveBodyAfter(log, before); sent {
		t.Fatalf("resolve sent: %s", body)
	}
}

func TestKitCommandsOnAHandleFromGetIsAConflictWhenThePreviewReportsAnotherDigest(t *testing.T) {
	client, _ := kitCommandsClientWith(t, installedAgentSandboxJSON, movedCompositionJSON)
	ctx := context.Background()
	box, err := client.Sandboxes.Get(ctx, "sbx1")
	if err != nil {
		t.Fatal(err)
	}

	kitCommands, err := box.KitCommands(ctx)

	if !errors.Is(err, sandbox.ErrConflict) || kitCommands != nil || !strings.Contains(err.Error(), "KitCommandsFrom") {
		t.Fatalf("KitCommands = %v, %v; want no commands and an error matching ErrConflict that names KitCommandsFrom", kitCommands, err)
	}
}

func TestKitCommandsOnAHandleFromGetAcceptsThePreviewReportingTheKitOnTheStagingHubHost(t *testing.T) {
	staged := `{"kits":[{"ref":"oci://registry-1-stage.docker.io/acme/agent@` + installedAgentDigest + `","digest":"` + installedAgentDigest + `","kind":"workload","name":"agent"}],"capabilities":[],"warnings":[],"commands":{"entrypoint":["staged-entry"]},"_info":"A composition."}`
	client, log := kitCommandsClientWith(t, installedAgentSandboxJSON, staged, exitedOK(t))
	ctx := context.Background()
	box, err := client.Sandboxes.Get(ctx, "sbx1")
	if err != nil {
		t.Fatal(err)
	}

	kitCommands, err := box.KitCommands(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if err := kitCommands.Entrypoint().Run(ctx); err != nil {
		t.Fatal(err)
	}
	assertStartedWith(t, log, []string{"staged-entry"}, false)
}

func TestKitCommandsOnAHandleFromGetPinsAKitReportedOnTheStagingHubHostOnThatHost(t *testing.T) {
	reported := reportingSandboxJSON(`{"ref":"oci://registry-1-stage.docker.io/acme/agent:1","digest":"` + installedAgentDigest + `","kind":"workload","args":{"profile":"ci"}}`)
	staged := `{"kits":[{"ref":"oci://registry-1-stage.docker.io/acme/agent@` + installedAgentDigest + `","digest":"` + installedAgentDigest + `","kind":"workload","name":"agent"}],"capabilities":[],"warnings":[],"commands":{"entrypoint":["staged-entry"]},"_info":"A composition."}`
	client, log := kitCommandsClientWith(t, reported, staged, exitedOK(t))
	ctx := context.Background()
	box, err := client.Sandboxes.Get(ctx, "sbx1")
	if err != nil {
		t.Fatal(err)
	}
	before := len(log.all())

	kitCommands, err := box.KitCommands(ctx)
	if err != nil {
		t.Fatal(err)
	}

	body, _ := resolveBodyAfter(log, before)
	want := decodeBody(t, `{"kits":[{"ref":"oci://registry-1-stage.docker.io/acme/agent@`+installedAgentDigest+`","args":{"profile":"ci"}}]}`)
	if !reflect.DeepEqual(decodeBody(t, body), want) {
		t.Fatalf("resolve body = %s", body)
	}
	if err := kitCommands.Entrypoint().Run(ctx); err != nil {
		t.Fatal(err)
	}
	assertStartedWith(t, log, []string{"staged-entry"}, false)
}

func TestKitCommandsOnAHandleFromGetReturnsAnErrorOfThePreviewWrapped(t *testing.T) {
	api, log := newSandboxAPI(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v0/sandboxes/sbx1":
			writeJSON(w, http.StatusOK, installedAgentSandboxJSON)
		case r.Method == http.MethodPost && r.URL.Path == "/v0/kits/resolve":
			serveError(http.StatusForbidden, "", errorEnvelope("permission_denied", ""))(w, r)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	client := newClient(t, api, withToken("t"))
	ctx := context.Background()
	box, err := client.Sandboxes.Get(ctx, "sbx1")
	if err != nil {
		t.Fatal(err)
	}

	kitCommands, err := box.KitCommands(ctx)

	var apiErr *sandbox.Error
	if !errors.Is(err, sandbox.ErrPermissionDenied) || errors.Is(err, sandbox.ErrConflict) || !errors.As(err, &apiErr) || kitCommands != nil || !strings.Contains(err.Error(), "Sandbox.KitCommands") {
		t.Fatalf("KitCommands = %v, %v; want no commands and the preview's error matching ErrPermissionDenied, wrapped", kitCommands, err)
	}
	resolves := 0
	for _, r := range log.all() {
		if r.method == http.MethodPost && r.path == "/v0/kits/resolve" {
			resolves++
		}
	}
	if resolves != 1 {
		t.Fatalf("resolve sent %d times, want once: %v", resolves, log.lines())
	}
}

func TestKitCommandsOnAHandleFromCreateResolvesTheArgumentsOfTheCreateRatherThanTheReportedOnes(t *testing.T) {
	reported := reportingSandboxJSON(`{"ref":"oci://docker.io/acme/agent:1","digest":"` + installedAgentDigest + `","kind":"workload","args":{"profile":"reported"}}`)
	client, log := kitCommandsClientWith(t, reported, resolvedCompositionJSON)
	ctx := context.Background()
	box, err := client.Sandboxes.Create(ctx, sandbox.WithDisplayName("demo"), sandbox.WithKitArgs("docker.io/acme/agent:1", map[string]string{"profile": "ci"}), sandbox.WithoutAutomaticBinding())
	if err != nil {
		t.Fatal(err)
	}
	before := len(log.all())

	if _, err := box.KitCommands(ctx); err != nil {
		t.Fatal(err)
	}

	body, _ := resolveBodyAfter(log, before)
	want := decodeBody(t, `{"kits":[{"ref":"oci://docker.io/acme/agent@`+installedAgentDigest+`","args":{"profile":"ci"}}]}`)
	if !reflect.DeepEqual(decodeBody(t, body), want) {
		t.Fatalf("resolve body = %s", body)
	}
}

func TestKitCommandsFromKeepsItsOwnCopyOfTheComposition(t *testing.T) {
	composition := sandbox.KitCompositionCommands{
		Entrypoint: []string{"agent"},
		Sessions:   &sandbox.KitCompositionSessions{Prompt: []string{"agent", "{{.Prompt}}"}},
	}
	kitCommands, log := kitCommandsFrom(t, composition, exitedOK(t), exitedOK(t))
	composition.Entrypoint[0] = "changed"
	composition.Sessions.Prompt[0] = "changed"

	if err := kitCommands.Entrypoint().Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := kitCommands.Session.Prompt("hi").Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	started := startRequests(log)
	if got := decodeBody(t, started[0].body)["cmd"]; !reflect.DeepEqual(got, []any{"agent"}) {
		t.Fatalf("entrypoint cmd = %v", got)
	}
	if got := decodeBody(t, started[1].body)["cmd"]; !reflect.DeepEqual(got, []any{"agent", "hi"}) {
		t.Fatalf("prompt cmd = %v", got)
	}
}

func TestEntrypointStartsCmdWithTheUserAndWorkingDirectoryTheKitsDeclare(t *testing.T) {
	kitCommands, log := kitCommandsFromAgent(t, exitedOK(t))

	if err := kitCommands.Entrypoint().Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	assertStartedWith(t, log, []string{"agent"}, false)
	body := decodeBody(t, startRequests(log)[0].body)
	if body["user"] != "1000" || body["working_dir"] != "/home/agent/workspace" {
		t.Fatalf("body = %v", body)
	}
}

func TestEntrypointStartsOnAPTYWhenOneIsRequested(t *testing.T) {
	kitCommands, log := kitCommandsFromAgent(t, exitedOK(t))

	if err := kitCommands.Entrypoint().Run(context.Background(), terminal); err != nil {
		t.Fatal(err)
	}

	assertStartedWith(t, log, []string{"agent"}, true)
}

func TestInteractiveStartsTheInteractiveCommandOnAPTY(t *testing.T) {
	kitCommands, log := kitCommandsFromAgent(t, exitedOK(t))

	if err := kitCommands.Interactive().Run(context.Background(), terminal); err != nil {
		t.Fatal(err)
	}

	assertStartedWith(t, log, []string{"agent", "chat"}, true)
}

func TestInteractiveWithoutAPTYIsRefusedBeforeAnyRequest(t *testing.T) {
	kitCommands, log := kitCommandsFromAgent(t)
	ctx := context.Background()
	cmd := kitCommands.Interactive()

	_, errOutput := cmd.Output(ctx)
	_, errCombined := cmd.CombinedOutput(ctx)
	_, errExec := cmd.Exec(ctx)
	_, errStart := cmd.Start(ctx)

	for name, err := range map[string]error{"Run": cmd.Run(ctx), "Output": errOutput, "CombinedOutput": errCombined, "Exec": errExec, "Start": errStart} {
		if !errors.Is(err, sandbox.ErrNoPTY) {
			t.Errorf("%s err = %v", name, err)
		}
	}
	assertNothingStarted(t, log)
}

func TestAConsoleGivesTheCommandsThatNeedATerminalTheirPseudoTerminal(t *testing.T) {
	handle, server := consoleSandbox(t, attachThenExit, attachThenExit, attachThenExit, attachThenExit, attachThenExit, attachThenExit)
	kitCommands := handle.KitCommandsFrom(agentCommands)
	commands := map[string]*sandbox.Cmd{
		"Interactive": kitCommands.Interactive(),
		"Prompt":      kitCommands.InteractiveSession.Prompt("hi"),
		"Resume":      kitCommands.InteractiveSession.Resume("s1"),
		"Continue":    kitCommands.InteractiveSession.Continue(),
		"New":         kitCommands.InteractiveSession.New(),
		"Picker":      kitCommands.InteractiveSession.Picker(),
	}

	for name, cmd := range commands {
		cmd.Console = newScriptedConsole(t)
		var exitErr *sandbox.ExitError
		if err := cmd.Run(context.Background()); !errors.As(err, &exitErr) || exitErr.ProcessExit != exitedThree {
			t.Errorf("%s: err = %v, want an *ExitError of %+v", name, err, exitedThree)
		}
	}

	started := startRequests(server.log)
	if len(started) != len(commands) {
		t.Fatalf("requests = %v", server.log.lines())
	}
	for _, start := range started {
		if _, onPTY := decodeBody(t, start.body)["pty"]; !onPTY {
			t.Errorf("start %s without a pty", start.body)
		}
	}
}

func TestACommandThatNeedsATerminalIsRefusedWithErrNoPTYBeforeTheConsoleRefusalOfExecOutputAndCombinedOutput(t *testing.T) {
	kitCommands, log := kitCommandsFromAgent(t)
	ctx := context.Background()
	cmd := kitCommands.Interactive()
	cmd.Console = newScriptedConsole(t)

	_, errExec := cmd.Exec(ctx)
	_, errOutput := cmd.Output(ctx)
	_, errCombined := cmd.CombinedOutput(ctx)

	for name, err := range map[string]error{"Exec": errExec, "Output": errOutput, "CombinedOutput": errCombined} {
		if !errors.Is(err, sandbox.ErrNoPTY) || errors.Is(err, sandbox.ErrInvalidArgument) {
			t.Errorf("%s err = %v, want ErrNoPTY and not ErrInvalidArgument", name, err)
		}
	}
	assertNothingStarted(t, log)
}

func TestTheHeldErrorOfACommandComesBeforeTheRefusalOfItsFieldsInEveryRunMethod(t *testing.T) {
	undeclared, undeclaredLog := kitCommandsFrom(t, sandbox.KitCompositionCommands{Entrypoint: []string{"agent"}})
	declared, declaredLog := kitCommandsFromAgent(t)
	commands := []struct {
		name    string
		command func() *sandbox.Cmd
		matches func(error) bool
	}{
		{"undeclared", undeclared.Session.Continue, func(err error) bool { return errors.Is(err, sandbox.ErrNotDeclared) }},
		{"blank prompt", func() *sandbox.Cmd { return declared.Session.Prompt(" ") }, func(err error) bool {
			return errors.Is(err, sandbox.ErrInvalidArgument) && strings.Contains(err.Error(), "the prompt is blank")
		}},
	}
	fields := map[string]func(*sandbox.Cmd){
		"Console": func(cmd *sandbox.Cmd) { cmd.Console = newScriptedConsole(t) },
		"Stdout":  func(cmd *sandbox.Cmd) { cmd.Stdout = io.Discard },
	}
	ctx := context.Background()
	methods := map[string]func(*sandbox.Cmd) error{
		"Run":            func(cmd *sandbox.Cmd) error { return cmd.Run(ctx) },
		"Output":         func(cmd *sandbox.Cmd) error { _, err := cmd.Output(ctx); return err },
		"CombinedOutput": func(cmd *sandbox.Cmd) error { _, err := cmd.CombinedOutput(ctx); return err },
		"Exec":           func(cmd *sandbox.Cmd) error { _, err := cmd.Exec(ctx); return err },
		"Start":          func(cmd *sandbox.Cmd) error { _, err := cmd.Start(ctx); return err },
	}

	for _, c := range commands {
		for field, set := range fields {
			for method, call := range methods {
				cmd := c.command()
				set(cmd)
				if err := call(cmd); !c.matches(err) {
					t.Errorf("%s with %s, %s: err = %v", c.name, field, method, err)
				}
			}
		}
	}
	assertNothingStarted(t, undeclaredLog)
	assertNothingStarted(t, declaredLog)
}

func TestInteractiveWithoutAnInteractiveCommandIsNotDeclared(t *testing.T) {
	kitCommands, log := kitCommandsFrom(t, sandbox.KitCompositionCommands{Entrypoint: []string{"agent"}})

	_, err := kitCommands.Interactive().Start(context.Background(), terminal)

	if !errors.Is(err, sandbox.ErrNotDeclared) || errors.Is(err, sandbox.ErrNoPTY) {
		t.Fatalf("err = %v", err)
	}
	assertNothingStarted(t, log)
}

func TestSessionPromptReplacesThePlaceholderInsideItsArgument(t *testing.T) {
	kitCommands, log := kitCommandsFromAgent(t, exitedOK(t))
	prompt := `fix "it" $HOME; rm -rf /`

	if err := kitCommands.Session.Prompt(prompt).Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	assertStartedWith(t, log, []string{"agent", "-p", "--", prompt}, false)
}

func TestAValueHoldingAPlaceholderIsSentVerbatim(t *testing.T) {
	kitCommands, log := kitCommandsFromAgent(t, exitedOK(t), exitedOK(t))
	ctx := context.Background()

	if err := kitCommands.Session.Prompt("say {{.Prompt}} and {{.SessionID}}").Run(ctx); err != nil {
		t.Fatal(err)
	}
	if err := kitCommands.Session.Resume("{{.Prompt}}{{.SessionID}}").Run(ctx); err != nil {
		t.Fatal(err)
	}

	started := startRequests(log)
	want := [][]any{{"agent", "-p", "--", "say {{.Prompt}} and {{.SessionID}}"}, {"agent", "--resume", "{{.Prompt}}{{.SessionID}}"}}
	if len(started) != len(want) {
		t.Fatalf("requests = %v", log.lines())
	}
	for i, start := range started {
		if got := decodeBody(t, start.body)["cmd"]; !reflect.DeepEqual(got, want[i]) {
			t.Errorf("start %d cmd = %v, want %v", i, got, want[i])
		}
	}
}

func TestSessionResumeReplacesTheSessionID(t *testing.T) {
	kitCommands, log := kitCommandsFromAgent(t, exitedOK(t))

	if err := kitCommands.Session.Resume("s1").Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	assertStartedWith(t, log, []string{"agent", "--resume", "s1"}, false)
}

func TestSessionContinueStartsContinue(t *testing.T) {
	kitCommands, log := kitCommandsFromAgent(t, exitedOK(t))

	if err := kitCommands.Session.Continue().Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	assertStartedWith(t, log, []string{"agent", "--continue"}, false)
}

func TestInteractiveSessionPromptReplacesThePlaceholderInsideALargerArgument(t *testing.T) {
	kitCommands, log := kitCommandsFromAgent(t, exitedOK(t))

	if err := kitCommands.InteractiveSession.Prompt("hello").Run(context.Background(), terminal); err != nil {
		t.Fatal(err)
	}

	assertStartedWith(t, log, []string{"agent", "chat", "--prompt=hello"}, true)
}

func TestASessionVerbTheKitsDoNotDeclareFailsEveryRunMethodWithErrNotDeclared(t *testing.T) {
	kitCommands, log := kitCommandsFrom(t, sandbox.KitCompositionCommands{Entrypoint: []string{"agent"}})
	ctx := context.Background()
	cmd := kitCommands.Session.Prompt("x")

	_, errOutput := cmd.Output(ctx)
	_, errCombined := cmd.CombinedOutput(ctx)
	_, errExec := cmd.Exec(ctx)
	_, errStart := cmd.Start(ctx)

	for name, err := range map[string]error{"Run": cmd.Run(ctx), "Output": errOutput, "CombinedOutput": errCombined, "Exec": errExec, "Start": errStart} {
		if !errors.Is(err, sandbox.ErrNotDeclared) || !strings.Contains(err.Error(), "commands.sessions.prompt") {
			t.Errorf("%s err = %v", name, err)
		}
	}
	assertNothingStarted(t, log)
}

func TestAnInteractiveVerbTheKitsDoNotDeclareIsNotDeclared(t *testing.T) {
	kitCommands, log := kitCommandsFrom(t, sandbox.KitCompositionCommands{
		InteractiveSessions: &sandbox.KitCompositionInteractiveSessions{NewSession: []string{"agent"}},
	})

	_, err := kitCommands.InteractiveSession.Picker().Start(context.Background(), terminal)

	if !errors.Is(err, sandbox.ErrNotDeclared) {
		t.Fatalf("err = %v", err)
	}
	assertNothingStarted(t, log)
}

func TestARefusedValueIsAnInvalidArgumentBeforeAnyRequest(t *testing.T) {
	kitCommands, log := kitCommandsFromAgent(t)
	cases := map[string]*sandbox.Cmd{
		"blank prompt":                       kitCommands.Session.Prompt("  "),
		"blank session id":                   kitCommands.Session.Resume(""),
		"NUL byte":                           kitCommands.Session.Prompt("a\x00b"),
		"dash filling a whole argument":      kitCommands.Session.Resume("-x"),
		"dash filling an interactive resume": kitCommands.InteractiveSession.Resume("-x"),
	}

	for name, cmd := range cases {
		err := cmd.Run(context.Background(), terminal)
		if !errors.Is(err, sandbox.ErrInvalidArgument) || errors.Is(err, sandbox.ErrNotDeclared) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	assertNothingStarted(t, log)
}

func TestAValueStartingWithADashAfterADoubleDashIsSent(t *testing.T) {
	kitCommands, log := kitCommandsFromAgent(t, exitedOK(t))

	if err := kitCommands.Session.Prompt("-x").Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	assertStartedWith(t, log, []string{"agent", "-p", "--", "-x"}, false)
}

func TestAValueStartingWithADashInsideALargerArgumentIsSent(t *testing.T) {
	kitCommands, log := kitCommandsFromAgent(t, exitedOK(t))

	if err := kitCommands.InteractiveSession.Prompt("-x").Run(context.Background(), terminal); err != nil {
		t.Fatal(err)
	}

	assertStartedWith(t, log, []string{"agent", "chat", "--prompt=-x"}, true)
}

func TestInteractiveSessionCommandsNeedAPTY(t *testing.T) {
	kitCommands, log := kitCommandsFromAgent(t)
	commands := map[string]*sandbox.Cmd{
		"Prompt":   kitCommands.InteractiveSession.Prompt("hi"),
		"Resume":   kitCommands.InteractiveSession.Resume("s1"),
		"Continue": kitCommands.InteractiveSession.Continue(),
		"New":      kitCommands.InteractiveSession.New(),
		"Picker":   kitCommands.InteractiveSession.Picker(),
	}

	for name, cmd := range commands {
		if err := cmd.Run(context.Background()); !errors.Is(err, sandbox.ErrNoPTY) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	assertNothingStarted(t, log)
}

func TestInteractiveSessionNewAndPickerStartOnAPTY(t *testing.T) {
	kitCommands, log := kitCommandsFromAgent(t, exitedOK(t), exitedOK(t))

	if err := kitCommands.InteractiveSession.New().Run(context.Background(), terminal); err != nil {
		t.Fatal(err)
	}
	if err := kitCommands.InteractiveSession.Picker().Run(context.Background(), terminal); err != nil {
		t.Fatal(err)
	}

	started := startRequests(log)
	if got := decodeBody(t, started[0].body)["cmd"]; !reflect.DeepEqual(got, []any{"agent", "chat"}) {
		t.Fatalf("new cmd = %v", got)
	}
	if got := decodeBody(t, started[1].body)["cmd"]; !reflect.DeepEqual(got, []any{"agent", "pick"}) {
		t.Fatalf("picker cmd = %v", got)
	}
}

func TestSessionListRunsListWithoutAPTYAndReturnsOneIDPerLine(t *testing.T) {
	kitCommands, log := kitCommandsFromAgent(t, attachedSession(t, chunkStep("stdout", "s2\n\n s1 \r\n", 1), exitedStep(0, "")))

	ids, err := kitCommands.Session.List(context.Background())

	if err != nil || !reflect.DeepEqual(ids, []string{"s2", "s1"}) {
		t.Fatalf("ids = %v, err = %v", ids, err)
	}
	assertStartedWith(t, log, []string{"sh", "-c", "agent sessions"}, false)
}

func TestInteractiveSessionListRunsWithoutAPTY(t *testing.T) {
	kitCommands, log := kitCommandsFromAgent(t, attachedSession(t, chunkStep("stdout", "s1\n", 1), exitedStep(0, "")))

	ids, err := kitCommands.InteractiveSession.List(context.Background())

	if err != nil || !reflect.DeepEqual(ids, []string{"s1"}) {
		t.Fatalf("ids = %v, err = %v", ids, err)
	}
	assertStartedWith(t, log, []string{"sh", "-c", "agent sessions"}, false)
}

func TestSessionListWithoutAListCommandIsNotDeclared(t *testing.T) {
	kitCommands, log := kitCommandsFrom(t, sandbox.KitCompositionCommands{Entrypoint: []string{"agent"}})

	_, err := kitCommands.Session.List(context.Background())

	if !errors.Is(err, sandbox.ErrNotDeclared) {
		t.Fatalf("err = %v", err)
	}
	assertNothingStarted(t, log)
}

func TestSessionListReturnsTheExitErrorOfAFailedList(t *testing.T) {
	kitCommands, _ := kitCommandsFromAgent(t, attachedSession(t, exitedStep(3, "exit")))

	_, err := kitCommands.Session.List(context.Background())

	var exit *sandbox.ExitError
	if !errors.As(err, &exit) || exit.ExitCode != 3 {
		t.Fatalf("err = %v", err)
	}
}
