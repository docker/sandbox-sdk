package sandbox_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	sandbox "github.com/docker/sandbox-sdk/go"
)

var automaticBindingFeaturesJSON = strings.Replace(sliceFeaturesJSON, `"kit.resolve":{"served":true},`, `"kit.resolve":{"served":true},"secret.list":{"served":true},`, 1)

type sentCredential struct {
	Service  string `json:"service"`
	SecretID string `json:"secret_id"`
}

func credentialCapabilityJSON(service string, optional bool, accepted ...string) string {
	acceptedJSON, _ := json.Marshal(accepted)
	optionalJSON, _ := json.Marshal(optional)
	return `{"type":"credential","declared_by":"oci://docker.io/acme/agent:1","optional":` + string(optionalJSON) + `,"support":"needs_binding",` +
		`"instance":{"service":"` + service + `","phase":"runtime"},"binding":{"kind":"secret","service_type":"` + service + `","accepted_secret_types":` + string(acceptedJSON) + `}}`
}

func compositionDeclaring(capabilities ...string) string {
	return `{"kits":[],"capabilities":[` + strings.Join(capabilities, ",") + `],"warnings":[],"_info":"A composition."}`
}

func serviceSecretJSON(id, displayName, serviceType string, secretType sandbox.SecretType) string {
	return strings.Replace(storedSecretJSON(id, displayName, secretType, "", "e1"), `"service_type":"github"`, `"service_type":"`+serviceType+`"`, 1)
}

func automaticBindingAPI(composition string, listed ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v0/kits/resolve":
			writeJSON(w, http.StatusOK, composition)
		case r.Method == http.MethodGet && r.URL.Path == "/v0/secrets":
			writeJSON(w, http.StatusOK, secretListJSON(listed...))
		default:
			createdAs201(w, r)
		}
	}
}

func automaticBindingClient(t *testing.T, features string, handler http.HandlerFunc) (*sandbox.Client, *requestLog) {
	t.Helper()
	api, log := newSandboxAPIWithFeatures(t, features, handler)
	return newClient(t, api, withToken("t"), sandbox.WithPollInterval(0)), log
}

func createRequest(t *testing.T, log *requestLog) loggedRequest {
	t.Helper()
	for _, r := range log.all() {
		if r.method == http.MethodPost && r.path == "/v0/sandboxes" {
			return r
		}
	}
	t.Fatalf("no create request in %v", log.lines())
	return loggedRequest{}
}

func sentCredentials(t *testing.T, log *requestLog) []sentCredential {
	t.Helper()
	var body struct {
		Bindings struct {
			Credentials []sentCredential `json:"credentials"`
		} `json:"bindings"`
	}
	if err := json.Unmarshal([]byte(createRequest(t, log).body), &body); err != nil {
		t.Fatal(err)
	}
	return body.Bindings.Credentials
}

func wantNoBindings(t *testing.T, log *requestLog) {
	t.Helper()
	if _, ok := decodeBody(t, createRequest(t, log).body)["bindings"]; ok {
		t.Fatalf("create body = %s, want no bindings", createRequest(t, log).body)
	}
}

func wantLines(t *testing.T, log *requestLog, want ...string) {
	t.Helper()
	if !slices.Equal(log.lines(), want) {
		t.Fatalf("requests = %v, want %v", log.lines(), want)
	}
}

func TestCreateBindsTheDefaultSecretOfEachDeclaredCredentialOptionalOrRequired(t *testing.T) {
	composition := compositionDeclaring(credentialCapabilityJSON("github", false, "token"), credentialCapabilityJSON("groq", true, "token", "oauth_refresh"))
	client, log := automaticBindingClient(t, automaticBindingFeaturesJSON, automaticBindingAPI(composition,
		serviceSecretJSON("sec1", "docker-sbx:github", "github", sandbox.SecretTypeToken),
		serviceSecretJSON("sec2", "docker-sbx:groq", "groq", sandbox.SecretTypeOAuthRefresh)))

	if _, err := client.Sandboxes.Create(context.Background(), "", sandbox.WithKit("docker.io/acme/agent:1")); err != nil {
		t.Fatal(err)
	}

	wantLines(t, log, "POST /v0/kits/resolve", "GET /v0/secrets", "POST /v0/sandboxes", "GET /v0/sandboxes/sbx1")
	if got, want := sentCredentials(t, log), []sentCredential{{"github", "sec1"}, {"groq", "sec2"}}; !slices.Equal(got, want) {
		t.Fatalf("credentials = %v, want %v", got, want)
	}
}

func TestCreateWithoutAKitPreviewsTheDefaultWorkload(t *testing.T) {
	client, log := automaticBindingClient(t, automaticBindingFeaturesJSON, automaticBindingAPI(compositionDeclaring()))

	if _, err := client.Sandboxes.Create(context.Background(), ""); err != nil {
		t.Fatal(err)
	}

	if body := log.all()[0].body; len(decodeBody(t, body)) != 0 {
		t.Fatalf("preview body = %s, want {}", body)
	}
}

func TestCreateBindsNothingWhenTheServiceHasNoDefaultSecret(t *testing.T) {
	client, log := automaticBindingClient(t, automaticBindingFeaturesJSON, automaticBindingAPI(compositionDeclaring(credentialCapabilityJSON("github", false, "token"))))

	if _, err := client.Sandboxes.Create(context.Background(), ""); err != nil {
		t.Fatal(err)
	}

	wantNoBindings(t, log)
}

func TestCreateNeverBindsANamedSecret(t *testing.T) {
	client, log := automaticBindingClient(t, automaticBindingFeaturesJSON, automaticBindingAPI(compositionDeclaring(credentialCapabilityJSON("github", false, "token")),
		serviceSecretJSON("sec1", "gh", "github", sandbox.SecretTypeToken)))

	if _, err := client.Sandboxes.Create(context.Background(), ""); err != nil {
		t.Fatal(err)
	}

	wantNoBindings(t, log)
}

func TestCreateSkipsADefaultSecretOfATypeTheCredentialDoesNotAccept(t *testing.T) {
	client, log := automaticBindingClient(t, automaticBindingFeaturesJSON, automaticBindingAPI(compositionDeclaring(credentialCapabilityJSON("github", false, "oauth_refresh")),
		serviceSecretJSON("sec1", "docker-sbx:github", "github", sandbox.SecretTypeToken)))

	if _, err := client.Sandboxes.Create(context.Background(), ""); err != nil {
		t.Fatal(err)
	}

	wantNoBindings(t, log)
}

func TestExplicitCredentialBindingTurnsOffTheAutomaticBinding(t *testing.T) {
	features := strings.Replace(automaticBindingFeaturesJSON, `"mcp","policy_ids"]}`, `"mcp","policy_ids","bindings.credentials.secret"],"secret_types":["token"]}`, 1)
	for name, option := range map[string]sandbox.SpecOption{
		"stored secret": sandbox.WithCredential("github", "sec9"),
		"inline secret": sandbox.WithInlineSecret("github", sandbox.InlineToken("dummy")),
	} {
		t.Run(name, func(t *testing.T) {
			client, log := automaticBindingClient(t, features, automaticBindingAPI(compositionDeclaring(credentialCapabilityJSON("groq", false, "token")),
				serviceSecretJSON("sec1", "docker-sbx:groq", "groq", sandbox.SecretTypeToken)))

			if _, err := client.Sandboxes.Create(context.Background(), "", option); err != nil {
				t.Fatal(err)
			}

			wantLines(t, log, "POST /v0/sandboxes", "GET /v0/sandboxes/sbx1")
			if got := sentCredentials(t, log); len(got) != 1 || got[0].Service != "github" {
				t.Fatalf("credentials = %v, want only the explicit github one", got)
			}
		})
	}
}

func TestWithoutAutomaticBindingSendsNoPreviewAndNoList(t *testing.T) {
	for name, create := range map[string]func(*sandbox.Client) error{
		"beside the spec": func(c *sandbox.Client) error {
			_, err := c.Sandboxes.Create(context.Background(), "", sandbox.WithoutAutomaticBinding())
			return err
		},
		"in the spec": func(c *sandbox.Client) error {
			_, err := c.Sandboxes.Create(context.Background(), "", sandbox.NewSpec(sandbox.WithoutAutomaticBinding()))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			client, log := automaticBindingClient(t, automaticBindingFeaturesJSON, automaticBindingAPI(compositionDeclaring(credentialCapabilityJSON("github", false, "token")),
				serviceSecretJSON("sec1", "docker-sbx:github", "github", sandbox.SecretTypeToken)))

			if err := create(client); err != nil {
				t.Fatal(err)
			}

			wantLines(t, log, "POST /v0/sandboxes", "GET /v0/sandboxes/sbx1")
			wantNoBindings(t, log)
		})
	}
}

func TestAutomaticBindingIsSkippedWhereTheDeploymentDoesNotServeIt(t *testing.T) {
	for name, features := range map[string]string{
		"kit.resolve unserved":          strings.Replace(automaticBindingFeaturesJSON, `"kit.resolve":{"served":true}`, `"kit.resolve":{"served":false}`, 1),
		"secret.list unserved":          sliceFeaturesJSON,
		"bindings.credentials unlisted": strings.Replace(automaticBindingFeaturesJSON, `"bindings.credentials",`, ``, 1),
	} {
		t.Run(name, func(t *testing.T) {
			client, log := automaticBindingClient(t, features, automaticBindingAPI(compositionDeclaring(credentialCapabilityJSON("github", false, "token")),
				serviceSecretJSON("sec1", "docker-sbx:github", "github", sandbox.SecretTypeToken)))

			if _, err := client.Sandboxes.Create(context.Background(), ""); err != nil {
				t.Fatal(err)
			}

			wantLines(t, log, "POST /v0/sandboxes", "GET /v0/sandboxes/sbx1")
			wantNoBindings(t, log)
		})
	}
}

func TestFailedPreviewOrListFailsTheCreateBeforeAnyCreateRequest(t *testing.T) {
	for name, failing := range map[string]string{"preview": "/v0/kits/resolve", "list": "/v0/secrets"} {
		t.Run(name, func(t *testing.T) {
			ok := automaticBindingAPI(compositionDeclaring(credentialCapabilityJSON("github", false, "token")))
			client, log := automaticBindingClient(t, automaticBindingFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == failing {
					serveError(http.StatusForbidden, "", errorEnvelope("permission_denied", ""))(w, r)
					return
				}
				ok(w, r)
			})

			_, err := client.Sandboxes.Create(context.Background(), "")

			var apiErr *sandbox.Error
			if !errors.Is(err, sandbox.ErrPermissionDenied) || !errors.As(err, &apiErr) || !strings.Contains(err.Error(), "automatic binding of default secrets") {
				t.Fatalf("error = %v", err)
			}
			if slices.Contains(log.lines(), "POST /v0/sandboxes") {
				t.Fatalf("requests = %v, want no create request", log.lines())
			}
		})
	}
}

func TestNoSecretListWhenThePreviewDeclaresNoCredential(t *testing.T) {
	client, log := automaticBindingClient(t, automaticBindingFeaturesJSON, automaticBindingAPI(compositionDeclaring()))

	if _, err := client.Sandboxes.Create(context.Background(), ""); err != nil {
		t.Fatal(err)
	}

	wantLines(t, log, "POST /v0/kits/resolve", "POST /v0/sandboxes", "GET /v0/sandboxes/sbx1")
}

func TestBeginCreateAnswered202SendsTheAutomaticBindings(t *testing.T) {
	accepted := acceptedCreate("succeeded")
	ok := automaticBindingAPI(compositionDeclaring(credentialCapabilityJSON("github", false, "token")),
		serviceSecretJSON("sec1", "docker-sbx:github", "github", sandbox.SecretTypeToken))
	client, log := automaticBindingClient(t, automaticBindingFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v0/kits/resolve" || r.URL.Path == "/v0/secrets" {
			ok(w, r)
			return
		}
		accepted(w, r)
	})

	pending, err := client.Sandboxes.BeginCreate(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	created, err := pending.Wait(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if got, want := sentCredentials(t, log), []sentCredential{{"github", "sec1"}}; !slices.Equal(got, want) || created.ID() != "sbx1" {
		t.Fatalf("credentials = %v, sandbox = %q", got, created.ID())
	}
}

func TestLocalDaemonBindsTheServiceSecretWhateverItsName(t *testing.T) {
	skipOnWindows(t)
	client, log := secretsClientOfKind(t, true, automaticBindingFeaturesJSON, automaticBindingAPI(compositionDeclaring(credentialCapabilityJSON("github", false, "token")),
		serviceSecretJSON("sec1", "gh", "github", sandbox.SecretTypeToken)))

	if _, err := client.Sandboxes.Create(context.Background(), ""); err != nil {
		t.Fatal(err)
	}

	if got, want := sentCredentials(t, log), []sentCredential{{"github", "sec1"}}; !slices.Equal(got, want) {
		t.Fatalf("credentials = %v, want %v", got, want)
	}
}

func TestRetriedCreateSendsTheBindingsOfOnePreviewUnderOneKey(t *testing.T) {
	var creates atomic.Int32
	ok := automaticBindingAPI(compositionDeclaring(credentialCapabilityJSON("github", false, "token")),
		serviceSecretJSON("sec1", "docker-sbx:github", "github", sandbox.SecretTypeToken))
	client, log := automaticBindingClient(t, automaticBindingFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v0/sandboxes" && creates.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			serveError(http.StatusServiceUnavailable, "", errorEnvelope("unavailable", ""))(w, r)
			return
		}
		ok(w, r)
	})

	if _, err := client.Sandboxes.Create(context.Background(), ""); err != nil {
		t.Fatal(err)
	}

	var posts []loggedRequest
	previews := 0
	for _, r := range log.all() {
		switch {
		case r.path == "/v0/kits/resolve":
			previews++
		case r.method == http.MethodPost && r.path == "/v0/sandboxes":
			posts = append(posts, r)
		}
	}
	if previews != 1 || len(posts) != 2 || posts[0].header.Get("Idempotency-Key") == "" ||
		posts[0].header.Get("Idempotency-Key") != posts[1].header.Get("Idempotency-Key") || posts[0].body != posts[1].body {
		t.Fatalf("previews = %d, requests = %v", previews, log.lines())
	}
}

func TestCreateRefusedForAnUnlistedInputSendsNoRequest(t *testing.T) {
	features := strings.Replace(automaticBindingFeaturesJSON, `"bindings.volumes",`, ``, 1)
	client, log := automaticBindingClient(t, features, automaticBindingAPI(compositionDeclaring(credentialCapabilityJSON("github", false, "token")),
		serviceSecretJSON("sec1", "docker-sbx:github", "github", sandbox.SecretTypeToken)))

	_, err := client.Sandboxes.Create(context.Background(), "", sandbox.WithVolume("/data", "vol1"))

	if !errors.Is(err, sandbox.ErrNotSupported) || len(log.all()) != 0 {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestCreateRefusedForAMalformedIdempotencyKeySendsNoRequest(t *testing.T) {
	client, log := automaticBindingClient(t, automaticBindingFeaturesJSON, automaticBindingAPI(compositionDeclaring(credentialCapabilityJSON("github", false, "token")),
		serviceSecretJSON("sec1", "docker-sbx:github", "github", sandbox.SecretTypeToken)))

	_, err := client.Sandboxes.Create(context.Background(), "", sandbox.WithIdempotencyKey("a b"))

	if err == nil || len(log.all()) != 0 {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestCreateBindsAServiceDeclaredTwiceOnlyWhenEveryDeclarationAcceptsTheType(t *testing.T) {
	listed := serviceSecretJSON("sec1", "docker-sbx:github", "github", sandbox.SecretTypeToken)
	t.Run("both accept", func(t *testing.T) {
		client, log := automaticBindingClient(t, automaticBindingFeaturesJSON, automaticBindingAPI(
			compositionDeclaring(credentialCapabilityJSON("github", false, "token"), credentialCapabilityJSON("github", true, "token", "oauth_refresh")), listed))

		if _, err := client.Sandboxes.Create(context.Background(), ""); err != nil {
			t.Fatal(err)
		}

		if got, want := sentCredentials(t, log), []sentCredential{{"github", "sec1"}}; !slices.Equal(got, want) {
			t.Fatalf("credentials = %v, want %v", got, want)
		}
	})
	t.Run("one does not accept", func(t *testing.T) {
		client, log := automaticBindingClient(t, automaticBindingFeaturesJSON, automaticBindingAPI(
			compositionDeclaring(credentialCapabilityJSON("github", false, "token"), credentialCapabilityJSON("github", true, "oauth_refresh")), listed))

		if _, err := client.Sandboxes.Create(context.Background(), ""); err != nil {
			t.Fatal(err)
		}

		wantNoBindings(t, log)
	})
}

func TestCreateWithOneSpecTwiceSendsItsBindingsOnceEach(t *testing.T) {
	spec := sandbox.NewSpec(sandbox.WithKit("docker.io/acme/agent:1"))
	client, log := automaticBindingClient(t, automaticBindingFeaturesJSON, automaticBindingAPI(compositionDeclaring(credentialCapabilityJSON("github", false, "token")),
		serviceSecretJSON("sec1", "docker-sbx:github", "github", sandbox.SecretTypeToken)))

	for range 2 {
		if _, err := client.Sandboxes.Create(context.Background(), "", spec); err != nil {
			t.Fatal(err)
		}
	}

	creates := 0
	for _, r := range log.all() {
		if r.method != http.MethodPost || r.path != "/v0/sandboxes" {
			continue
		}
		creates++
		var body struct {
			Bindings struct {
				Credentials []sentCredential `json:"credentials"`
			} `json:"bindings"`
		}
		if err := json.Unmarshal([]byte(r.body), &body); err != nil {
			t.Fatal(err)
		}
		if want := []sentCredential{{"github", "sec1"}}; !slices.Equal(body.Bindings.Credentials, want) {
			t.Fatalf("credentials = %v, want %v", body.Bindings.Credentials, want)
		}
	}
	if creates != 2 {
		t.Fatalf("create requests = %d, want 2", creates)
	}
}

func TestUnreachableFeaturesLeaveTheAutomaticBindingOn(t *testing.T) {
	unreachable := serveError(http.StatusInternalServerError, "", errorEnvelope("internal", ""))
	ok := automaticBindingAPI(compositionDeclaring(credentialCapabilityJSON("github", false, "token")),
		serviceSecretJSON("sec1", "docker-sbx:github", "github", sandbox.SecretTypeToken))
	t.Run("preview succeeds", func(t *testing.T) {
		api, log := newSandboxAPIWithFeaturesHandler(t, unreachable, ok)
		client := newClient(t, api, withToken("t"), sandbox.WithPollInterval(0))

		if _, err := client.Sandboxes.Create(context.Background(), ""); err != nil {
			t.Fatal(err)
		}

		if got, want := sentCredentials(t, log), []sentCredential{{"github", "sec1"}}; !slices.Equal(got, want) {
			t.Fatalf("credentials = %v, want %v", got, want)
		}
	})
	t.Run("preview fails", func(t *testing.T) {
		api, log := newSandboxAPIWithFeaturesHandler(t, unreachable, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v0/kits/resolve" {
				serveError(http.StatusForbidden, "", errorEnvelope("permission_denied", ""))(w, r)
				return
			}
			ok(w, r)
		})
		client := newClient(t, api, withToken("t"), sandbox.WithPollInterval(0))

		_, err := client.Sandboxes.Create(context.Background(), "")

		if !errors.Is(err, sandbox.ErrPermissionDenied) || !strings.Contains(err.Error(), "automatic binding of default secrets") || slices.Contains(log.lines(), "POST /v0/sandboxes") {
			t.Fatalf("error = %v, requests = %v", err, log.lines())
		}
	})
}

func replayableAPI(listed *atomic.Pointer[string]) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v0/kits/resolve":
			writeJSON(w, http.StatusOK, compositionDeclaring(credentialCapabilityJSON("github", false, "token")))
		case r.Method == http.MethodGet && r.URL.Path == "/v0/secrets":
			if secret := *listed.Load(); secret != "" {
				writeJSON(w, http.StatusOK, secretListJSON(secret))
				return
			}
			writeJSON(w, http.StatusOK, secretListJSON())
		default:
			createdAs201(w, r)
		}
	}
}

func createRequestsOf(log *requestLog) []loggedRequest {
	var creates []loggedRequest
	for _, r := range log.all() {
		if r.method == http.MethodPost && r.path == "/v0/sandboxes" {
			creates = append(creates, r)
		}
	}
	return creates
}

func credentialsOf(t *testing.T, request loggedRequest) []sentCredential {
	t.Helper()
	var body struct {
		Bindings struct {
			Credentials []sentCredential `json:"credentials"`
		} `json:"bindings"`
	}
	if err := json.Unmarshal([]byte(request.body), &body); err != nil {
		t.Fatal(err)
	}
	return body.Bindings.Credentials
}

func TestReplayFromABoundSpecSendsTheSameRequestAfterTheDefaultsChange(t *testing.T) {
	first := serviceSecretJSON("sec1", "docker-sbx:github", "github", sandbox.SecretTypeToken)
	second := serviceSecretJSON("sec2", "docker-sbx:github", "github", sandbox.SecretTypeToken)
	var listed atomic.Pointer[string]
	listed.Store(&first)
	client, log := automaticBindingClient(t, automaticBindingFeaturesJSON, replayableAPI(&listed))
	ctx := context.Background()

	spec, err := client.Sandboxes.BindDefaultSecrets(ctx, sandbox.NewSpec(sandbox.WithKit("docker.io/acme/agent:1")))
	if err != nil {
		t.Fatal(err)
	}
	listed.Store(&second)
	for range 2 {
		if _, err := client.Sandboxes.Create(ctx, "", spec, sandbox.WithIdempotencyKey("replay-1")); err != nil {
			t.Fatal(err)
		}
	}

	wantLines(t, log, "POST /v0/kits/resolve", "GET /v0/secrets", "POST /v0/sandboxes", "GET /v0/sandboxes/sbx1", "POST /v0/sandboxes", "GET /v0/sandboxes/sbx1")
	creates := createRequestsOf(log)
	if creates[0].body != creates[1].body || creates[0].header.Get("Idempotency-Key") != "replay-1" || creates[1].header.Get("Idempotency-Key") != "replay-1" ||
		!slices.Equal(credentialsOf(t, creates[0]), []sentCredential{{"github", "sec1"}}) {
		t.Fatalf("create requests = %+v", creates)
	}
}

func TestReplayFromAnUnboundSpecSendsTheDefaultsOfEachCall(t *testing.T) {
	first := serviceSecretJSON("sec1", "docker-sbx:github", "github", sandbox.SecretTypeToken)
	second := serviceSecretJSON("sec2", "docker-sbx:github", "github", sandbox.SecretTypeToken)
	var listed atomic.Pointer[string]
	listed.Store(&first)
	client, log := automaticBindingClient(t, automaticBindingFeaturesJSON, replayableAPI(&listed))
	spec := sandbox.NewSpec(sandbox.WithKit("docker.io/acme/agent:1"))

	if _, err := client.Sandboxes.Create(context.Background(), "", spec, sandbox.WithIdempotencyKey("replay-1")); err != nil {
		t.Fatal(err)
	}
	listed.Store(&second)
	if _, err := client.Sandboxes.Create(context.Background(), "", spec, sandbox.WithIdempotencyKey("replay-1")); err != nil {
		t.Fatal(err)
	}

	creates := createRequestsOf(log)
	if len(creates) != 2 || !slices.Equal(credentialsOf(t, creates[0]), []sentCredential{{"github", "sec1"}}) || !slices.Equal(credentialsOf(t, creates[1]), []sentCredential{{"github", "sec2"}}) {
		t.Fatalf("create requests = %+v", creates)
	}
}

func TestCreateFromASpecBoundWithoutADefaultPreviewsNothing(t *testing.T) {
	none := ""
	var listed atomic.Pointer[string]
	listed.Store(&none)
	client, log := automaticBindingClient(t, automaticBindingFeaturesJSON, replayableAPI(&listed))

	spec, err := client.Sandboxes.BindDefaultSecrets(context.Background(), sandbox.NewSpec(sandbox.WithKit("docker.io/acme/agent:1")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sandboxes.Create(context.Background(), "", spec); err != nil {
		t.Fatal(err)
	}

	wantLines(t, log, "POST /v0/kits/resolve", "GET /v0/secrets", "POST /v0/sandboxes", "GET /v0/sandboxes/sbx1")
	wantNoBindings(t, log)
}

func TestBindDefaultSecretsReturnsASpecThatBindsOrOptsOutUnchanged(t *testing.T) {
	for name, tc := range map[string]struct {
		spec sandbox.SandboxSpec
		want []sentCredential
	}{
		"stored secret": {sandbox.NewSpec(sandbox.WithCredential("github", "sec9")), []sentCredential{{"github", "sec9"}}},
		"opt-out":       {sandbox.NewSpec(sandbox.WithoutAutomaticBinding()), nil},
	} {
		t.Run(name, func(t *testing.T) {
			first := serviceSecretJSON("sec1", "docker-sbx:github", "github", sandbox.SecretTypeToken)
			var listed atomic.Pointer[string]
			listed.Store(&first)
			client, log := automaticBindingClient(t, automaticBindingFeaturesJSON, replayableAPI(&listed))

			spec, err := client.Sandboxes.BindDefaultSecrets(context.Background(), tc.spec)
			if err != nil || len(log.all()) != 0 {
				t.Fatalf("error = %v, requests = %v", err, log.lines())
			}
			if _, err := client.Sandboxes.Create(context.Background(), "", spec); err != nil {
				t.Fatal(err)
			}

			wantLines(t, log, "POST /v0/sandboxes", "GET /v0/sandboxes/sbx1")
			if got := credentialsOf(t, createRequest(t, log)); !slices.Equal(got, tc.want) {
				t.Fatalf("credentials = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSpecBoundWhileTheListIsUnservedStaysFinalWhenTheDeploymentStartsServingIt(t *testing.T) {
	var serving atomic.Bool
	api, log := newSandboxAPIWithFeaturesHandler(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if serving.Load() {
			_, _ = w.Write([]byte(strings.Replace(automaticBindingFeaturesJSON, `"etag":"rev-1"`, `"etag":"rev-2"`, 1)))
			return
		}
		_, _ = w.Write([]byte(sliceFeaturesJSON))
	}, automaticBindingAPI(compositionDeclaring(credentialCapabilityJSON("github", false, "token")),
		serviceSecretJSON("sec1", "docker-sbx:github", "github", sandbox.SecretTypeToken)))
	client := newClient(t, api, withToken("t"), sandbox.WithPollInterval(0), sandbox.WithFeaturesMaxAge(0))
	ctx := context.Background()

	spec, err := client.Sandboxes.BindDefaultSecrets(ctx, sandbox.NewSpec(sandbox.WithKit("docker.io/acme/agent:1")))
	if err != nil || len(log.all()) != 0 {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
	serving.Store(true)
	for range 2 {
		if _, err := client.Sandboxes.Create(ctx, "", spec, sandbox.WithIdempotencyKey("replay-1")); err != nil {
			t.Fatal(err)
		}
	}

	wantLines(t, log, "POST /v0/sandboxes", "GET /v0/sandboxes/sbx1", "POST /v0/sandboxes", "GET /v0/sandboxes/sbx1")
	if creates := createRequestsOf(log); creates[0].body != creates[1].body {
		t.Fatalf("create bodies differ: %s, %s", creates[0].body, creates[1].body)
	}
	wantNoBindings(t, log)

	if _, err := client.Sandboxes.Create(ctx, "", sandbox.NewSpec(sandbox.WithKit("docker.io/acme/agent:1"))); err != nil {
		t.Fatal(err)
	}
	if got := credentialsOf(t, createRequestsOf(log)[2]); !slices.Equal(got, []sentCredential{{"github", "sec1"}}) {
		t.Fatalf("control create credentials = %v", got)
	}
}
