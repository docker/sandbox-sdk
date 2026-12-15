package sandbox_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sandbox "github.com/docker/sandbox-sdk/go"
)

const inlineTokenValue = "Zq7vX2pL9wK4mN8r"

var inlineSecretFeaturesJSON = strings.Replace(sliceFeaturesJSON, `"on_timeout","policy_ids"]}`, `"on_timeout","policy_ids","bindings.credentials.secret"],"secret_types":["token"]}`, 1)

var storageFeaturesJSON = strings.Replace(sliceFeaturesJSON, `"on_timeout","policy_ids"]}`, `"on_timeout","policy_ids","storage.host_path"]}`, 1)

func storageClient(t *testing.T, features string) (*sandbox.Client, *requestLog) {
	t.Helper()
	api, log := newSandboxAPIWithFeatures(t, features, createdAs201)
	return newClient(t, api, withToken("t"), sandbox.WithClientPollInterval(0)), log
}

func inlineSecretClient(t *testing.T, features string, handler http.HandlerFunc) (*sandbox.Client, *requestLog) {
	t.Helper()
	api, log := newSandboxAPIWithFeatures(t, features, handler)
	return newClient(t, api, withToken("t"), sandbox.WithClientPollInterval(0)), log
}

// showsToken reports whether shown holds six consecutive characters of token, or token in hexadecimal.
func showsToken(shown, token string) bool {
	if strings.Contains(strings.ToLower(shown), hex.EncodeToString([]byte(token))) {
		return true
	}
	for i := 0; i+6 <= len(token); i++ {
		if strings.Contains(shown, token[i:i+6]) {
			return true
		}
	}
	return false
}

func sentToken(t *testing.T, body string) string {
	t.Helper()
	var sent struct {
		Bindings struct {
			Credentials []struct {
				Secret struct {
					Token struct {
						Value string `json:"value"`
					} `json:"token"`
				} `json:"secret"`
			} `json:"credentials"`
		} `json:"bindings"`
	}
	if err := json.Unmarshal([]byte(body), &sent); err != nil || len(sent.Bindings.Credentials) == 0 {
		t.Fatalf("body %q: %v", body, err)
	}
	return sent.Bindings.Credentials[0].Secret.Token.Value
}

func errorChain(err error) []error {
	chain := []error{err}
	switch wrapper := err.(type) { //nolint:errorlint // errorChain walks the wrap chain itself
	case interface{ Unwrap() error }:
		if cause := wrapper.Unwrap(); cause != nil {
			chain = append(chain, errorChain(cause)...)
		}
	case interface{ Unwrap() []error }:
		for _, cause := range wrapper.Unwrap() {
			chain = append(chain, errorChain(cause)...)
		}
	}
	return chain
}

func errorForms(err error) []string {
	var forms []string
	for _, e := range errorChain(err) {
		forms = append(forms, e.Error(), fmt.Sprintf("%v", e), fmt.Sprintf("%+v", e), fmt.Sprintf("%#v", e))
	}
	var apiErr *sandbox.Error
	if errors.As(err, &apiErr) {
		forms = append(forms, apiErr.Message, apiErr.Info, fmt.Sprintf("%#v", apiErr.Details))
	}
	return forms
}

func closedMidAnswer(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = conn.Write([]byte("HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"id\":"))
		_ = conn.Close()
	}
}

func TestCreateSendsAnInlineTokenAsANewSecret(t *testing.T) {
	client, log := inlineSecretClient(t, inlineSecretFeaturesJSON, createdAs201)

	if _, err := client.Sandboxes.Create(context.Background(), sandbox.WithSpecInlineSecret("mistral", sandbox.InlineToken(inlineTokenValue))); err != nil {
		t.Fatal(err)
	}

	want := decodeBody(t, `{"bindings":{"credentials":[{"service":"mistral","secret":{"token":{"value":"Zq7vX2pL9wK4mN8r"}}}]}}`)
	if !slices.Equal(log.lines(), []string{"POST /v0/sandboxes", "GET /v0/sandboxes/sbx1"}) {
		t.Fatalf("requests = %v", log.lines())
	}
	if got := decodeBody(t, log.all()[0].body); !reflect.DeepEqual(got, want) {
		t.Fatalf("body = %v, want %v", got, want)
	}
}

func TestCreateSendsStoredAndInlineSecretBindingsInTheOrderGiven(t *testing.T) {
	client, log := inlineSecretClient(t, inlineSecretFeaturesJSON, createdAs201)

	_, err := client.Sandboxes.Create(context.Background(),
		sandbox.WithSpecInlineSecret("anthropic", sandbox.InlineToken("tok-a")),
		sandbox.WithSpecCredential("github", "sec1"),
		sandbox.WithSpecInlineSecret("mistral", sandbox.InlineToken("tok-m")))
	if err != nil {
		t.Fatal(err)
	}

	want := decodeBody(t, `{"bindings":{"credentials":[{"service":"anthropic","secret":{"token":{"value":"tok-a"}}},`+
		`{"service":"github","secret_id":"sec1"},{"service":"mistral","secret":{"token":{"value":"tok-m"}}}]}}`)
	if got := decodeBody(t, log.all()[0].body); !reflect.DeepEqual(got, want) {
		t.Fatalf("body = %v, want %v", got, want)
	}
}

func TestUnlistedInlineSecretInputFailsBeforeTheRequest(t *testing.T) {
	client, log := inlineSecretClient(t, sliceFeaturesJSON, createdAs201)

	_, err := client.Sandboxes.Create(context.Background(), sandbox.WithSpecInlineSecret("mistral", sandbox.InlineToken(inlineTokenValue)))

	if !errors.Is(err, sandbox.ErrNotSupported) || showsToken(err.Error(), inlineTokenValue) || len(log.all()) != 0 {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestUnlistedInlineSecretTypeFailsBeforeTheRequest(t *testing.T) {
	features := strings.Replace(inlineSecretFeaturesJSON, `"secret_types":["token"]`, `"secret_types":["custom"]`, 1)
	client, log := inlineSecretClient(t, features, createdAs201)

	_, err := client.Sandboxes.Create(context.Background(), sandbox.WithSpecInlineSecret("mistral", sandbox.InlineToken(inlineTokenValue)))

	if !errors.Is(err, sandbox.ErrNotSupported) || showsToken(err.Error(), inlineTokenValue) || len(log.all()) != 0 {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestAbsentSecretTypesRefuseAnInlineSecretBeforeTheRequest(t *testing.T) {
	features := strings.Replace(sliceFeaturesJSON, `"on_timeout","policy_ids"]}`, `"on_timeout","policy_ids","bindings.credentials.secret"]}`, 1)
	client, log := inlineSecretClient(t, features, createdAs201)

	_, err := client.Sandboxes.Create(context.Background(), sandbox.WithSpecInlineSecret("mistral", sandbox.InlineToken(inlineTokenValue)))

	if !errors.Is(err, sandbox.ErrNotSupported) || showsToken(err.Error(), inlineTokenValue) || len(log.all()) != 0 {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestStoredSecretBindingIsSentWithoutInlineSecretFeatures(t *testing.T) {
	client, log := inlineSecretClient(t, sliceFeaturesJSON, createdAs201)

	if _, err := client.Sandboxes.Create(context.Background(), sandbox.WithSpecCredential("github", "sec1")); err != nil {
		t.Fatal(err)
	}

	want := decodeBody(t, `{"bindings":{"credentials":[{"service":"github","secret_id":"sec1"}]}}`)
	if !slices.Equal(log.lines(), []string{"POST /v0/sandboxes", "GET /v0/sandboxes/sbx1"}) {
		t.Fatalf("requests = %v", log.lines())
	}
	if got := decodeBody(t, log.all()[0].body); !reflect.DeepEqual(got, want) {
		t.Fatalf("body = %v, want %v", got, want)
	}
}

func TestZeroInlineSecretIsRefusedBeforeTheRequest(t *testing.T) {
	client, log := inlineSecretClient(t, inlineSecretFeaturesJSON, createdAs201)

	_, err := client.Sandboxes.Create(context.Background(), sandbox.WithSpecInlineSecret("mistral", sandbox.InlineSecret{}))

	if err == nil || !strings.Contains(err.Error(), "InlineToken") || len(log.all()) != 0 {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestKitsResolveSendsNoInlineSecret(t *testing.T) {
	client, log := inlineSecretClient(t, inlineSecretFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"kits":[],"capabilities":[],"warnings":[],"commands":{"entrypoint":["/entry"]},"_info":"A composition."}`)
	})
	spec := sandbox.NewSpec(sandbox.WithSpecKit("docker.io/acme/agent:1"), sandbox.WithSpecInlineSecret("mistral", sandbox.InlineToken(inlineTokenValue)))

	if _, err := client.Kits.Resolve(context.Background(), spec); err != nil {
		t.Fatal(err)
	}

	want := decodeBody(t, `{"kits":[{"ref":"docker.io/acme/agent:1"}]}`)
	if got := decodeBody(t, log.all()[0].body); !reflect.DeepEqual(got, want) {
		t.Fatalf("body = %v, want %v", got, want)
	}
}

func TestInlineSecretFormatsAsARedaction(t *testing.T) {
	secret := sandbox.InlineToken(inlineTokenValue)

	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(verb, secret); got != "[REDACTED]" {
			t.Errorf("%s = %q, want [REDACTED]", verb, got)
		}
	}
}

func TestInlineSecretLogsAsARedaction(t *testing.T) {
	var logged bytes.Buffer
	slog.New(slog.NewTextHandler(&logged, nil)).Info("bind", "secret", sandbox.InlineToken(inlineTokenValue))
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("bind", "secret", sandbox.InlineToken(inlineTokenValue))

	if out := logged.String(); strings.Contains(out, inlineTokenValue) || !containsAll(out, "secret=[REDACTED]", `"secret":"[REDACTED]"`) {
		t.Fatalf("log = %q", out)
	}
}

func TestInlineSecretMarshalsAsARedaction(t *testing.T) {
	encoded, err := json.Marshal(map[string]any{"secret": sandbox.InlineToken(inlineTokenValue)})
	if err != nil {
		t.Fatal(err)
	}

	if string(encoded) != `{"secret":"[REDACTED]"}` {
		t.Fatalf("JSON = %s", encoded)
	}
}

func TestSpecWithAnInlineSecretDoesNotShowTheToken(t *testing.T) {
	spec := sandbox.NewSpec(sandbox.WithSpecKit("docker.io/acme/agent:1"), sandbox.WithSpecInlineSecret("mistral", sandbox.InlineToken(inlineTokenValue)))
	encoded, err := json.Marshal(map[string]any{"spec": spec})
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	slog.New(slog.NewTextHandler(&logged, nil)).Info("create", "spec", spec)
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("create", "spec", spec)

	for _, shown := range []string{fmt.Sprintf("%v", spec), fmt.Sprintf("%+v", spec), fmt.Sprintf("%#v", spec), string(encoded), logged.String()} {
		if strings.Contains(shown, inlineTokenValue) {
			t.Errorf("%q shows the token", shown)
		}
	}
}

func TestNoFormOfAnInlineSecretShowsTheToken(t *testing.T) {
	secret := sandbox.InlineToken(inlineTokenValue)
	spec := sandbox.NewSpec(sandbox.WithSpecInlineSecret("mistral", secret))
	forms := []struct {
		format string
		value  any
	}{
		{"%q", secret}, {"%x", secret},
		{"%v", &secret}, {"%+v", &secret}, {"%#v", &secret}, {"%s", &secret}, {"%q", &secret}, {"%x", &secret},
		{"%s", spec}, {"%q", spec}, {"%x", spec},
	}

	for _, form := range forms {
		if shown := fmt.Sprintf(form.format, form.value); showsToken(shown, inlineTokenValue) {
			t.Errorf("%s of %T = %q shows the token", form.format, form.value, shown)
		}
	}
}

func TestCreateErrorDoesNotShowTheToken(t *testing.T) {
	answers := []struct {
		name   string
		answer http.HandlerFunc
	}{
		{"API error", serveError(http.StatusBadRequest, "req-1", errorEnvelope("invalid_argument", "BINDING_REJECTED"))},
		{"connection closed mid-answer", closedMidAnswer(t)},
	}

	for _, a := range answers {
		api, log := newSandboxAPIWithFeatures(t, inlineSecretFeaturesJSON, a.answer)
		client := newClient(t, api, withToken("t"), sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 1, Delay: time.Millisecond, MaxDelay: time.Second}))

		_, err := client.Sandboxes.Create(context.Background(), sandbox.WithSpecInlineSecret("mistral", sandbox.InlineToken(inlineTokenValue)))

		if err == nil {
			t.Errorf("%s: create succeeded, want an error", a.name)
			continue
		}
		token := sentToken(t, log.all()[0].body)
		if token != inlineTokenValue {
			t.Errorf("%s: sent token %q, want %q", a.name, token, inlineTokenValue)
		}
		for _, shown := range errorForms(err) {
			if showsToken(shown, token) {
				t.Errorf("%s: %q shows the token", a.name, shown)
			}
		}
	}
}

func createWithAnInlineToken(ctx context.Context, client *sandbox.Client) error {
	_, err := client.Sandboxes.Create(ctx, sandbox.WithSpecInlineSecret("mistral", sandbox.InlineToken(dummyEscapable)))
	return err
}

func TestCreateRedactsAnInlineTokenEchoedInTheError(t *testing.T) {
	client, log := inlineSecretClient(t, inlineSecretFeaturesJSON, echoingAnswer(t, http.StatusBadRequest, "invalid_argument", "BINDING_REJECTED", dummyEscapable))

	err := createWithAnInlineToken(context.Background(), client)

	assertRedacted(t, err, dummyEscapable)
	var apiErr *sandbox.Error
	_ = errors.As(err, &apiErr)
	sent := log.all()[0].header.Get("Idempotency-Key")
	if !errors.Is(err, sandbox.ErrInvalidArgument) || apiErr.StatusCode != http.StatusBadRequest || apiErr.Code != sandbox.ErrorCodeInvalidArgument ||
		apiErr.Details.Reason != "BINDING_REJECTED" || sent == "" || apiErr.IdempotencyKey != sent {
		t.Fatalf("err = %+v, sent key %q", apiErr, sent)
	}
}

func TestCreateRedactsTheLongerInlineTokenWhenTheShorterIsItsPrefix(t *testing.T) {
	for _, tokens := range [][]string{{"abc", "abcdef"}, {"abcdef", "abc"}} {
		client, _ := inlineSecretClient(t, inlineSecretFeaturesJSON, echoingAnswer(t, http.StatusBadRequest, "invalid_argument", "BINDING_REJECTED", "abcdef"))

		_, err := client.Sandboxes.Create(context.Background(),
			sandbox.WithSpecInlineSecret("anthropic", sandbox.InlineToken(tokens[0])),
			sandbox.WithSpecInlineSecret("mistral", sandbox.InlineToken(tokens[1])))

		var apiErr *sandbox.Error
		if !errors.As(err, &apiErr) {
			t.Fatalf("%v: err = %v, want an *Error", tokens, err)
		}
		if apiErr.Message != "refused value [REDACTED]" || apiErr.Info != "saw [REDACTED]" ||
			apiErr.Details.Field != "token [REDACTED]" || apiErr.RequestID != "req-[REDACTED]" {
			t.Errorf("%v: message %q, info %q, field %q, request id %q", tokens, apiErr.Message, apiErr.Info, apiErr.Details.Field, apiErr.RequestID)
		}
	}
}

func TestBeginCreateRedactsAnInlineTokenEchoedInTheError(t *testing.T) {
	client, _ := inlineSecretClient(t, inlineSecretFeaturesJSON, echoingAnswer(t, http.StatusBadRequest, "invalid_argument", "BINDING_REJECTED", dummyEscapable))

	_, err := client.Sandboxes.BeginCreate(context.Background(), sandbox.WithSpecInlineSecret("mistral", sandbox.InlineToken(dummyEscapable)))

	assertRedacted(t, err, dummyEscapable)
	if !errors.Is(err, sandbox.ErrInvalidArgument) {
		t.Fatalf("err = %v", err)
	}
}

func TestCreateWithAnInlineTokenReturnsAnErrorThatEchoesNothingUnchanged(t *testing.T) {
	client, _ := inlineSecretClient(t, inlineSecretFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusBadRequest, `{"error":{"code":"invalid_argument","message":"refused","details":{"reason":"BINDING_REJECTED"}},"_info":"Look."}`)
	})

	err := createWithAnInlineToken(context.Background(), client)

	var apiErr *sandbox.Error
	if !errors.As(err, &apiErr) || apiErr.Message != "refused" || apiErr.Info != "Look." || apiErr.Details.Reason != "BINDING_REJECTED" {
		t.Fatalf("err = %v", err)
	}
}

func TestCreateWithoutInlineSecretsReturnsTheServerTextUnchanged(t *testing.T) {
	client, _ := sandboxClient(t, echoingAnswer(t, http.StatusBadRequest, "invalid_argument", "BINDING_REJECTED", dummyEscapable))

	_, err := client.Sandboxes.Create(context.Background(), sandbox.WithSpecCredential("mistral", "sec1"))

	var apiErr *sandbox.Error
	if !errors.As(err, &apiErr) || apiErr.Message != "refused value "+dummyEscapable || apiErr.Info != "saw "+dummyEscapable ||
		apiErr.RequestID != "req-"+dummyEscapable || apiErr.Details.Field != "token "+jsonEscaped(t, dummyEscapable) {
		t.Fatalf("err = %+v", apiErr)
	}
}

func TestCreateRedactsAnInlineTokenEchoWhenTheContextEndsWhileWaitingToRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	echo := echoingAnswer(t, http.StatusServiceUnavailable, "unavailable", "", dummyEscapable)
	api, log := newSandboxAPIWithFeatures(t, inlineSecretFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		echo(w, r)
	})
	client := newClient(t, api, withToken("t"),
		sandbox.WithCloudHTTPClient(&http.Client{Transport: cancelOnWriteAnswer{base: api.Client().Transport, cancel: cancel}}),
		sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 4, Delay: time.Second, MaxDelay: 2 * time.Minute}))

	err := createWithAnInlineToken(ctx, client)

	var apiErr *sandbox.Error
	if !errors.Is(err, context.Canceled) || !errors.Is(err, sandbox.ErrUnavailable) || !errors.As(err, &apiErr) ||
		apiErr.StatusCode != http.StatusServiceUnavailable || apiErr.Code != sandbox.ErrorCodeUnavailable || len(log.all()) != 1 {
		t.Fatalf("error = %v, requests = %v, want the redacted 503 of one request wrapped with context.Canceled", err, log.lines())
	}
	if !strings.Contains(err.Error(), "while waiting to retry") {
		t.Fatalf("error = %v, want the error of a wait to retry that the context ended", err)
	}
	assertRedacted(t, err, dummyEscapable)
	for _, text := range []string{fmt.Sprintf("%v", err), fmt.Sprintf("%+v", err)} {
		for _, form := range []string{dummyEscapable, jsonEscaped(t, dummyEscapable)} {
			if strings.Contains(text, form) {
				t.Fatalf("%q still shows a submitted value", text)
			}
		}
	}
}

func TestCreateRedactsAnInlineTokenEchoedInTheReadAfterIt(t *testing.T) {
	for name, create := range map[string]http.HandlerFunc{"201": createdAs201, "202": acceptedCreate("succeeded")} {
		t.Run(name, func(t *testing.T) {
			echo := echoingAnswer(t, http.StatusBadRequest, "invalid_argument", "BINDING_REJECTED", dummyEscapable)
			client, _ := inlineSecretClient(t, inlineSecretFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Path == "/v0/sandboxes/sbx1" {
					echo(w, r)
					return
				}
				create(w, r)
			})

			err := createWithAnInlineToken(context.Background(), client)

			assertRedacted(t, err, dummyEscapable)
		})
	}
}

func TestCreateRedactsAnInlineTokenEchoedInAPollOfItsOperation(t *testing.T) {
	echo := echoingAnswer(t, http.StatusBadRequest, "invalid_argument", "BINDING_REJECTED", dummyEscapable)
	accepted := acceptedCreate("running")
	client, _ := inlineSecretClient(t, inlineSecretFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v0/operations/") {
			echo(w, r)
			return
		}
		accepted(w, r)
	})

	err := createWithAnInlineToken(context.Background(), client)

	assertRedacted(t, err, dummyEscapable)
}

func failedCreateEchoing(t *testing.T, value string) http.HandlerFunc {
	t.Helper()
	failure, err := json.Marshal(map[string]string{"reason": "BINDING_REJECTED", "message": "refused " + value + " " + jsonEscaped(t, value)})
	if err != nil {
		t.Fatal(err)
	}
	accepted := acceptedCreate("failed")
	return func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v0/operations/") {
			writeJSON(w, http.StatusOK, `{"id":"sandbox-create-sbx1","kind":"sandbox-create","resource":"/v0/sandboxes/sbx1","status":"failed","done":true,"superseded":false,`+
				`"failure":`+string(failure)+`,"_info":"An operation."}`)
			return
		}
		accepted(w, r)
	}
}

func assertFailureRedacted(t *testing.T, err error, value string) {
	t.Helper()
	var opErr *sandbox.OperationError
	if !errors.Is(err, sandbox.ErrOperationFailed) || !errors.As(err, &opErr) || opErr.State.Failure == nil || opErr.State.Failure.Reason != "BINDING_REJECTED" {
		t.Fatalf("err = %v, want an *OperationError with its reason", err)
	}
	for _, text := range []string{err.Error(), opErr.State.Failure.Message} {
		for _, form := range []string{value, jsonEscaped(t, value)} {
			if strings.Contains(text, form) {
				t.Fatalf("%q still shows a submitted value", text)
			}
		}
	}
	if want := "sandbox: operation sandbox-create-sbx1 (sandbox-create) failed: BINDING_REJECTED: refused [REDACTED] [REDACTED]"; err.Error() != want {
		t.Fatalf("error = %q, want %q", err.Error(), want)
	}
}

func TestCreateRedactsAnInlineTokenEchoedInTheFailureOfItsOperation(t *testing.T) {
	client, _ := inlineSecretClient(t, inlineSecretFeaturesJSON, failedCreateEchoing(t, dummyEscapable))

	err := createWithAnInlineToken(context.Background(), client)

	assertFailureRedacted(t, err, dummyEscapable)
}

func TestBeginCreateOperationStateRedactsAnInlineTokenEchoedInItsFailure(t *testing.T) {
	client, _ := inlineSecretClient(t, inlineSecretFeaturesJSON, failedCreateEchoing(t, dummyEscapable))
	op, err := client.Sandboxes.BeginCreate(context.Background(), sandbox.WithSpecInlineSecret("mistral", sandbox.InlineToken(dummyEscapable)))
	if err != nil {
		t.Fatal(err)
	}

	_, err = op.Wait(context.Background())

	assertFailureRedacted(t, err, dummyEscapable)
	if state := op.State(); state.Failure == nil || state.Failure.Message != "refused [REDACTED] [REDACTED]" {
		t.Fatalf("state = %+v", state)
	}
}

func TestARedactedErrorKeepsTheMethodAndPathOfItsCall(t *testing.T) {
	client, _ := inlineSecretClient(t, inlineSecretFeaturesJSON, echoingAnswer(t, http.StatusBadRequest, "invalid_argument", "BINDING_REJECTED", dummyEscapable))

	err := createWithAnInlineToken(context.Background(), client)

	assertRedacted(t, err, dummyEscapable)
	var apiErr *sandbox.Error
	if !errors.As(err, &apiErr) || apiErr.Method != http.MethodPost || apiErr.Path != "/v0/sandboxes" || !strings.HasPrefix(err.Error(), "sandbox: POST /v0/sandboxes: ") {
		t.Fatalf("err = %q (%#v), want the POST /v0/sandboxes it refused", err, apiErr)
	}
}

func TestCreateSendsAStorageMountAsAHostPathSource(t *testing.T) {
	client, log := storageClient(t, storageFeaturesJSON)

	_, err := client.Sandboxes.Create(context.Background(),
		sandbox.WithSpecStorageMount(sandbox.StorageMount{Role: sandbox.StorageRoleWorkspace, HostPath: "/work"}))
	if err != nil {
		t.Fatal(err)
	}

	want := decodeBody(t, `{"storage":[{"role":"workspace","source":{"type":"host_path","host_path":"/work"}}]}`)
	if !slices.Equal(log.lines(), []string{"POST /v0/sandboxes", "GET /v0/sandboxes/sbx1"}) {
		t.Fatalf("requests = %v", log.lines())
	}
	if got := decodeBody(t, log.all()[0].body); !reflect.DeepEqual(got, want) {
		t.Fatalf("body = %v, want %v", got, want)
	}
}

func TestCreateSendsStorageMountsInTheOrderGivenWithTheirReadOnlyFlag(t *testing.T) {
	client, log := storageClient(t, storageFeaturesJSON)

	_, err := client.Sandboxes.Create(context.Background(),
		sandbox.WithSpecStorageMount(sandbox.StorageMount{Role: sandbox.StorageRoleWorkspace, HostPath: "/work"}),
		sandbox.WithSpecStorageMount(sandbox.StorageMount{Role: sandbox.StorageRoleAttachment, HostPath: "/docs", ReadOnly: true}))
	if err != nil {
		t.Fatal(err)
	}

	want := decodeBody(t, `{"storage":[`+
		`{"role":"workspace","source":{"type":"host_path","host_path":"/work"}},`+
		`{"role":"attachment","source":{"type":"host_path","host_path":"/docs"},"read_only":true}]}`)
	if got := decodeBody(t, log.all()[0].body); !reflect.DeepEqual(got, want) {
		t.Fatalf("body = %v, want %v", got, want)
	}
}

func TestCreateSendsStorageMountsBesideAVolumeBinding(t *testing.T) {
	client, log := storageClient(t, storageFeaturesJSON)

	_, err := client.Sandboxes.Create(context.Background(),
		sandbox.WithSpecVolume("/data", "vol1"),
		sandbox.WithSpecStorageMount(sandbox.StorageMount{Role: sandbox.StorageRoleWorkspace, HostPath: "/work"}))
	if err != nil {
		t.Fatal(err)
	}

	want := decodeBody(t, `{"bindings":{"volumes":[{"path":"/data","volume_id":"vol1"}]},`+
		`"storage":[{"role":"workspace","source":{"type":"host_path","host_path":"/work"}}]}`)
	if got := decodeBody(t, log.all()[0].body); !reflect.DeepEqual(got, want) {
		t.Fatalf("body = %v, want %v", got, want)
	}
}

func TestUnlistedStorageHostPathInputFailsBeforeTheRequest(t *testing.T) {
	client, log := storageClient(t, sliceFeaturesJSON)

	_, err := client.Sandboxes.Create(context.Background(),
		sandbox.WithSpecStorageMount(sandbox.StorageMount{Role: sandbox.StorageRoleWorkspace, HostPath: "/work"}))

	if !errors.Is(err, sandbox.ErrNotSupported) || len(log.all()) != 0 {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestListedStorageHostPathInputLetsAStorageMountThrough(t *testing.T) {
	features := strings.Replace(sliceFeaturesJSON, `"inputs":["bindings.credentials","bindings.volumes","on_timeout","policy_ids"]`, `"inputs":["storage.host_path"]`, 1)
	client, log := storageClient(t, features)

	_, err := client.Sandboxes.Create(context.Background(),
		sandbox.WithSpecStorageMount(sandbox.StorageMount{Role: sandbox.StorageRoleWorkspace, HostPath: "/work"}))

	if err != nil || len(createBodies(t, log)) != 1 {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestConcurrentCreatesAddingAStorageMountToOneSpecSendTheirOwnMounts(t *testing.T) {
	client, log := storageClient(t, storageFeaturesJSON)
	mount := func(path string) sandbox.StorageMount {
		return sandbox.StorageMount{Role: sandbox.StorageRoleAttachment, HostPath: path}
	}
	spec := sandbox.NewSpec(
		sandbox.WithSpecStorageMount(sandbox.StorageMount{Role: sandbox.StorageRoleWorkspace, HostPath: "/work"}),
		sandbox.WithSpecStorageMount(mount("/a")),
		sandbox.WithSpecStorageMount(mount("/b")))
	paths := []string{"/x", "/y"}

	var wg sync.WaitGroup
	for _, path := range paths {
		wg.Go(func() {
			if _, err := client.Sandboxes.Create(context.Background(), spec, sandbox.WithSpecStorageMount(mount(path))); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()

	want := func(path string) map[string]any {
		return decodeBody(t, `{"storage":[`+
			`{"role":"workspace","source":{"type":"host_path","host_path":"/work"}},`+
			`{"role":"attachment","source":{"type":"host_path","host_path":"/a"}},`+
			`{"role":"attachment","source":{"type":"host_path","host_path":"/b"}},`+
			`{"role":"attachment","source":{"type":"host_path","host_path":"`+path+`"}}]}`)
	}
	bodies := createBodies(t, log)
	inOrder := len(bodies) == 2 && reflect.DeepEqual(bodies[0], want(paths[0])) && reflect.DeepEqual(bodies[1], want(paths[1]))
	swapped := len(bodies) == 2 && reflect.DeepEqual(bodies[0], want(paths[1])) && reflect.DeepEqual(bodies[1], want(paths[0]))
	if !inOrder && !swapped {
		t.Fatalf("bodies = %v", bodies)
	}
}
