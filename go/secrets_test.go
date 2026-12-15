package sandbox_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	sandbox "github.com/docker/sandbox-sdk/go"
)

const secretsFeaturesJSON = `{"etag":"rev-1","actions":{` +
	`"feature.get":{"served":true},` +
	`"secret.create":{"served":true,"replay":"optional","secret_types":["token","oauth_refresh","custom"],"oauth_service_types":["openai"]},` +
	`"secret.get":{"served":true},"secret.list":{"served":true},` +
	`"secret.replace":{"served":true,"replay":"optional","secret_types":["token","oauth_refresh","custom"],"oauth_service_types":["openai"]},` +
	`"secret.delete":{"served":true,"replay":"unsupported"}},"_info":"Features of this deployment."}`

const (
	dummyToken    = "test-token-value"
	dummyRefresh  = "test-refresh-value"
	dummyAccess   = "test-access-value"
	dummyID       = "test-id-value"
	dummyCustom   = "test-custom-value"
	dummyReplaced = "test-token-replaced"
)

func secretJSON(id, etag string) string {
	return fmt.Sprintf(`{"id":%q,"display_name":"gh","type":"token","service_type":"github","etag":%q,"created_at":"2026-12-01T10:00:00Z","updated_at":"2026-12-02T10:00:00Z","_info":"A secret."}`, id, etag)
}

func secretsClient(t *testing.T, features string, handler http.HandlerFunc, opts ...sandbox.CloudOption) (*sandbox.Client, *requestLog) {
	t.Helper()
	api, log := newSandboxAPIWithFeatures(t, features, handler)
	return newClient(t, api, withToken("t"), opts...), log
}

func serveSecret(etag string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		status := http.StatusOK
		if r.Method == http.MethodPost {
			status = http.StatusCreated
		}
		writeJSON(w, status, secretJSON("sec1", etag))
	}
}

func TestSecretsCreateSendsTheTokenMaterialWithAnIdempotencyKey(t *testing.T) {
	client, log := secretsClient(t, secretsFeaturesJSON, serveSecret("e1"))
	secret, err := client.Secrets.Create(context.Background(), "gh", sandbox.TokenMaterial("github", dummyToken))
	if err != nil {
		t.Fatal(err)
	}
	got := log.all()[0]
	if got.method != http.MethodPost || got.path != "/v0/secrets" || got.header.Get("Idempotency-Key") == "" || got.header.Get("If-Match") != "" {
		t.Fatalf("request = %+v", got)
	}
	want := map[string]any{"display_name": "gh", "service_type": "github", "token": map[string]any{"value": dummyToken}}
	if body := decodeBody(t, got.body); !reflect.DeepEqual(body, want) {
		t.Fatalf("body keys = %v, want %v", slices.Collect(mapKeys(body)), slices.Collect(mapKeys(want)))
	}
	if secret.ID() != "sec1" || secret.Info().ETag != "e1" || secret.Info().Type != sandbox.SecretTypeToken || secret.String() != `sec1 "gh" (token)` {
		t.Fatalf("secret = %v, info = %+v", secret, secret.Info())
	}
}

func mapKeys(m map[string]any) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func TestSecretsCreateSendsOAuthMaterial(t *testing.T) {
	client, log := secretsClient(t, secretsFeaturesJSON, serveSecret("e1"))
	expires := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	_, err := client.Secrets.Create(context.Background(), "oa", sandbox.OAuthMaterial("openai", dummyRefresh,
		sandbox.WithOAuthInitialAccessToken(dummyAccess, expires), sandbox.WithOAuthIDToken(dummyID), sandbox.WithOAuthScopes("read"),
		sandbox.WithOAuthProviderAccountID("acct-1"), sandbox.WithOAuthClientID("client-1"),
	))
	if err != nil {
		t.Fatal(err)
	}
	body := decodeBody(t, log.all()[0].body)
	oauth, _ := body["oauth"].(map[string]any)
	want := map[string]any{
		"refresh_token": dummyRefresh, "initial_access_token": dummyAccess, "expires_at": "2026-12-03T10:00:00Z", "id_token": dummyID,
		"scopes": []any{"read"}, "provider_account_id": "acct-1", "client_id": "client-1",
	}
	if body["service_type"] != "openai" || body["token"] != nil || body["custom"] != nil || !reflect.DeepEqual(oauth, want) {
		t.Fatalf("oauth body keys = %v, want %v", slices.Collect(mapKeys(oauth)), slices.Collect(mapKeys(want)))
	}
}

func TestOAuthMaterialWithoutOptionsSendsOnlyTheRefreshToken(t *testing.T) {
	client, log := secretsClient(t, secretsFeaturesJSON, serveSecret("e1"))
	if _, err := client.Secrets.Create(context.Background(), "oa", sandbox.OAuthMaterial("openai", dummyRefresh)); err != nil {
		t.Fatal(err)
	}
	oauth, _ := decodeBody(t, log.all()[0].body)["oauth"].(map[string]any)
	if !reflect.DeepEqual(oauth, map[string]any{"refresh_token": dummyRefresh}) {
		t.Fatalf("oauth body keys = %v, want only refresh_token", slices.Collect(mapKeys(oauth)))
	}
}

func TestSecretsCreateSendsCustomMaterialWithoutAServiceType(t *testing.T) {
	client, log := secretsClient(t, secretsFeaturesJSON, serveSecret("e1"))
	_, err := client.Secrets.Create(context.Background(), "cu", sandbox.CustomMaterial(dummyCustom, sandbox.SecretInjection{
		Hosts: []string{"api.example.com"}, Header: "Authorization", Format: "Bearer %s",
	}))
	if err != nil {
		t.Fatal(err)
	}
	body := decodeBody(t, log.all()[0].body)
	custom, _ := body["custom"].(map[string]any)
	injection, _ := custom["injection"].(map[string]any)
	if _, has := body["service_type"]; has || custom["value"] != dummyCustom || injection["header"] != "Authorization" ||
		injection["format"] != "Bearer %s" || !reflect.DeepEqual(injection["hosts"], []any{"api.example.com"}) || injection["env_var"] != nil {
		t.Fatalf("custom body = %v", body)
	}
}

func TestSecretsCreateRefusesTheZeroMaterialBeforeAnyRequest(t *testing.T) {
	client, log := secretsClient(t, secretsFeaturesJSON, serveSecret("e1"))
	_, err := client.Secrets.Create(context.Background(), "gh", sandbox.SecretMaterial{})
	if err == nil || !strings.Contains(err.Error(), "zero value") || len(log.all()) != 0 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestSecretsCreateRefusesASecretTypeTheDeploymentDoesNotList(t *testing.T) {
	features := strings.Replace(secretsFeaturesJSON, `"secret.create":{"served":true,"replay":"optional","secret_types":["token","oauth_refresh","custom"]`, `"secret.create":{"served":true,"replay":"optional","secret_types":["token"]`, 1)
	client, log := secretsClient(t, features, serveSecret("e1"))
	_, err := client.Secrets.Create(context.Background(), "cu", sandbox.CustomMaterial(dummyCustom, sandbox.SecretInjection{Hosts: []string{"h"}, Header: "X"}))
	if !errors.Is(err, sandbox.ErrNotSupported) || len(log.all()) != 0 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestSecretsCreateRefusesAnOAuthServiceTypeTheDeploymentDoesNotList(t *testing.T) {
	client, log := secretsClient(t, secretsFeaturesJSON, serveSecret("e1"))
	_, err := client.Secrets.Create(context.Background(), "oa", sandbox.OAuthMaterial("anthropic", dummyRefresh))
	if !errors.Is(err, sandbox.ErrNotSupported) || len(log.all()) != 0 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestSecretsCreateAcceptsEveryTypeWhenTheDeploymentListsNone(t *testing.T) {
	features := strings.NewReplacer(
		`,"secret_types":["token","oauth_refresh","custom"],"oauth_service_types":["openai"]`, ``,
	).Replace(secretsFeaturesJSON)
	client, log := secretsClient(t, features, serveSecret("e1"))
	_, err := client.Secrets.Create(context.Background(), "oa", sandbox.OAuthMaterial("anthropic", dummyRefresh))
	if err != nil || len(log.all()) != 1 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

const replayUnsupportedFeaturesJSON = `{"etag":"rev-1","actions":{"feature.get":{"served":true},` +
	`"secret.create":{"served":true,"replay":"unsupported"},"secret.replace":{"served":true,"replay":"unsupported"}},"_info":"Features."}`

func TestSecretsCreateSendsNoIdempotencyKeyWhereReplayIsUnsupported(t *testing.T) {
	client, log := secretsClient(t, replayUnsupportedFeaturesJSON, serveSecret("e1"))
	secret, err := client.Secrets.Create(context.Background(), "gh", sandbox.TokenMaterial("github", dummyToken))
	if err != nil {
		t.Fatal(err)
	}
	if got := log.all()[0].header.Get("Idempotency-Key"); got != "" {
		t.Fatalf("Idempotency-Key = %q", got)
	}
	if err := secret.Replace(context.Background(), sandbox.TokenMaterial("github", dummyReplaced)); err != nil {
		t.Fatal(err)
	}
	if got := log.all()[1].header.Get("Idempotency-Key"); got != "" {
		t.Fatalf("Idempotency-Key of replace = %q", got)
	}
}

func TestSecretsCreateRefusesAGivenIdempotencyKeyWhereReplayIsUnsupported(t *testing.T) {
	client, log := secretsClient(t, replayUnsupportedFeaturesJSON, serveSecret("e1"))
	_, err := client.Secrets.Create(context.Background(), "gh", sandbox.TokenMaterial("github", dummyToken), sandbox.WithIdempotencyKey("my-key"))
	if !errors.Is(err, sandbox.ErrNotSupported) || len(log.all()) != 0 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestSecretReplaceRefusesAGivenIdempotencyKeyWhereReplayIsUnsupported(t *testing.T) {
	client, log := secretsClient(t, replayUnsupportedFeaturesJSON, serveSecret("e1"))
	secret, err := client.Secrets.Create(context.Background(), "gh", sandbox.TokenMaterial("github", dummyToken))
	if err != nil {
		t.Fatal(err)
	}
	err = secret.Replace(context.Background(), sandbox.TokenMaterial("github", dummyReplaced), sandbox.WithIdempotencyKey("my-key"))
	if !errors.Is(err, sandbox.ErrNotSupported) || len(log.all()) != 1 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestSecretReplaceRefusesASecretTypeTheDeploymentDoesNotList(t *testing.T) {
	features := strings.Replace(secretsFeaturesJSON, `"secret.replace":{"served":true,"replay":"optional","secret_types":["token","oauth_refresh","custom"]`, `"secret.replace":{"served":true,"replay":"optional","secret_types":["token"]`, 1)
	client, log := secretsClient(t, features, serveSecret("e1"))
	secret, err := client.Secrets.Create(context.Background(), "gh", sandbox.TokenMaterial("github", dummyToken))
	if err != nil {
		t.Fatal(err)
	}
	err = secret.Replace(context.Background(), sandbox.CustomMaterial(dummyCustom, sandbox.SecretInjection{Hosts: []string{"h"}, Header: "X"}))
	if !errors.Is(err, sandbox.ErrNotSupported) || len(log.all()) != 1 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

const fullSecretJSON = `{"id":"sec9","display_name":"cu","type":"custom","service_type":"mine","sandbox_id":"sbx1","scopes":["a","b"],` +
	`"oauth":{"token_endpoint":"https://auth.example.com/token","client_id":"c1","expires_at":"2026-12-03T10:00:00Z","provider_account_id":"acct"},` +
	`"injection":{"hosts":["api.example.com"],"header":"Authorization","format":"Bearer %s","env_var":"KEY","placeholder_template":"p-{{x}}"},` +
	`"placeholder":"ph","etag":"e9","created_at":"2026-12-01T10:00:00Z","updated_at":"2026-12-02T10:00:00Z","_info":"A secret."}`

func TestSecretsGetReadsEveryFieldIntoTheHandle(t *testing.T) {
	client, log := secretsClient(t, secretsFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, fullSecretJSON) })
	secret, err := client.Secrets.Get(context.Background(), "sec9")
	if err != nil {
		t.Fatal(err)
	}
	if got := log.all()[0]; got.method != http.MethodGet || got.path != "/v0/secrets/sec9" {
		t.Fatalf("request = %+v", got)
	}
	want := sandbox.SecretInfo{
		ID: "sec9", DisplayName: "cu", Type: sandbox.SecretTypeCustom, ServiceType: "mine", SandboxID: "sbx1",
		OAuth:       &sandbox.SecretOAuthConfig{TokenEndpoint: "https://auth.example.com/token", ClientID: "c1", ExpiresAt: time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC), ProviderAccountID: "acct"},
		Scopes:      []string{"a", "b"},
		Injection:   &sandbox.SecretInjection{Hosts: []string{"api.example.com"}, Header: "Authorization", Format: "Bearer %s", EnvVar: "KEY", PlaceholderTemplate: "p-{{x}}"},
		Placeholder: "ph", CreatedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), UpdatedAt: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC), ETag: "e9",
	}
	if got := secret.Info(); !reflect.DeepEqual(got, want) {
		t.Fatalf("info = %+v, want %+v", got, want)
	}
}

func TestSecretInfoSharesNothingWithTheHandle(t *testing.T) {
	client, _ := secretsClient(t, secretsFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, fullSecretJSON) })
	secret, err := client.Secrets.Get(context.Background(), "sec9")
	if err != nil {
		t.Fatal(err)
	}
	info := secret.Info()
	info.Scopes[0] = "changed"
	info.OAuth.ClientID = "changed"
	info.Injection.Hosts[0] = "changed"
	info.Injection.Header = "changed"
	again := secret.Info()
	if again.Scopes[0] != "a" || again.OAuth.ClientID != "c1" || again.Injection.Hosts[0] != "api.example.com" || again.Injection.Header != "Authorization" {
		t.Fatalf("handle changed through its copy: %+v", again)
	}
}

func TestSecretRefreshReplacesTheState(t *testing.T) {
	etag := "e1"
	client, _ := secretsClient(t, secretsFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, secretJSON("sec1", etag)) })
	secret, err := client.Secrets.Get(context.Background(), "sec1")
	if err != nil {
		t.Fatal(err)
	}
	etag = "e2"
	if err := secret.Refresh(context.Background()); err != nil || secret.Info().ETag != "e2" {
		t.Fatalf("err = %v, info = %+v", err, secret.Info())
	}
}

func TestSecretsListSendsFiltersOrderAndLimitAndFollowsTheCursor(t *testing.T) {
	client, log := secretsClient(t, secretsFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page_cursor") == "" {
			writeJSON(w, http.StatusOK, `{"secrets":[`+secretJSON("sec1", "e1")+`],"next_page_cursor":"c2","total_count":2,"_info":"Secrets."}`)
			return
		}
		writeJSON(w, http.StatusOK, `{"secrets":[`+secretJSON("sec2", "e2")+`],"total_count":2,"_info":"Secrets."}`)
	})
	opts := sandbox.ListSecretsOptions{DisplayName: "gh", SandboxID: "sbx1", OrderBy: sandbox.SecretOrderIDAsc, Limit: 1}
	var ids []string
	for secret, err := range client.Secrets.List(context.Background(), opts) {
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, secret.ID())
	}
	requests := log.all()
	if !slices.Equal(ids, []string{"sec1", "sec2"}) || len(requests) != 2 {
		t.Fatalf("ids = %v, requests = %v", ids, log.lines())
	}
	if q := requests[0].query; q != "filter=display_name%3Dgh%2Csandbox_id%3Dsbx1&limit=1&order_by=id+asc" {
		t.Fatalf("query = %q", q)
	}
	if q := requests[1].query; !strings.Contains(q, "page_cursor=c2") {
		t.Fatalf("second query = %q", q)
	}
	page, err := client.Secrets.ListPage(context.Background(), sandbox.ListSecretsOptions{}, "")
	if err != nil || page.NextPageCursor != "c2" || page.TotalCount != 2 || len(page.Items) != 1 {
		t.Fatalf("page = %+v, err = %v", page, err)
	}
}

func TestSecretsListRefusesAFilterValueWithAComma(t *testing.T) {
	client, log := secretsClient(t, secretsFeaturesJSON, serveSecret("e1"))
	_, err := client.Secrets.ListPage(context.Background(), sandbox.ListSecretsOptions{DisplayName: "a,b"}, "")
	if err == nil || !strings.Contains(err.Error(), "comma") || len(log.all()) != 0 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestSecretReplaceSendsTheMaterialWithoutIfMatchAndStoresTheAnswer(t *testing.T) {
	client, log := secretsClient(t, secretsFeaturesJSON, serveSecret("e2"))
	secret, err := client.Secrets.Get(context.Background(), "sec1")
	if err != nil {
		t.Fatal(err)
	}
	if err := secret.Replace(context.Background(), sandbox.TokenMaterial("github", dummyReplaced)); err != nil {
		t.Fatal(err)
	}
	got := log.all()[1]
	if got.method != http.MethodPut || got.path != "/v0/secrets/sec1" || got.header.Get("If-Match") != "" || got.header.Get("Idempotency-Key") == "" {
		t.Fatalf("request = %+v", got)
	}
	want := map[string]any{"service_type": "github", "token": map[string]any{"value": dummyReplaced}}
	if body := decodeBody(t, got.body); !reflect.DeepEqual(body, want) {
		t.Fatalf("body has keys %v, want %v", slices.Collect(mapKeys(body)), slices.Collect(mapKeys(want)))
	}
	if secret.Info().ETag != "e2" {
		t.Fatalf("ETag = %q", secret.Info().ETag)
	}
}

func TestSecretReplaceAndDeleteSendIfMatchUnderConcurrencyChecks(t *testing.T) {
	client, log := secretsClient(t, secretsFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, secretJSON("sec1", "e1"))
		case http.MethodPut:
			writeJSON(w, http.StatusOK, secretJSON("sec1", "e2"))
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}, sandbox.WithClientConcurrencyChecks())
	secret, err := client.Secrets.Get(context.Background(), "sec1")
	if err != nil {
		t.Fatal(err)
	}
	if err := secret.Replace(context.Background(), sandbox.TokenMaterial("github", dummyReplaced)); err != nil {
		t.Fatal(err)
	}
	if err := secret.Delete(context.Background()); err != nil {
		t.Fatal(err)
	}
	requests := log.all()
	if got := requests[1].header.Get("If-Match"); got != `"e1"` {
		t.Fatalf("If-Match of replace = %q, want the ETag of the read", got)
	}
	if del := requests[2]; del.method != http.MethodDelete || del.header.Get("If-Match") != `"e2"` || del.header.Get("Idempotency-Key") != "" {
		t.Fatalf("delete = %+v, want If-Match of the ETag of the replace's answer", del)
	}
}

func TestSecretReplaceUnderConcurrencyChecksRefusesAHandleWithoutAnETag(t *testing.T) {
	client, log := secretsClient(t, secretsFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"id":"sec1","display_name":"gh","type":"token","etag":"","created_at":"2026-12-01T10:00:00Z","updated_at":"2026-12-01T10:00:00Z","_info":"A secret."}`)
	}, sandbox.WithClientConcurrencyChecks())
	secret, err := client.Secrets.Get(context.Background(), "sec1")
	if err != nil {
		t.Fatal(err)
	}
	err = secret.Replace(context.Background(), sandbox.TokenMaterial("github", dummyReplaced))
	if err == nil || !strings.Contains(err.Error(), "no ETag") || len(log.all()) != 1 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestSecretReplaceWithAStaleETagMatchesErrFailedPrecondition(t *testing.T) {
	client, _ := secretsClient(t, secretsFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, secretJSON("sec1", "e1"))
			return
		}
		writeJSON(w, http.StatusPreconditionFailed, errorEnvelope("failed_precondition", ""))
	}, sandbox.WithClientConcurrencyChecks())
	secret, err := client.Secrets.Get(context.Background(), "sec1")
	if err != nil {
		t.Fatal(err)
	}
	err = secret.Replace(context.Background(), sandbox.TokenMaterial("github", dummyReplaced))
	if !errors.Is(err, sandbox.ErrFailedPrecondition) {
		t.Fatalf("err = %v", err)
	}
	if secret.Info().ETag != "e1" {
		t.Fatalf("ETag = %q after a refused replace", secret.Info().ETag)
	}
}

func TestSecretDeleteSendsNoIdempotencyKeyAndTreatsAGoneSecretAsDeleted(t *testing.T) {
	client, log := secretsClient(t, secretsFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, secretJSON("sec1", "e1"))
			return
		}
		writeJSON(w, http.StatusNotFound, errorEnvelope("not_found", ""))
	})
	secret, err := client.Secrets.Get(context.Background(), "sec1")
	if err != nil {
		t.Fatal(err)
	}
	if err := secret.Delete(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := log.all()[1]; got.method != http.MethodDelete || got.header.Get("Idempotency-Key") != "" || got.header.Get("If-Match") != "" {
		t.Fatalf("delete = %+v", got)
	}
}

func TestSecretsDeleteByIDNeverSendsIfMatch(t *testing.T) {
	client, log := secretsClient(t, secretsFeaturesJSON, serveSecret("e1"), sandbox.WithClientConcurrencyChecks())
	if err := client.Secrets.Delete(context.Background(), "sec/1"); err != nil {
		t.Fatal(err)
	}
	got := log.all()[0]
	if got.method != http.MethodDelete || got.path != "/v0/secrets/sec/1" || got.header.Get("If-Match") != "" || got.header.Get("Idempotency-Key") != "" {
		t.Fatalf("delete = %+v", got)
	}
}

func TestSecretsDeleteRefusesAnEmptyID(t *testing.T) {
	client, log := secretsClient(t, secretsFeaturesJSON, serveSecret("e1"))
	if err := client.Secrets.Delete(context.Background(), ""); err == nil || len(log.all()) != 0 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestSecretOfASandboxMatchesErrSecretManagedBySandboxAndErrConflict(t *testing.T) {
	client, _ := secretsClient(t, secretsFeaturesJSON, serveError(http.StatusConflict, "", errorEnvelope("conflict", "SECRET_MANAGED_BY_SANDBOX")))
	err := client.Secrets.Delete(context.Background(), "sec1")
	if !errors.Is(err, sandbox.ErrSecretManagedBySandbox) || !errors.Is(err, sandbox.ErrConflict) {
		t.Fatalf("err = %v", err)
	}
}

func TestSecretsCreateConflictMatchesErrServiceTypeInUse(t *testing.T) {
	client, _ := secretsClient(t, secretsFeaturesJSON, serveError(http.StatusConflict, "", errorEnvelope("conflict", "SERVICE_TYPE_IN_USE")))
	_, err := client.Secrets.Create(context.Background(), "gh", sandbox.TokenMaterial("github", dummyToken))
	if !errors.Is(err, sandbox.ErrServiceTypeInUse) || errors.Is(err, sandbox.ErrSecretManagedBySandbox) {
		t.Fatalf("err = %v", err)
	}
}

func redactionMaterials() map[string]sandbox.SecretMaterial {
	return map[string]sandbox.SecretMaterial{
		"token":  sandbox.TokenMaterial("github", dummyToken),
		"custom": sandbox.CustomMaterial(dummyCustom, sandbox.SecretInjection{Hosts: []string{"h"}, Header: "X"}),
		"oauth": sandbox.OAuthMaterial("openai", dummyRefresh,
			sandbox.WithOAuthInitialAccessToken(dummyAccess, time.Now()), sandbox.WithOAuthIDToken(dummyID)),
	}
}

var redactionSecrets = []string{dummyToken, dummyCustom, dummyRefresh, dummyAccess, dummyID}

func assertNoSecret(t *testing.T, name string, texts ...string) {
	t.Helper()
	for _, text := range texts {
		for _, secret := range redactionSecrets {
			if strings.Contains(text, secret) {
				t.Fatalf("%s: %q shows a credential", name, text)
			}
		}
	}
}

func TestSecretMaterialIsRedactedInEveryForm(t *testing.T) {
	for name, material := range redactionMaterials() {
		holder := struct{ Material sandbox.SecretMaterial }{material}
		for label, value := range map[string]any{"value": material, "holder": holder, "pointer": &holder} {
			var logged bytes.Buffer
			slog.New(slog.NewJSONHandler(&logged, nil)).Info("m", "material", value)
			encoded, err := json.Marshal(value)
			if err != nil {
				t.Fatalf("%s %s: %v", name, label, err)
			}
			assertNoSecret(t, name+" "+label,
				fmt.Sprintf("%v", value), fmt.Sprintf("%+v", value), fmt.Sprintf("%#v", value), fmt.Sprintf("%s", value),
				logged.String(), string(encoded))
		}
	}
}

func TestSecretMaterialInAnUnexportedFieldShowsNoCredential(t *testing.T) {
	for name, material := range redactionMaterials() {
		single := struct{ material sandbox.SecretMaterial }{material}
		several := struct{ materials []sandbox.SecretMaterial }{[]sandbox.SecretMaterial{material}}
		for label, value := range map[string]any{"field": single, "slice": several} {
			assertNoSecret(t, name+" "+label, fmt.Sprintf("%v", value), fmt.Sprintf("%+v", value), fmt.Sprintf("%#v", value))
		}
	}
}

func TestSecretCallsAreRefusedWhereTheActionIsNotServed(t *testing.T) {
	ctx := context.Background()
	material := sandbox.TokenMaterial("github", dummyToken)
	none, noneLog := secretsClient(t, `{"etag":"r","actions":{"feature.get":{"served":true}},"_info":"Features."}`, serveSecret("e1"))
	calls := map[string]func() error{
		"create": func() error { _, err := none.Secrets.Create(ctx, "gh", material); return err },
		"get":    func() error { _, err := none.Secrets.Get(ctx, "sec1"); return err },
		"list":   func() error { _, err := none.Secrets.ListPage(ctx, sandbox.ListSecretsOptions{}, ""); return err },
		"delete": func() error { return none.Secrets.Delete(ctx, "sec1") },
	}
	for name, call := range calls {
		if err := call(); !errors.Is(err, sandbox.ErrNotSupported) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if n := len(noneLog.all()); n != 0 {
		t.Fatalf("requests = %v", noneLog.lines())
	}

	getOnly, getOnlyLog := secretsClient(t, `{"etag":"r","actions":{"feature.get":{"served":true},"secret.get":{"served":true}},"_info":"Features."}`, serveSecret("e1"))
	secret, err := getOnly.Secrets.Get(ctx, "sec1")
	if err != nil {
		t.Fatal(err)
	}
	if err := secret.Replace(ctx, material); !errors.Is(err, sandbox.ErrNotSupported) {
		t.Errorf("replace: err = %v", err)
	}
	if err := secret.Delete(ctx); !errors.Is(err, sandbox.ErrNotSupported) {
		t.Errorf("handle delete: err = %v", err)
	}
	if n := len(getOnlyLog.all()); n != 1 {
		t.Fatalf("requests = %v, want the get only", getOnlyLog.lines())
	}
}

const dummyEscapable = "tok\"en<\\value"

func jsonEscaped(t *testing.T, value string) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded[1 : len(encoded)-1])
}

func echoingError(t *testing.T, status int, code, reason string, echoed ...string) http.HandlerFunc {
	t.Helper()
	echo := echoingAnswer(t, status, code, reason, echoed...)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, secretJSON("sec1", "e1"))
			return
		}
		echo(w, r)
	}
}

func echoingAnswer(t *testing.T, status int, code, reason string, echoed ...string) http.HandlerFunc {
	t.Helper()
	plain := strings.Join(echoed, " ")
	escaped := make([]string, len(echoed))
	for i, value := range echoed {
		escaped[i] = jsonEscaped(t, value)
	}
	body, err := json.Marshal(map[string]any{
		"error": map[string]any{
			"code": code, "message": "refused value " + plain,
			"details": map[string]any{"reason": reason, "field": "token " + strings.Join(escaped, " ")},
		},
		"_info": "saw " + plain,
	})
	if err != nil {
		t.Fatal(err)
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Request-Id", "req-"+plain)
		writeJSON(w, status, string(body))
	}
}

func assertRedacted(t *testing.T, err error, echoed ...string) {
	t.Helper()
	var apiErr *sandbox.Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("err = %v, want an *Error", err)
	}
	texts := []string{err.Error(), apiErr.Message, apiErr.Info, apiErr.Details.Field, apiErr.RequestID}
	for _, value := range echoed {
		for _, form := range []string{value, jsonEscaped(t, value)} {
			for _, text := range texts {
				if strings.Contains(text, form) {
					t.Fatalf("%q still shows a submitted value", text)
				}
			}
		}
	}
	if !strings.Contains(apiErr.Message, "[REDACTED]") || !strings.Contains(apiErr.Info, "[REDACTED]") || !strings.Contains(apiErr.Details.Field, "[REDACTED]") || !strings.Contains(apiErr.RequestID, "[REDACTED]") {
		t.Fatalf("message %q, info %q, field %q, request id %q: want [REDACTED] in each", apiErr.Message, apiErr.Info, apiErr.Details.Field, apiErr.RequestID)
	}
}

func TestSecretsCreateRedactsSubmittedValuesEchoedInTheError(t *testing.T) {
	client, log := secretsClient(t, secretsFeaturesJSON, echoingError(t, http.StatusBadRequest, "invalid_argument", "BINDING_REJECTED", dummyEscapable))
	_, err := client.Secrets.Create(context.Background(), "gh", sandbox.TokenMaterial("github", dummyEscapable))
	assertRedacted(t, err, dummyEscapable)
	var apiErr *sandbox.Error
	_ = errors.As(err, &apiErr)
	sent := log.all()[0].header.Get("Idempotency-Key")
	if !errors.Is(err, sandbox.ErrInvalidArgument) || apiErr.StatusCode != http.StatusBadRequest || apiErr.Code != sandbox.ErrorCodeInvalidArgument ||
		apiErr.Details.Reason != "BINDING_REJECTED" || sent == "" || apiErr.IdempotencyKey != sent {
		t.Fatalf("err = %+v, sent key %q", apiErr, sent)
	}
}

func TestSecretReplaceRedactsEveryOAuthValueEchoedInTheError(t *testing.T) {
	client, _ := secretsClient(t, secretsFeaturesJSON, echoingError(t, http.StatusBadRequest, "invalid_argument", "BINDING_REJECTED", dummyRefresh, dummyAccess, dummyID))
	secret, err := client.Secrets.Get(context.Background(), "sec1")
	if err != nil {
		t.Fatal(err)
	}
	err = secret.Replace(context.Background(), sandbox.OAuthMaterial("openai", dummyRefresh,
		sandbox.WithOAuthInitialAccessToken(dummyAccess, time.Time{}), sandbox.WithOAuthIDToken(dummyID)))
	assertRedacted(t, err, dummyRefresh, dummyAccess, dummyID)
	if !errors.Is(err, sandbox.ErrInvalidArgument) {
		t.Fatalf("err = %v", err)
	}
}

func TestSecretsCreateReturnsAnErrorThatEchoesNothingUnchanged(t *testing.T) {
	client, _ := secretsClient(t, secretsFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusBadRequest, `{"error":{"code":"invalid_argument","message":"refused","details":{"reason":"BINDING_REJECTED"}},"_info":"Look."}`)
	})
	_, err := client.Secrets.Create(context.Background(), "gh", sandbox.TokenMaterial("github", dummyToken))
	var apiErr *sandbox.Error
	if !errors.As(err, &apiErr) || apiErr.Message != "refused" || apiErr.Info != "Look." || apiErr.Details.Reason != "BINDING_REJECTED" {
		t.Fatalf("err = %v", err)
	}
}

// cancelOnWriteAnswer cancels after reading the whole answer to a POST, so the cancellation lands in the wait before the write's retry.
type cancelOnWriteAnswer struct {
	base   http.RoundTripper
	cancel context.CancelFunc
}

func (c cancelOnWriteAnswer) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodPost {
		return c.base.RoundTrip(req)
	}
	return cancelOnAnswer(c).RoundTrip(req)
}

func TestSecretsCreateRedactsAnEchoWhenTheContextEndsWhileWaitingToRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	echo := echoingError(t, http.StatusServiceUnavailable, "unavailable", "", dummyEscapable)
	api, log := newSandboxAPIWithFeatures(t, secretsFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		echo(w, r)
	})
	client := newClient(t, api, withToken("t"),
		sandbox.WithCloudHTTPClient(&http.Client{Transport: cancelOnWriteAnswer{base: api.Client().Transport, cancel: cancel}}),
		sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 4, Delay: time.Second, MaxDelay: 2 * time.Minute}))

	_, err := client.Secrets.Create(ctx, "gh", sandbox.TokenMaterial("github", dummyEscapable))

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

const localSecretsFeaturesJSON = `{"etag":"rev-1","actions":{` +
	`"feature.get":{"served":true},` +
	`"secret.create":{"served":true,"replay":"optional","secret_types":["token","custom"]},` +
	`"secret.get":{"served":true},"secret.list":{"served":true},` +
	`"secret.delete":{"served":true,"replay":"unsupported"}},"_info":"Features of this deployment."}`

func storedSecretJSON(id, displayName string, secretType sandbox.SecretType, sandboxID, etag string) string {
	owner := ""
	if sandboxID != "" {
		owner = fmt.Sprintf(`,"sandbox_id":%q`, sandboxID)
	}
	return fmt.Sprintf(`{"id":%q,"display_name":%q,"type":%q,"service_type":"github"%s,"etag":%q,"created_at":"2026-12-01T10:00:00Z","updated_at":"2026-12-02T10:00:00Z","_info":"A secret."}`,
		id, displayName, secretType, owner, etag)
}

func secretListJSON(items ...string) string {
	return fmt.Sprintf(`{"secrets":[%s],"total_count":%d,"_info":"Secrets."}`, strings.Join(items, ","), len(items))
}

func serveJSON(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, status, body) }
}

func secretsClientOfKind(t *testing.T, local bool, features string, handler http.HandlerFunc) (*sandbox.Client, *requestLog) {
	t.Helper()
	if !local {
		return secretsClient(t, features, handler)
	}
	log := &requestLog{}
	socket := serveOnUnixSocket(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v0/features" {
			writeJSON(w, http.StatusOK, features)
			return
		}
		log.record(r)
		handler(w, r)
	})
	return localDaemonClient(t, socket), log
}

func defaultSecretAPI(created http.HandlerFunc, listed ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && created != nil:
			created(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/v0/secrets":
			writeJSON(w, http.StatusOK, secretListJSON(listed...))
		case r.Method == http.MethodPut:
			writeJSON(w, http.StatusOK, storedSecretJSON("sec1", "docker-sbx:github", sandbox.SecretTypeToken, "", "e2"))
		default:
			writeJSON(w, http.StatusNotFound, errorEnvelope("not_found", ""))
		}
	}
}

func TestSecretsDefaultReadsTheSecretNamedForTheServiceWithOneFilteredList(t *testing.T) {
	client, log := secretsClient(t, secretsFeaturesJSON, defaultSecretAPI(nil, storedSecretJSON("sec1", "docker-sbx:github", sandbox.SecretTypeToken, "", "e1")))
	secret, err := client.Secrets.Default(context.Background(), "github")
	if err != nil {
		t.Fatal(err)
	}
	requests := log.all()
	if len(requests) != 1 || requests[0].method != http.MethodGet || requests[0].path != "/v0/secrets" || requests[0].query != "filter=display_name%3Ddocker-sbx%3Agithub" {
		t.Fatalf("requests = %v", log.lines())
	}
	if secret.ID() != "sec1" || !secret.Info().Default {
		t.Fatalf("secret = %v, info = %+v", secret, secret.Info())
	}
}

func TestSecretsDefaultOfAServiceWithoutOneMatchesErrNotFoundAndNamesTheService(t *testing.T) {
	cases := map[string][]string{
		"nothing listed":                     nil,
		"custom secret with the name":        {storedSecretJSON("sec1", "docker-sbx:github", sandbox.SecretTypeCustom, "", "e1")},
		"sandbox's own secret with the name": {storedSecretJSON("sec1", "docker-sbx:github", sandbox.SecretTypeToken, "sbx1", "e1")},
	}
	for name, listed := range cases {
		t.Run(name, func(t *testing.T) {
			client, _ := secretsClient(t, secretsFeaturesJSON, defaultSecretAPI(nil, listed...))
			_, err := client.Secrets.Default(context.Background(), "github")
			if !errors.Is(err, sandbox.ErrNotFound) || !strings.Contains(err.Error(), "service github") {
				t.Fatalf("err = %v", err)
			}
			page, err := client.Secrets.ListPage(context.Background(), sandbox.ListSecretsOptions{}, "")
			if err != nil {
				t.Fatal(err)
			}
			for _, item := range page.Items {
				if item.Info().Default {
					t.Fatalf("%v is reported as a default secret", item)
				}
			}
		})
	}
}

func TestSecretsDefaultRefusesAnEmptyServiceTypeBeforeAnyRequest(t *testing.T) {
	client, log := secretsClient(t, secretsFeaturesJSON, defaultSecretAPI(nil))
	if _, err := client.Secrets.Default(context.Background(), ""); err == nil || len(log.all()) != 0 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestLocalSecretsDefaultIsTheSecretOfTheServiceWhateverItsName(t *testing.T) {
	client, log := secretsClientOfKind(t, true, localSecretsFeaturesJSON, defaultSecretAPI(nil, storedSecretJSON("sec1", "github", sandbox.SecretTypeToken, "", "e1")))
	secret, err := client.Secrets.Default(context.Background(), "github")
	if err != nil {
		t.Fatal(err)
	}
	if secret.ID() != "sec1" || !secret.Info().Default || log.all()[0].query != "" {
		t.Fatalf("secret = %v, info = %+v, query = %q", secret, secret.Info(), log.all()[0].query)
	}
	if _, err := client.Secrets.Default(context.Background(), "openai"); !errors.Is(err, sandbox.ErrNotFound) {
		t.Fatalf("openai: err = %v", err)
	}
}

func TestSecretsSetDefaultCreatesTheSecretNamedForTheService(t *testing.T) {
	created := serveJSON(http.StatusCreated, storedSecretJSON("sec1", "docker-sbx:github", sandbox.SecretTypeToken, "", "e1"))
	client, log := secretsClient(t, secretsFeaturesJSON, defaultSecretAPI(created))
	secret, err := client.Secrets.SetDefault(context.Background(), sandbox.TokenMaterial("github", dummyToken))
	if err != nil {
		t.Fatal(err)
	}
	requests := log.all()
	if len(requests) != 1 || requests[0].method != http.MethodPost || requests[0].header.Get("Idempotency-Key") == "" {
		t.Fatalf("requests = %v", log.lines())
	}
	want := map[string]any{"display_name": "docker-sbx:github", "service_type": "github", "token": map[string]any{"value": dummyToken}}
	if body := decodeBody(t, requests[0].body); !reflect.DeepEqual(body, want) {
		t.Fatalf("body keys = %v, want %v", slices.Collect(mapKeys(body)), slices.Collect(mapKeys(want)))
	}
	if !secret.Info().Default || secret.Info().ETag != "e1" {
		t.Fatalf("info = %+v", secret.Info())
	}
}

func TestSecretsSetDefaultReplacesTheExistingDefaultWithoutIfMatch(t *testing.T) {
	cases := map[string]struct {
		local        bool
		code, reason string
		listed       string
	}{
		"name in use":                {false, "already_exists", "NAME_IN_USE", storedSecretJSON("sec1", "docker-sbx:github", sandbox.SecretTypeToken, "", "e1")},
		"service type in use":        {false, "conflict", "SERVICE_TYPE_IN_USE", storedSecretJSON("sec1", "docker-sbx:github", sandbox.SecretTypeToken, "", "e1")},
		"service type in use, local": {true, "conflict", "SERVICE_TYPE_IN_USE", storedSecretJSON("sec1", "github", sandbox.SecretTypeToken, "", "e1")},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			refused := serveJSON(http.StatusConflict, errorEnvelope(c.code, c.reason))
			features := secretsFeaturesJSON
			client, log := secretsClientOfKind(t, c.local, features, defaultSecretAPI(refused, c.listed))
			secret, err := client.Secrets.SetDefault(context.Background(), sandbox.TokenMaterial("github", dummyReplaced))
			if err != nil {
				t.Fatal(err)
			}
			if got := log.lines(); !slices.Equal(got, []string{"POST /v0/secrets", "GET /v0/secrets", "PUT /v0/secrets/sec1"}) {
				t.Fatalf("requests = %v", got)
			}
			create, replace := log.all()[0], log.all()[2]
			createKey, replaceKey := create.header.Get("Idempotency-Key"), replace.header.Get("Idempotency-Key")
			if createKey == "" || replaceKey == "" || replaceKey == createKey || replace.header.Get("If-Match") != "" {
				t.Fatalf("create key %q, replace key %q, If-Match %q", createKey, replaceKey, replace.header.Get("If-Match"))
			}
			want := map[string]any{"service_type": "github", "token": map[string]any{"value": dummyReplaced}}
			if body := decodeBody(t, replace.body); !reflect.DeepEqual(body, want) {
				t.Fatalf("body keys = %v, want %v", slices.Collect(mapKeys(body)), slices.Collect(mapKeys(want)))
			}
			if secret.ID() != "sec1" || secret.Info().ETag != "e2" || !secret.Info().Default {
				t.Fatalf("info = %+v", secret.Info())
			}
		})
	}
}

func TestSecretsSetDefaultRefusesCustomAndZeroMaterialBeforeAnyRequest(t *testing.T) {
	client, log := secretsClient(t, secretsFeaturesJSON, defaultSecretAPI(nil))
	custom := sandbox.CustomMaterial(dummyCustom, sandbox.SecretInjection{Hosts: []string{"h"}, Header: "X"})
	if _, err := client.Secrets.SetDefault(context.Background(), custom); err == nil || !strings.Contains(err.Error(), "Secrets.Create") {
		t.Fatalf("custom: err = %v", err)
	}
	if _, err := client.Secrets.SetDefault(context.Background(), sandbox.SecretMaterial{}); err == nil {
		t.Fatal("zero material accepted")
	}
	if len(log.all()) != 0 || log.featureHits() != 0 {
		t.Fatalf("requests = %v, feature reads = %d", log.lines(), log.featureHits())
	}
}

func TestSecretsSetDefaultSendsNoIfMatchUnderConcurrencyChecks(t *testing.T) {
	refused := serveJSON(http.StatusConflict, errorEnvelope("already_exists", "NAME_IN_USE"))
	api := defaultSecretAPI(refused, storedSecretJSON("sec1", "docker-sbx:github", sandbox.SecretTypeToken, "", "e1"))
	client, log := secretsClient(t, secretsFeaturesJSON, api, sandbox.WithClientConcurrencyChecks())
	if _, err := client.Secrets.SetDefault(context.Background(), sandbox.TokenMaterial("github", dummyReplaced)); err != nil {
		t.Fatal(err)
	}
	if got := log.lines(); !slices.Equal(got, []string{"POST /v0/secrets", "GET /v0/secrets", "PUT /v0/secrets/sec1"}) {
		t.Fatalf("requests = %v", got)
	}
	if ifMatch := log.all()[2].header.Get("If-Match"); ifMatch != "" {
		t.Fatalf("If-Match = %q, want none", ifMatch)
	}
}

func TestLocalSecretsSetDefaultOfAnExistingDefaultIsNotSupportedWhereReplaceIsNotServed(t *testing.T) {
	refused := serveJSON(http.StatusConflict, errorEnvelope("conflict", "SERVICE_TYPE_IN_USE"))
	client, log := secretsClientOfKind(t, true, localSecretsFeaturesJSON, defaultSecretAPI(refused, storedSecretJSON("sec1", "github", sandbox.SecretTypeToken, "", "e1")))
	_, err := client.Secrets.SetDefault(context.Background(), sandbox.TokenMaterial("github", dummyReplaced))
	if !errors.Is(err, sandbox.ErrNotSupported) || !slices.Equal(log.lines(), []string{"POST /v0/secrets", "GET /v0/secrets"}) {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestSecretsSetDefaultRedactsValuesTheReplaceEchoes(t *testing.T) {
	api := defaultSecretAPI(serveJSON(http.StatusConflict, errorEnvelope("already_exists", "NAME_IN_USE")), storedSecretJSON("sec1", "docker-sbx:github", sandbox.SecretTypeToken, "", "e1"))
	echo := echoingError(t, http.StatusBadRequest, "invalid_argument", "BINDING_REJECTED", dummyEscapable)
	client, log := secretsClient(t, secretsFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			echo(w, r)
			return
		}
		api(w, r)
	})
	_, err := client.Secrets.SetDefault(context.Background(), sandbox.TokenMaterial("github", dummyEscapable))
	if len(log.all()) != 3 {
		t.Fatalf("requests = %v", log.lines())
	}
	assertRedacted(t, err, dummyEscapable)
}

func TestSecretInfoDefaultIsSetOnEveryHandleOfBothClientKinds(t *testing.T) {
	cases := map[string]struct {
		local       bool
		displayName string
		want        bool
	}{
		"hosted, named for the service": {false, "docker-sbx:github", true},
		"hosted, another name":          {false, "gh", false},
		"local, any name":               {true, "gh", true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			stored := storedSecretJSON("sec1", c.displayName, sandbox.SecretTypeToken, "", "e1")
			client, _ := secretsClientOfKind(t, c.local, secretsFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/v0/secrets":
					writeJSON(w, http.StatusOK, secretListJSON(stored))
				case r.Method == http.MethodPost:
					writeJSON(w, http.StatusCreated, stored)
				default:
					writeJSON(w, http.StatusOK, stored)
				}
			})
			check := func(call string, secret *sandbox.Secret) {
				t.Helper()
				if got := secret.Info().Default; got != c.want {
					t.Errorf("%s: Default = %t, want %t", call, got, c.want)
				}
			}
			ctx := context.Background()
			created, err := client.Secrets.Create(ctx, c.displayName, sandbox.TokenMaterial("github", dummyToken))
			if err != nil {
				t.Fatal(err)
			}
			check("create", created)
			got, err := client.Secrets.Get(ctx, "sec1")
			if err != nil {
				t.Fatal(err)
			}
			check("get", got)
			page, err := client.Secrets.ListPage(ctx, sandbox.ListSecretsOptions{}, "")
			if err != nil || len(page.Items) != 1 {
				t.Fatalf("page = %+v, err = %v", page, err)
			}
			check("list", page.Items[0])
			if err := got.Replace(ctx, sandbox.TokenMaterial("github", dummyReplaced)); err != nil {
				t.Fatal(err)
			}
			check("replace", got)
			if err := created.Refresh(ctx); err != nil {
				t.Fatal(err)
			}
			check("refresh", created)
		})
	}
}

func TestLocalSecretInfoDefaultIsTrueForTokenAndOAuthAndFalseForCustom(t *testing.T) {
	custom := `{"id":"sec2","display_name":"gh","type":"custom","service_type":"custom:gh","etag":"e1","created_at":"2026-12-01T10:00:00Z","updated_at":"2026-12-02T10:00:00Z"}`
	oauth := `{"id":"sec3","display_name":"openai","type":"oauth_refresh","service_type":"openai","etag":"e1","created_at":"2026-12-01T10:00:00Z","updated_at":"2026-12-02T10:00:00Z"}`
	client, _ := secretsClientOfKind(t, true, localSecretsFeaturesJSON, defaultSecretAPI(nil, storedSecretJSON("sec1", "gh", sandbox.SecretTypeToken, "", "e1"), custom, oauth))
	page, err := client.Secrets.ListPage(context.Background(), sandbox.ListSecretsOptions{}, "")
	if err != nil || len(page.Items) != 3 {
		t.Fatalf("page = %+v, err = %v", page, err)
	}
	for i, want := range []bool{true, false, true} {
		if got := page.Items[i].Info().Default; got != want {
			t.Errorf("%s: Default = %t, want %t", page.Items[i].ID(), got, want)
		}
	}
	if _, err := client.Secrets.Default(context.Background(), "custom:gh"); !errors.Is(err, sandbox.ErrNotFound) {
		t.Fatalf("custom:gh: err = %v, want ErrNotFound", err)
	}
}

func TestSecretsSetDefaultKeepsTheCreateConflictWhenNoDefaultHoldsTheName(t *testing.T) {
	refused := serveJSON(http.StatusConflict, errorEnvelope("already_exists", "NAME_IN_USE"))
	client, log := secretsClient(t, secretsFeaturesJSON, defaultSecretAPI(refused, storedSecretJSON("sec1", "docker-sbx:github", sandbox.SecretTypeCustom, "", "e1")))
	_, err := client.Secrets.SetDefault(context.Background(), sandbox.TokenMaterial("github", dummyToken))
	if !errors.Is(err, sandbox.ErrNameInUse) || errors.Is(err, sandbox.ErrNotFound) || !slices.Equal(log.lines(), []string{"POST /v0/secrets", "GET /v0/secrets"}) {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}
