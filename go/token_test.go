package sandbox_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func callFeatures(t *testing.T, client *sandbox.Client, times int) {
	t.Helper()
	for range times {
		if _, err := client.Features.Get(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

func commandEnv(t *testing.T, mode, token string) {
	t.Helper()
	t.Setenv("SDK_TEST_TOKEN_COMMAND", mode)
	t.Setenv("SDK_TEST_TOKEN", token)
}

func commandClient(t *testing.T, api *httptest.Server) *sandbox.Client {
	t.Helper()
	return newClient(t, api, sandbox.TokenAuth(sandbox.CommandToken(os.Args[0], "-test.run=^$")))
}

func countingAPI(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	requests := &atomic.Int32{}
	api := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		serveFeatures(w, r)
	})
	return api, requests
}

func TestCommandTokenSendsCommandOutputAsBearer(t *testing.T) {
	commandEnv(t, "print", "cmd-1")
	var authorization string
	api := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		authorization = r.Header.Get("Authorization")
		serveFeatures(w, r)
	})

	callFeatures(t, commandClient(t, api), 1)

	if authorization != "Bearer cmd-1" {
		t.Fatalf("Authorization = %q", authorization)
	}
}

func TestCommandTokenFailureIsReported(t *testing.T) {
	commandEnv(t, "fail", "cmd-secret")
	api, requests := countingAPI(t)

	_, err := commandClient(t, api).Features.Get(context.Background())

	if err == nil || !strings.Contains(err.Error(), "token desk unreachable") || strings.Contains(err.Error(), "cmd-secret") {
		t.Fatalf("error = %v, want the command's stderr and not its output", err)
	}
	if requests.Load() != 0 {
		t.Fatal("a request was sent without a token")
	}
}

func TestCommandTokenPrintingNothingIsAnError(t *testing.T) {
	commandEnv(t, "print", "")
	api, requests := countingAPI(t)

	_, err := commandClient(t, api).Features.Get(context.Background())

	if err == nil || !strings.Contains(err.Error(), "printed no token") {
		t.Fatalf("error = %v, want the empty-output error", err)
	}
	if requests.Load() != 0 {
		t.Fatal("a request was sent without a token")
	}
}

func TestCommandTokenExpiryIsReadFromItsJWT(t *testing.T) {
	expired := fakeJWT(time.Now().Add(-time.Minute))
	commandEnv(t, "print", expired)
	api, requests := countingAPI(t)

	_, err := commandClient(t, api).Features.Get(context.Background())

	if err == nil || !strings.Contains(err.Error(), "expired") || strings.Contains(err.Error(), expired) {
		t.Fatalf("error = %v, want the expired-token error without the token", err)
	}
	if requests.Load() != 0 {
		t.Fatal("a request was sent with an expired token")
	}
}

func newHub(t *testing.T, status int, token string, inspect func(*http.Request, []byte)) *httptest.Server {
	t.Helper()
	return newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if inspect != nil {
			inspect(r, body)
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": token})
	})
}

func newPATClient(t *testing.T, api, hub *httptest.Server) *sandbox.Client {
	t.Helper()
	client, err := sandbox.NewCloudClient(sandbox.PATAuth("robot", "pat-secret"), sandbox.WithCloudEndpoints(api.URL, hub.URL+"/v2/auth/token"), sandbox.WithCloudHTTPClient(api.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestPATSourceExchangesCredentialsAtHubLogin(t *testing.T) {
	jwt := fakeJWT(time.Now().Add(time.Hour))
	var loginRequest struct {
		method, path, contentType, authorization string
		body                                     map[string]string
	}
	hub := newHub(t, http.StatusOK, jwt, func(r *http.Request, body []byte) {
		loginRequest.method, loginRequest.path = r.Method, r.URL.Path
		loginRequest.contentType, loginRequest.authorization = r.Header.Get("Content-Type"), r.Header.Get("Authorization")
		_ = json.Unmarshal(body, &loginRequest.body)
	})
	var bearer string
	api := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		bearer = r.Header.Get("Authorization")
		serveFeatures(w, r)
	})

	callFeatures(t, newPATClient(t, api, hub), 1)

	if loginRequest.method != http.MethodPost || loginRequest.path != "/v2/auth/token" ||
		loginRequest.contentType != "application/json" || loginRequest.authorization != "" ||
		len(loginRequest.body) != 2 || loginRequest.body["identifier"] != "robot" || loginRequest.body["secret"] != "pat-secret" {
		t.Fatalf("login request = %+v", loginRequest)
	}
	if bearer != "Bearer "+jwt {
		t.Fatalf("API bearer = %q, want the login token", bearer)
	}
}

func TestPATLoginSendsTheUserAgent(t *testing.T) {
	var userAgent string
	hub := newHub(t, http.StatusOK, fakeJWT(time.Now().Add(time.Hour)), func(r *http.Request, _ []byte) {
		userAgent = r.Header.Get("User-Agent")
	})

	callFeatures(t, newPATClient(t, newAPI(t, serveFeatures), hub), 1)

	if want := wantUserAgent(); userAgent != want {
		t.Fatalf("hub login User-Agent = %q, want %q", userAgent, want)
	}
}

func TestPATSourceRefreshesBeforeExpiry(t *testing.T) {
	first := fakeJWT(time.Now().Add(4 * time.Minute))
	refreshing := make(chan struct{})
	release := make(chan struct{})
	var logins atomic.Int32
	hub := newAPI(t, func(w http.ResponseWriter, _ *http.Request) {
		if logins.Add(1) == 2 {
			close(refreshing)
			<-release
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": first})
	})
	t.Cleanup(func() { close(release) })
	var mu sync.Mutex
	var bearers []string
	api := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		bearers = append(bearers, r.Header.Get("Authorization"))
		mu.Unlock()
		serveFeatures(w, r)
	})

	callFeatures(t, newPATClient(t, api, hub), 2)
	<-refreshing

	mu.Lock()
	defer mu.Unlock()
	if want := []string{"Bearer " + first, "Bearer " + first}; !slices.Equal(bearers, want) {
		t.Fatalf("bearers = %v, want the first login's token on both calls", bearers)
	}
}

func TestPATLoginFailureReportsStatusWithoutSecret(t *testing.T) {
	hub := newHub(t, http.StatusUnauthorized, "", nil)
	api, requests := countingAPI(t)

	_, err := newPATClient(t, api, hub).Features.Get(context.Background())

	if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "pat-secret") {
		t.Fatalf("error = %v", err)
	}
	if requests.Load() != 0 {
		t.Fatal("a request was sent without a token")
	}
}

func TestPATLoginAnswerWithoutAnAccessTokenIsAnError(t *testing.T) {
	hub := newAPI(t, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"token": fakeJWT(time.Now().Add(time.Hour))})
	})
	api, requests := countingAPI(t)

	_, err := newPATClient(t, api, hub).Features.Get(context.Background())

	if err == nil || !strings.Contains(err.Error(), "without an access token") {
		t.Fatalf("error = %v, want the missing access token error", err)
	}
	if requests.Load() != 0 {
		t.Fatal("a request was sent without a token")
	}
}

func TestPATLoginRedirectIsAnErrorAndPATIsNotForwarded(t *testing.T) {
	var targetHits atomic.Int32
	target := newAPI(t, func(http.ResponseWriter, *http.Request) { targetHits.Add(1) })
	hub := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v2/auth/token", http.StatusTemporaryRedirect)
	})
	api, requests := countingAPI(t)

	_, err := newPATClient(t, api, hub).Features.Get(context.Background())

	if err == nil || !strings.Contains(err.Error(), "307") || strings.Contains(err.Error(), "pat-secret") {
		t.Fatalf("error = %v, want the 307 status and not the PAT", err)
	}
	if targetHits.Load() != 0 || requests.Load() != 0 {
		t.Fatalf("redirect target requests = %d, API requests = %d, want 0 and 0", targetHits.Load(), requests.Load())
	}
}

type tokenSourceHolder struct{ source sandbox.TokenSource }

type nestedTokenSourceHolder struct{ inner tokenSourceHolder }

func TestNoFormOfATokenSourceShowsItsSecret(t *testing.T) {
	secrets := []string{"static-secret-value", "helper-secret-name", "--password", "hunter2-secret-arg"}
	sources := map[string]sandbox.TokenSource{
		"StaticToken":  sandbox.StaticToken(secrets[0]),
		"CommandToken": sandbox.CommandToken(secrets[1], secrets[2], secrets[3]),
	}
	for name, source := range sources {
		var logged bytes.Buffer
		slog.New(slog.NewTextHandler(&logged, nil)).Info("m", "source", source)
		encoded, err := json.Marshal(source)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		forms := []string{logged.String(), string(encoded)}
		held := map[string]any{
			"source": source, "holder": tokenSourceHolder{source}, "nested": nestedTokenSourceHolder{tokenSourceHolder{source}},
		}
		for _, value := range held {
			forms = append(forms, fmt.Sprint(value), fmt.Sprintf("%v", value), fmt.Sprintf("%+v", value), fmt.Sprintf("%s", value), fmt.Sprintf("%#v", value))
		}
		for _, form := range forms {
			for _, secret := range secrets {
				if strings.Contains(form, secret) {
					t.Errorf("%s: %q shows %q", name, form, secret)
				}
			}
		}
	}
}
