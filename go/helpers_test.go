package sandbox_test

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sandbox "github.com/docker/sandbox-sdk/go"
)

const featuresJSON = `{"etag":"rev-1","actions":{` +
	`"feature.get":{"served":true,"revisions":"optional"},` +
	`"sandbox.list":{"served":true,"filtering":"optional","ordering":"optional","pagination":["cursor"],"limits":{"max_page_size":100}},` +
	`"sandbox.create":{"served":false,"replay":"optional","inputs":["policy_ids"]}},` +
	`"_info":"Features of this deployment."}`

func TestMain(m *testing.M) {
	// A token command test re-executes this binary as the command, whose exit status the source must observe.
	//rubocop:disable Lint/OsExit
	os.Exit(runTokenCommandOrTests(m))
}

func runTokenCommandOrTests(m *testing.M) int {
	switch os.Getenv("SDK_TEST_TOKEN_COMMAND") {
	case "print":
		_, _ = os.Stdout.WriteString(os.Getenv("SDK_TEST_TOKEN") + "\n")
		return 0
	case "fail":
		_, _ = os.Stdout.WriteString(os.Getenv("SDK_TEST_TOKEN"))
		_, _ = os.Stderr.WriteString("token desk unreachable")
		return 3
	default:
		return m.Run()
	}
}

func fakeJWT(exp time.Time) string {
	enc := base64.RawURLEncoding.EncodeToString
	payload := fmt.Sprintf(`{"exp":%d}`, exp.Unix())
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(payload)) + ".sig"
}

func newAPI(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

func newClient(t *testing.T, api *httptest.Server, auth sandbox.Auth, opts ...sandbox.CloudOption) *sandbox.Client {
	t.Helper()
	client, err := sandbox.NewCloudClient(auth, append([]sandbox.CloudOption{
		sandbox.WithCloudEndpoints(api.URL, ""),
		sandbox.WithCloudHTTPClient(api.Client()),
	}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func serveFeatures(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(featuresJSON))
}

func serveError(status int, requestID, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if requestID != "" {
			w.Header().Set("X-Request-Id", requestID)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func errorEnvelope(code, reason string) string {
	details := ""
	if reason != "" {
		details = fmt.Sprintf(`,"details":{"reason":%q}`, reason)
	}
	return fmt.Sprintf(`{"error":{"code":%q,"message":"it went wrong"%s},"_info":"Look at the request."}`, code, details)
}

func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}

func withToken(value string) sandbox.Auth {
	return sandbox.TokenAuth(sandbox.StaticToken(value))
}

const sliceFeaturesJSON = `{"etag":"rev-1","actions":{` +
	`"feature.get":{"served":true},` +
	`"operation.get":{"served":true},` +
	`"kit.resolve":{"served":true},` +
	`"process.exec":{"served":true},"process.start":{"served":true},"process.get":{"served":true},"process.list":{"served":true},` +
	`"process.get_output":{"served":true},"process.signal":{"served":true},"process.interact":{"served":true},` +
	`"sandbox.create":{"served":true,"inputs":["bindings.credentials","bindings.volumes","on_timeout","policy_ids"]},` +
	`"sandbox.get":{"served":true},"sandbox.list":{"served":true},"sandbox.update":{"served":true},` +
	`"sandbox.delete":{"served":true},"sandbox.start":{"served":true},"sandbox.stop":{"served":true},` +
	`"sandbox.renew_timeout":{"served":true}},"_info":"Features of this deployment."}`

type loggedRequest struct {
	method, path, query string
	header              http.Header
	body                string
}

func (r loggedRequest) String() string { return r.method + " " + r.path }

type requestLog struct {
	mu               sync.Mutex
	requests         []loggedRequest
	features         int
	featuresRequests []loggedRequest
}

func (l *requestLog) all() []loggedRequest {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.requests)
}

func (l *requestLog) featureHits() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.features
}

func (l *requestLog) featuresRequestLog() []loggedRequest {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.featuresRequests)
}

func (l *requestLog) record(r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.requests = append(l.requests, loggedRequest{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone(), string(body)})
}

func (l *requestLog) lines() []string {
	var lines []string
	for _, r := range l.all() {
		lines = append(lines, r.String())
	}
	return lines
}

func newSandboxAPIWithFeatures(t *testing.T, features string, handler http.HandlerFunc) (*httptest.Server, *requestLog) {
	t.Helper()
	return newSandboxAPIWithFeaturesHandler(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(features))
	}, handler)
}

func newSandboxAPIWithFeaturesHandler(t *testing.T, featuresHandler, handler http.HandlerFunc) (*httptest.Server, *requestLog) {
	t.Helper()
	log := &requestLog{}
	api := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v0/features" {
			log.mu.Lock()
			log.features++
			log.featuresRequests = append(log.featuresRequests, loggedRequest{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone(), ""})
			log.mu.Unlock()
			featuresHandler(w, r)
			return
		}
		log.record(r)
		handler(w, r)
	})
	return api, log
}

func newSandboxAPI(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *requestLog) {
	t.Helper()
	return newSandboxAPIWithFeatures(t, sliceFeaturesJSON, handler)
}

func sandboxJSON(id, status, etag string) string {
	return fmt.Sprintf(`{"id":%q,"status":%q,"etag":%q,"display_name":"demo","_info":"A sandbox."}`, id, status, etag)
}

func operationJSON(id, kind, resource, status string) string {
	return fmt.Sprintf(`{"id":%q,"kind":%q,"resource":%q,"status":%q,"done":%t,"superseded":false,"started_at":null,"_info":"An operation."}`,
		id, kind, resource, status, status != "running")
}

func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func wantUserAgent() string {
	return "docker-sandbox-sdk-go/" + sandbox.Version +
		" (go/" + strings.TrimPrefix(runtime.Version(), "go") + "; " + runtime.GOOS + "/" + runtime.GOARCH + ")"
}

func bearerRecorder(t *testing.T) (*httptest.Server, *string) {
	t.Helper()
	var bearer string
	api := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		bearer = r.Header.Get("Authorization")
		serveFeatures(w, r)
	})
	return api, &bearer
}

func setRemovedVariables(t *testing.T) {
	t.Helper()
	for name, value := range map[string]string{
		"DOCKER_API_TOKEN_CMD": "false",
		"DOCKER_API_TOKEN":     "hostile-token",
		"DOCKER_API_USERNAME":  "hostile",
		"DOCKER_API_PAT":       "hostile-pat",
		"DOCKER_API_BASE_URL":  "https://hostile.example.com",
		"DOCKER_HUB_LOGIN_URL": "https://hostile.example.com/login",
		"DOCKER_SANDBOXES_API": "/hostile/sandboxd.sock",
	} {
		t.Setenv(name, value)
	}
}
