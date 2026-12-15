package sandbox_test

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func TestWithCloudEndpointsRejectsInvalidURLs(t *testing.T) {
	cases := map[string][2]string{
		"http API URL":            {"http://api.example.com", ""},
		"http login URL":          {"https://api.example.com", "http://hub.example.com/login"},
		"relative API URL":        {"/v0", ""},
		"empty API URL":           {"", ""},
		"API URL without host":    {"https://", ""},
		"API URL with a query":    {"https://api.example.com/base?x=1", ""},
		"API URL with a fragment": {"https://api.example.com/base#part", ""},
		"API URL with user info":  {"https://user:secret@api.example.com", ""},
		"login URL with a query":  {"https://api.example.com", "https://hub.example.com/login?x=1"},
		"unix API URL":            {"unix:///tmp/api.sock", ""},
	}
	for name, urls := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := sandbox.NewCloudClient(withToken("t"), sandbox.WithCloudEndpoints(urls[0], urls[1]))

			if err == nil || !strings.Contains(err.Error(), "WithCloudEndpoints") {
				t.Fatalf("error = %v, want one naming WithCloudEndpoints", err)
			}
		})
	}
}

type recordingTransport struct {
	loginToken string

	mu       sync.Mutex
	requests []string
}

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
	r.mu.Lock()
	r.requests = append(r.requests, req.Method+" "+req.URL.String()+" auth="+req.Header.Get("Authorization"))
	r.mu.Unlock()
	body := featuresJSON
	if req.URL.Path == "/v2/auth/token" {
		body = `{"access_token":"` + r.loginToken + `"}`
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

func (r *recordingTransport) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.requests)
}

func requestsOfOneFeaturesCall(t *testing.T, auth sandbox.Auth, opts ...sandbox.CloudOption) (requests []string, loginToken string) {
	t.Helper()
	loginToken = fakeJWT(time.Now().Add(time.Hour))
	transport := &recordingTransport{loginToken: loginToken}
	client, err := sandbox.NewCloudClient(auth, append([]sandbox.CloudOption{sandbox.WithCloudHTTPClient(&http.Client{Transport: transport})}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	callFeatures(t, client, 1)
	return transport.seen(), loginToken
}

func assertRequests(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("requests = %q, want %q", got, want)
	}
}

func TestClientTargetsProductionByDefault(t *testing.T) {
	requests, jwt := requestsOfOneFeaturesCall(t, sandbox.PATAuth("robot", "pat-secret"))

	assertRequests(t, requests, []string{
		"POST https://hub.docker.com/v2/auth/token auth=",
		"GET https://public-api.docker.com/v0/features auth=Bearer " + jwt,
	})
}

func TestWithCloudEndpointsReceivesTheCalls(t *testing.T) {
	requests, _ := requestsOfOneFeaturesCall(t, withToken("static"), sandbox.WithCloudEndpoints("https://api.example.com", ""))

	assertRequests(t, requests, []string{"GET https://api.example.com/v0/features auth=Bearer static"})
}

func TestPATWithoutAHubLoginURLNamesPATAuthAndWithCloudEndpoints(t *testing.T) {
	_, err := sandbox.NewCloudClient(sandbox.PATAuth("robot", "pat-secret"), sandbox.WithCloudEndpoints("https://api.example.com", ""))

	if err == nil || !containsAll(err.Error(), "PATAuth", "Hub login URL", "WithCloudEndpoints") {
		t.Fatalf("error = %v, want one naming PATAuth, the Hub login URL and WithCloudEndpoints", err)
	}
}

func TestWithCloudEndpointsNamesNewLocalClientForALocalDaemonURL(t *testing.T) {
	cases := map[string]string{
		"unix socket": "unix:///tmp/api.sock",
		"named pipe":  "npipe:////./pipe/docker_kaname_sandboxd",
	}
	for name, url := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := sandbox.NewCloudClient(withToken("t"), sandbox.WithCloudEndpoints(url, ""))

			if err == nil || !containsAll(err.Error(), "WithCloudEndpoints", "NewLocalClient") {
				t.Fatalf("error = %v, want one naming WithCloudEndpoints and NewLocalClient", err)
			}
		})
	}
}

func TestNewCloudClientRejectsIncompleteConfiguration(t *testing.T) {
	cases := map[string]struct {
		auth sandbox.Auth
		opts []sandbox.CloudOption
	}{
		"empty endpoints":         {withToken("t"), []sandbox.CloudOption{sandbox.WithCloudEndpoints("", "")}},
		"PAT without a login URL": {sandbox.PATAuth("u", "p"), []sandbox.CloudOption{sandbox.WithCloudEndpoints("https://api.example.com", "")}},
		"PAT without a username":  {sandbox.PATAuth("", "p"), []sandbox.CloudOption{sandbox.WithCloudEndpoints("https://api.example.com", "https://hub.example.com/login")}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := sandbox.NewCloudClient(c.auth, c.opts...); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestNewCloudClientTargetsProductionWhateverTheEnvironment(t *testing.T) {
	setRemovedVariables(t)

	requests, _ := requestsOfOneFeaturesCall(t, withToken("t"))

	assertRequests(t, requests, []string{"GET https://public-api.docker.com/v0/features auth=Bearer t"})
}
