package environment

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	sandbox "github.com/docker/sandbox-sdk/go"
)

type recordingTransport struct {
	mu       sync.Mutex
	requests []string
}

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
	r.mu.Lock()
	r.requests = append(r.requests, req.Method+" "+req.URL.String())
	r.mu.Unlock()
	body := `{"actions":{}}`
	if req.Method == http.MethodPost {
		body = `{"access_token":"e30.e30.sig"}`
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

func (r *recordingTransport) first() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.requests) == 0 {
		return ""
	}
	return r.requests[0]
}

func firstRequestOfAFeaturesCall(t *testing.T, auth sandbox.Auth) string {
	t.Helper()
	transport := &recordingTransport{}
	client, err := sandbox.NewCloudClient(auth, sandbox.WithHTTPClient(&http.Client{Transport: transport}))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = client.Features.Get(context.Background())
	return transport.first()
}

func TestProductionAPIBaseURLIsTheSDKDefault(t *testing.T) {
	got := firstRequestOfAFeaturesCall(t, sandbox.TokenAuth(sandbox.StaticToken("t")))

	if want := "GET " + productionAPIBaseURL + "/v0/features"; got != want {
		t.Fatalf("first request = %q, want %q", got, want)
	}
}

func TestProductionHubLoginURLIsTheSDKDefault(t *testing.T) {
	got := firstRequestOfAFeaturesCall(t, sandbox.PATAuth("robot", "pat-secret"))

	if want := "POST " + productionHubLoginURL; got != want {
		t.Fatalf("first request = %q, want %q", got, want)
	}
}
