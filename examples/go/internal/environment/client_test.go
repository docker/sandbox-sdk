package environment_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/docker/sandbox-sdk/examples/go/internal/environment"
	sandbox "github.com/docker/sandbox-sdk/go"
)

func setVariables(t *testing.T, values map[string]string) {
	t.Helper()
	for _, name := range []string{"EXAMPLES_SOCKET", "EXAMPLES_LOCAL", "DOCKER_API_TOKEN_CMD", "DOCKER_API_TOKEN", "DOCKER_API_USERNAME", "DOCKER_API_PAT", "DOCKER_API_BASE_URL", "DOCKER_HUB_LOGIN_URL", "XDG_STATE_HOME"} {
		t.Setenv(name, values[name])
	}
	t.Setenv("HOME", t.TempDir())
}

func daemonAddress() string {
	if runtime.GOOS == "windows" {
		return `\\.\pipe\examples-test`
	}
	return "/tmp/examples-test.sock"
}

func TestNewClientDialsTheAddressInExamplesSocketEvenWithExamplesLocalSet(t *testing.T) {
	setVariables(t, map[string]string{"EXAMPLES_SOCKET": "relative.sock", "EXAMPLES_LOCAL": "1"})

	_, err := environment.NewClient()

	if err == nil || !strings.Contains(err.Error(), `WithSocketPath "relative.sock"`) {
		t.Fatalf("error = %v, want WithSocketPath refusing relative.sock", err)
	}
}

func TestNewClientBuildsALocalClientWithoutCredentialsWhenExamplesLocalIsSet(t *testing.T) {
	setVariables(t, map[string]string{"EXAMPLES_LOCAL": "1"})

	if _, err := environment.NewClient(); err != nil {
		t.Fatalf("NewClient: %v", err)
	}
}

func TestNewClientWithCloudOptionsCallsTheHostedAPIThroughTheCloudOnlyOptions(t *testing.T) {
	var mu sync.Mutex
	var received []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		received = append(received, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"actions":{}}`))
	}))
	t.Cleanup(server.Close)
	setVariables(t, map[string]string{"DOCKER_API_TOKEN": "t", "DOCKER_API_BASE_URL": server.URL})

	client, err := environment.NewClientWithCloudOptions([]sandbox.CloudOption{sandbox.WithHTTPClient(server.Client())})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = client.Features.Get(context.Background())

	mu.Lock()
	defer mu.Unlock()
	if len(received) == 0 || received[0] != "GET /v0/features Bearer t" {
		t.Fatalf("requests = %q, want GET /v0/features with the token first", received)
	}
}

func TestNewClientPassesTheSharedOptionsToEitherServer(t *testing.T) {
	cases := map[string]map[string]string{
		"EXAMPLES_SOCKET": {"EXAMPLES_SOCKET": daemonAddress()},
		"EXAMPLES_LOCAL":  {"EXAMPLES_LOCAL": "1"},
		"hosted API":      {"DOCKER_API_TOKEN": "t"},
	}
	for name, variables := range cases {
		t.Run(name, func(t *testing.T) {
			setVariables(t, variables)

			_, err := environment.NewClient(sandbox.WithPollInterval(-time.Second))

			if err == nil || !strings.Contains(err.Error(), "WithPollInterval") {
				t.Fatalf("error = %v, want one naming WithPollInterval", err)
			}
		})
	}
}

func TestNewClientNamesTheCredentialVariablesWhenNoneIsSet(t *testing.T) {
	setVariables(t, nil)

	_, err := environment.NewClient()

	if err == nil || !strings.Contains(err.Error(), "DOCKER_API_TOKEN_CMD") {
		t.Fatalf("error = %v, want one naming the credential variables", err)
	}
}
