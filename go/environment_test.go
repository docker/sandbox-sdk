package sandbox_test

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode"

	sandbox "github.com/docker/sandbox-sdk/go"
)

var appVariables = sandbox.EnvironmentVariables{
	LocalDaemon:  "APP_LOCAL",
	SocketPath:   "APP_SOCKET",
	APIBaseURL:   "APP_API_BASE_URL",
	HubLoginURL:  "APP_HUB_LOGIN_URL",
	CommandToken: "APP_TOKEN_CMD",
	StaticToken:  "APP_TOKEN",
	PATUsername:  "APP_USERNAME",
	PAT:          "APP_PAT",
}

func setAppVariables(t *testing.T, values map[string]string) {
	t.Helper()
	for _, name := range []string{"APP_LOCAL", "APP_SOCKET", "APP_API_BASE_URL", "APP_HUB_LOGIN_URL", "APP_TOKEN_CMD", "APP_TOKEN", "APP_USERNAME", "APP_PAT"} {
		t.Setenv(name, values[name])
	}
}

func tokenCommand(t *testing.T, format string) string {
	t.Helper()
	if strings.ContainsFunc(os.Args[0], unicode.IsSpace) {
		t.Skip("the test binary's path contains whitespace, which a token command variable, split on whitespace, cannot hold")
	}
	return fmt.Sprintf(format, os.Args[0])
}

func serveOnTheDefaultSocket(t *testing.T) (accepted func() int64) {
	t.Helper()
	skipOnWindows(t)
	home := socketDir(t)
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", "")
	socket, err := sandbox.DefaultSocketPathForTest(runtime.GOOS, home, os.Getuid(), os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(socket), 0o700); err != nil {
		t.Fatal(err)
	}
	return listenAndServe(t, socket, serveFeatures)
}

type refusingTransport struct{}

func (refusingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("the client of WithHTTPClient was used")
}

func TestNewClientFromEnvironmentDialsTheSocketVariableAheadOfEveryOtherVariable(t *testing.T) {
	socket, seen := recordingDaemon(t, serveOnUnixSocket)
	setAppVariables(t, map[string]string{
		"APP_SOCKET": socket, "APP_LOCAL": "false", "APP_API_BASE_URL": "https://hostile.example.com",
		"APP_TOKEN_CMD": "false", "APP_TOKEN": "hostile-token", "APP_USERNAME": "hostile", "APP_PAT": "hostile-pat",
	})

	client, err := sandbox.NewClientFromEnvironment(appVariables)
	if err != nil {
		t.Fatal(err)
	}
	callFeatures(t, client, 1)

	if got, want := seen(), []string{"GET localhost/v0/features auth= ua=" + wantUserAgent()}; !reflect.DeepEqual(got, want) {
		t.Fatalf("requests = %q, want %q", got, want)
	}
}

func TestNewClientFromEnvironmentDialsTheDefaultSocketWhenTheLocalDaemonVariableIsTrue(t *testing.T) {
	accepted := serveOnTheDefaultSocket(t)
	setAppVariables(t, map[string]string{"APP_LOCAL": "true", "APP_TOKEN": "hostile-token", "APP_API_BASE_URL": "https://hostile.example.com"})

	client, err := sandbox.NewClientFromEnvironment(appVariables)
	if err != nil {
		t.Fatal(err)
	}
	callFeatures(t, client, 1)

	if n := accepted(); n != 1 {
		t.Fatalf("connections to the default socket = %d, want 1", n)
	}
}

func TestNewClientFromEnvironmentLeavesWithHTTPClientOutOfTheDefaultSocket(t *testing.T) {
	accepted := serveOnTheDefaultSocket(t)
	setAppVariables(t, map[string]string{"APP_LOCAL": "1"})

	client, err := sandbox.NewClientFromEnvironment(appVariables, sandbox.WithHTTPClient(&http.Client{Transport: refusingTransport{}}))
	if err != nil {
		t.Fatal(err)
	}
	callFeatures(t, client, 1)

	if n := accepted(); n != 1 {
		t.Fatalf("connections to the default socket = %d, want 1", n)
	}
}

func TestNewClientFromEnvironmentPointsAtTheSocketVariableWithoutAHomeDirectory(t *testing.T) {
	skipOnWindows(t)
	cases := map[string]struct {
		variables sandbox.EnvironmentVariables
		want      string
	}{
		"socket variable named": {appVariables, "sandbox: the local daemon's default socket needs a home directory (HOME); set APP_SOCKET to the daemon's socket instead"},
		"no socket variable":    {sandbox.EnvironmentVariables{LocalDaemon: "APP_LOCAL"}, "sandbox: the local daemon's default socket needs a home directory (HOME)"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			setAppVariables(t, map[string]string{"APP_LOCAL": "1"})
			t.Setenv("HOME", "")

			_, err := sandbox.NewClientFromEnvironment(c.variables)

			if err == nil || err.Error() != c.want {
				t.Fatalf("error = %v, want %q", err, c.want)
			}
		})
	}
}

func TestNewClientFromEnvironmentLeavesWithHTTPClientOutOfTheSocketVariable(t *testing.T) {
	socket, seen := recordingDaemon(t, serveOnUnixSocket)
	setAppVariables(t, map[string]string{"APP_SOCKET": socket})

	client, err := sandbox.NewClientFromEnvironment(appVariables, sandbox.WithHTTPClient(&http.Client{Transport: refusingTransport{}}))
	if err != nil {
		t.Fatal(err)
	}
	callFeatures(t, client, 1)

	if got := len(seen()); got != 1 {
		t.Fatalf("requests on the socket = %d, want 1", got)
	}
}

func TestNewClientFromEnvironmentTreatsAFalseLocalDaemonVariableAsTheHostedAPI(t *testing.T) {
	api, bearer := bearerRecorder(t)
	setAppVariables(t, map[string]string{"APP_LOCAL": "0", "APP_TOKEN": "static-token", "APP_API_BASE_URL": api.URL})

	client, err := sandbox.NewClientFromEnvironment(appVariables, sandbox.WithHTTPClient(api.Client()))
	if err != nil {
		t.Fatal(err)
	}
	callFeatures(t, client, 1)

	if *bearer != "Bearer static-token" {
		t.Fatalf("Authorization = %q, want Bearer static-token", *bearer)
	}
}

func TestNewClientFromEnvironmentTakesTheFirstCredentialSet(t *testing.T) {
	jwt := fakeJWT(time.Now().Add(time.Hour))
	hub := newHub(t, http.StatusOK, jwt, nil)
	commandEnv(t, "print", "command-token")
	command := tokenCommand(t, "%s -test.run=^$")
	cases := map[string]struct {
		variables  map[string]string
		wantBearer string
	}{
		"the token command first": {map[string]string{"APP_TOKEN_CMD": command, "APP_TOKEN": "static-token", "APP_USERNAME": "robot", "APP_PAT": "pat-secret"}, "Bearer command-token"},
		"then the token":          {map[string]string{"APP_TOKEN": "static-token", "APP_USERNAME": "robot", "APP_PAT": "pat-secret"}, "Bearer static-token"},
		"then the PAT":            {map[string]string{"APP_USERNAME": "robot", "APP_PAT": "pat-secret"}, "Bearer " + jwt},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			api, bearer := bearerRecorder(t)
			c.variables["APP_API_BASE_URL"] = api.URL
			c.variables["APP_HUB_LOGIN_URL"] = hub.URL + "/v2/auth/token"
			setAppVariables(t, c.variables)

			client, err := sandbox.NewClientFromEnvironment(appVariables, sandbox.WithHTTPClient(api.Client()))
			if err != nil {
				t.Fatal(err)
			}
			callFeatures(t, client, 1)

			if *bearer != c.wantBearer {
				t.Fatalf("Authorization = %q, want %q", *bearer, c.wantBearer)
			}
		})
	}
}

func TestNewClientFromEnvironmentRunsTheTokenCommandSplitOnWhitespace(t *testing.T) {
	commandEnv(t, "print", "command-token")
	api, bearer := bearerRecorder(t)
	setAppVariables(t, map[string]string{"APP_TOKEN_CMD": tokenCommand(t, "  %s\t -test.run=^$  "), "APP_API_BASE_URL": api.URL})

	client, err := sandbox.NewClientFromEnvironment(appVariables, sandbox.WithHTTPClient(api.Client()))
	if err != nil {
		t.Fatal(err)
	}
	callFeatures(t, client, 1)

	if *bearer != "Bearer command-token" {
		t.Fatalf("Authorization = %q, want Bearer command-token", *bearer)
	}
}

func TestNewClientFromEnvironmentTargetsProductionWithoutEndpointVariables(t *testing.T) {
	cases := map[string]struct {
		variables map[string]string
		want      func(jwt string) []string
	}{
		"token": {map[string]string{"APP_TOKEN": "static-token"}, func(string) []string {
			return []string{"GET https://public-api.docker.com/v0/features auth=Bearer static-token"}
		}},
		"PAT": {map[string]string{"APP_USERNAME": "robot", "APP_PAT": "pat-secret"}, func(jwt string) []string {
			return []string{"POST https://hub.docker.com/v2/auth/token auth=", "GET https://public-api.docker.com/v0/features auth=Bearer " + jwt}
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			setAppVariables(t, c.variables)
			transport := &recordingTransport{loginToken: fakeJWT(time.Now().Add(time.Hour))}

			client, err := sandbox.NewClientFromEnvironment(appVariables, sandbox.WithHTTPClient(&http.Client{Transport: transport}))
			if err != nil {
				t.Fatal(err)
			}
			callFeatures(t, client, 1)

			assertRequests(t, transport.seen(), c.want(transport.loginToken))
		})
	}
}

func TestNewClientFromEnvironmentTargetsTheEndpointVariables(t *testing.T) {
	setAppVariables(t, map[string]string{
		"APP_USERNAME": "robot", "APP_PAT": "pat-secret",
		"APP_API_BASE_URL": "https://api.example.com", "APP_HUB_LOGIN_URL": "https://hub.example.com/v2/auth/token",
	})
	transport := &recordingTransport{loginToken: fakeJWT(time.Now().Add(time.Hour))}

	client, err := sandbox.NewClientFromEnvironment(appVariables, sandbox.WithHTTPClient(&http.Client{Transport: transport}))
	if err != nil {
		t.Fatal(err)
	}
	callFeatures(t, client, 1)

	assertRequests(t, transport.seen(), []string{
		"POST https://hub.example.com/v2/auth/token auth=",
		"GET https://api.example.com/v0/features auth=Bearer " + transport.loginToken,
	})
}

func TestNewClientFromEnvironmentReadsNoVariableTheApplicationLeavesUnnamed(t *testing.T) {
	setAppVariables(t, map[string]string{
		"APP_LOCAL": "1", "APP_SOCKET": "/hostile/sandboxd.sock", "APP_API_BASE_URL": "https://hostile.example.com",
		"APP_TOKEN_CMD": "false", "APP_TOKEN": "hostile-token", "APP_USERNAME": "robot", "APP_PAT": "pat-secret",
	})
	transport := &recordingTransport{loginToken: fakeJWT(time.Now().Add(time.Hour))}

	client, err := sandbox.NewClientFromEnvironment(sandbox.EnvironmentVariables{PATUsername: "APP_USERNAME", PAT: "APP_PAT"}, sandbox.WithHTTPClient(&http.Client{Transport: transport}))
	if err != nil {
		t.Fatal(err)
	}
	callFeatures(t, client, 1)

	assertRequests(t, transport.seen(), []string{
		"POST https://hub.docker.com/v2/auth/token auth=",
		"GET https://public-api.docker.com/v0/features auth=Bearer " + transport.loginToken,
	})
}

func TestNewClientFromEnvironmentPassesTheSharedOptionsToEitherServer(t *testing.T) {
	socketPath := "/tmp/app-test.sock"
	if runtime.GOOS == "windows" {
		socketPath = `\\.\pipe\app-test`
	}
	cases := map[string]map[string]string{
		"socket variable":       {"APP_SOCKET": socketPath},
		"local daemon variable": {"APP_LOCAL": "1"},
		"hosted API":            {"APP_TOKEN": "static-token"},
	}
	for name, variables := range cases {
		t.Run(name, func(t *testing.T) {
			setAppVariables(t, variables)
			t.Setenv("HOME", socketDir(t))

			_, err := sandbox.NewClientFromEnvironment(appVariables, sandbox.WithPollInterval(-time.Second))

			if err == nil || !strings.Contains(err.Error(), "WithPollInterval") {
				t.Fatalf("error = %v, want one naming WithPollInterval", err)
			}
		})
	}
}

func TestNewClientFromEnvironmentErrorsNameTheVariablesAndNoValue(t *testing.T) {
	cases := map[string]struct {
		variables map[string]string
		want      []string
	}{
		"username without PAT":              {map[string]string{"APP_USERNAME": "robot"}, []string{"APP_USERNAME is set but APP_PAT is not"}},
		"PAT without username":              {map[string]string{"APP_PAT": "pat-secret"}, []string{"APP_PAT is set but APP_USERNAME is not"}},
		"no credentials":                    {nil, []string{"no credentials: set APP_TOKEN_CMD, APP_TOKEN, or APP_USERNAME with APP_PAT"}},
		"Hub login URL without base":        {map[string]string{"APP_TOKEN": "token-secret", "APP_HUB_LOGIN_URL": "https://hub.example.com/v2/auth/token"}, []string{"APP_HUB_LOGIN_URL is set but APP_API_BASE_URL is not"}},
		"PAT without Hub login URL":         {map[string]string{"APP_USERNAME": "robot", "APP_PAT": "pat-secret", "APP_API_BASE_URL": "https://api.example.com"}, []string{"APP_PAT", "APP_HUB_LOGIN_URL", "APP_API_BASE_URL"}},
		"unix API base URL":                 {map[string]string{"APP_TOKEN": "token-secret", "APP_API_BASE_URL": "unix:///tmp/sandboxd.sock"}, []string{"APP_API_BASE_URL", "APP_LOCAL", "APP_SOCKET"}},
		"npipe API base URL":                {map[string]string{"APP_TOKEN": "token-secret", "APP_API_BASE_URL": "npipe:////./pipe/docker_kaname_sandboxd"}, []string{"APP_API_BASE_URL", "APP_LOCAL", "APP_SOCKET"}},
		"http API base URL":                 {map[string]string{"APP_TOKEN_CMD": "token-command-secret --print", "APP_API_BASE_URL": "http://api.example.com"}, []string{"APP_API_BASE_URL", "https"}},
		"API base URL with user info":       {map[string]string{"APP_TOKEN": "token-secret", "APP_API_BASE_URL": "https://robot:url-secret@api.example.com"}, []string{"APP_API_BASE_URL", "https"}},
		"http Hub login URL":                {map[string]string{"APP_TOKEN": "token-secret", "APP_API_BASE_URL": "https://api.example.com", "APP_HUB_LOGIN_URL": "http://hub.example.com/v2/auth/token"}, []string{"APP_HUB_LOGIN_URL", "https"}},
		"API base URL with an empty query":  {map[string]string{"APP_TOKEN": "token-secret", "APP_API_BASE_URL": "https://api.example.com?"}, []string{"APP_API_BASE_URL", "https"}},
		"Hub login URL with an empty query": {map[string]string{"APP_TOKEN": "token-secret", "APP_API_BASE_URL": "https://api.example.com", "APP_HUB_LOGIN_URL": "https://hub.example.com/v2/auth/token?"}, []string{"APP_HUB_LOGIN_URL", "https"}},
		"local daemon not a boolean":        {map[string]string{"APP_LOCAL": "local-secret"}, []string{"APP_LOCAL", "boolean"}},
		"token command of whitespace":       {map[string]string{"APP_TOKEN_CMD": " \t "}, []string{"APP_TOKEN_CMD"}},
		"socket path that is relative":      {map[string]string{"APP_SOCKET": "relative.sock", "APP_TOKEN": "token-secret"}, []string{"APP_SOCKET"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			setAppVariables(t, c.variables)

			_, err := sandbox.NewClientFromEnvironment(appVariables)

			if err == nil || !containsAll(err.Error(), c.want...) {
				t.Fatalf("error = %v, want one containing %q", err, c.want)
			}
			for name, value := range c.variables {
				if strings.TrimSpace(value) != "" && strings.Contains(err.Error(), value) {
					t.Fatalf("error = %v, which contains the value of %s", err, name)
				}
			}
		})
	}
}

func TestNewClientFromEnvironmentListsOnlyTheCredentialVariablesTheApplicationNames(t *testing.T) {
	cases := map[string]struct {
		variables sandbox.EnvironmentVariables
		want      string
	}{
		"a token and a PAT": {sandbox.EnvironmentVariables{StaticToken: "APP_TOKEN", PATUsername: "APP_USERNAME", PAT: "APP_PAT"}, "no credentials: set APP_TOKEN or APP_USERNAME with APP_PAT"},
		"a token command":   {sandbox.EnvironmentVariables{CommandToken: "APP_TOKEN_CMD"}, "no credentials: set APP_TOKEN_CMD"},
		"none":              {sandbox.EnvironmentVariables{APIBaseURL: "APP_API_BASE_URL"}, "no credentials: the application names no credential variable"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			setAppVariables(t, nil)

			_, err := sandbox.NewClientFromEnvironment(c.variables)

			if err == nil || !strings.HasSuffix(err.Error(), c.want) {
				t.Fatalf("error = %v, want one ending with %q", err, c.want)
			}
		})
	}
}

func TestNewClientFromEnvironmentErrorsSayWhichVariableIsNotNamed(t *testing.T) {
	cases := map[string]struct {
		variables sandbox.EnvironmentVariables
		set       map[string]string
		want      string
	}{
		"local daemon URL, only the local daemon variable named": {
			sandbox.EnvironmentVariables{LocalDaemon: "APP_LOCAL", APIBaseURL: "APP_API_BASE_URL", StaticToken: "APP_TOKEN"},
			map[string]string{"APP_TOKEN": "token-secret", "APP_API_BASE_URL": "unix:///tmp/sandboxd.sock"},
			"sandbox: APP_API_BASE_URL names a local daemon, not the hosted API: set APP_LOCAL instead",
		},
		"local daemon URL, only the socket variable named": {
			sandbox.EnvironmentVariables{SocketPath: "APP_SOCKET", APIBaseURL: "APP_API_BASE_URL", StaticToken: "APP_TOKEN"},
			map[string]string{"APP_TOKEN": "token-secret", "APP_API_BASE_URL": "unix:///tmp/sandboxd.sock"},
			"sandbox: APP_API_BASE_URL names a local daemon, not the hosted API: set APP_SOCKET to its socket or named pipe instead",
		},
		"local daemon URL, no local variable named": {
			sandbox.EnvironmentVariables{APIBaseURL: "APP_API_BASE_URL", StaticToken: "APP_TOKEN"},
			map[string]string{"APP_TOKEN": "token-secret", "APP_API_BASE_URL": "npipe:////./pipe/docker_kaname_sandboxd"},
			"sandbox: APP_API_BASE_URL names a local daemon, not the hosted API",
		},
		"username without a named PAT variable": {
			sandbox.EnvironmentVariables{PATUsername: "APP_USERNAME"},
			map[string]string{"APP_USERNAME": "robot"},
			"sandbox: APP_USERNAME is set but no PAT variable is named",
		},
		"PAT without a named username variable": {
			sandbox.EnvironmentVariables{PAT: "APP_PAT"},
			map[string]string{"APP_PAT": "pat-secret"},
			"sandbox: APP_PAT is set but no PAT username variable is named",
		},
		"Hub login URL without a named API base URL variable": {
			sandbox.EnvironmentVariables{HubLoginURL: "APP_HUB_LOGIN_URL", StaticToken: "APP_TOKEN"},
			map[string]string{"APP_TOKEN": "token-secret", "APP_HUB_LOGIN_URL": "https://hub.example.com/v2/auth/token"},
			"sandbox: APP_HUB_LOGIN_URL is set but no API base URL variable is named",
		},
		"PAT with an API base URL and no named Hub login URL variable": {
			sandbox.EnvironmentVariables{APIBaseURL: "APP_API_BASE_URL", PATUsername: "APP_USERNAME", PAT: "APP_PAT"},
			map[string]string{"APP_USERNAME": "robot", "APP_PAT": "pat-secret", "APP_API_BASE_URL": "https://api.example.com"},
			"sandbox: a PAT from APP_PAT needs a Hub login URL when APP_API_BASE_URL is set, and no Hub login URL variable is named",
		},
		"no credentials, only the username variable named": {
			sandbox.EnvironmentVariables{PATUsername: "APP_USERNAME"},
			nil,
			"sandbox: no credentials: APP_USERNAME is named without a PAT variable, so none can be set",
		},
		"no credentials, a token and only the PAT variable named": {
			sandbox.EnvironmentVariables{StaticToken: "APP_TOKEN", PAT: "APP_PAT"},
			nil,
			"sandbox: no credentials: set APP_TOKEN; APP_PAT is named without a PAT username variable",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			setAppVariables(t, c.set)

			_, err := sandbox.NewClientFromEnvironment(c.variables)

			if err == nil || err.Error() != c.want {
				t.Fatalf("error = %v, want %q", err, c.want)
			}
		})
	}
}
