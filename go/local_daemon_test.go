package sandbox_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func socketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sdk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func serveOnUnixSocket(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	skipOnWindows(t)
	socket := filepath.Join(socketDir(t), "api.sock")
	listenAndServe(t, socket, handler)
	return socket
}

func listenAndServe(t *testing.T, socket string, handler http.HandlerFunc) (accepted func() int64) {
	t.Helper()
	skipOnWindows(t)
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	var connections atomic.Int64
	server := httptest.NewUnstartedServer(handler)
	_ = server.Listener.Close()
	server.Listener = listener
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.Start()
	t.Cleanup(server.Close)
	return connections.Load
}

func firstConnectionBytes(t *testing.T) (socket string, received <-chan []byte) {
	t.Helper()
	skipOnWindows(t)
	socket = filepath.Join(socketDir(t), "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	bytes := make(chan []byte, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		got, _ := io.ReadAll(conn)
		bytes <- got
	}()
	return socket, bytes
}

func recordingDaemon(t *testing.T, serve func(*testing.T, http.HandlerFunc) string) (address string, seen func() []string) {
	t.Helper()
	var mu sync.Mutex
	var requests []string
	address = serve(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.Host+r.URL.Path+" auth="+r.Header.Get("Authorization")+" ua="+r.Header.Get("User-Agent"))
		mu.Unlock()
		serveFeatures(w, r)
	})
	return address, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), requests...)
	}
}

func localDaemonClient(t *testing.T, socket string, opts ...sandbox.LocalOption) *sandbox.Client {
	t.Helper()
	client, err := sandbox.NewLocalClient(append([]sandbox.LocalOption{sandbox.WithSocketPath(socket)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func skipUnlessWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("the local daemon's named pipe exists only on Windows")
	}
}

func skipOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("on Windows the local daemon is a named pipe; this test serves or names a Unix socket")
	}
}

func TestWithSocketPathRejectsAPathThatIsNotAbsolute(t *testing.T) {
	skipOnWindows(t)
	for name, path := range map[string]string{"relative": "api.sock", "empty": ""} {
		t.Run(name, func(t *testing.T) {
			_, err := sandbox.NewLocalClient(sandbox.WithSocketPath(path))
			if err == nil || !strings.Contains(err.Error(), "absolute") {
				t.Fatalf("error = %v, want one naming an absolute path", err)
			}
		})
	}
}

func TestWithSocketPathRefusesANamedPipe(t *testing.T) {
	skipOnWindows(t)
	for name, path := range map[string]string{
		"backslashes":     `\\.\pipe\docker_kaname_sandboxd`,
		"forward slashes": "//./pipe/docker_kaname_sandboxd",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := sandbox.NewLocalClient(sandbox.WithSocketPath(path))
			if err == nil || !strings.Contains(err.Error(), "named pipe") {
				t.Fatalf("error = %v, want one naming a named pipe", err)
			}
		})
	}
}

func TestLocalDaemonRequestsReachTheSocketWithoutAuthorization(t *testing.T) {
	socket, seen := recordingDaemon(t, serveOnUnixSocket)

	callFeatures(t, localDaemonClient(t, socket), 1)

	if got, want := seen(), []string{"GET localhost/v0/features auth= ua=" + wantUserAgent()}; !reflect.DeepEqual(got, want) {
		t.Fatalf("requests = %q, want %q", got, want)
	}
}

func TestLocalDaemonClientSendsIfMatchOnlyUnderConcurrencyChecks(t *testing.T) {
	cases := map[string]struct {
		opts        []sandbox.LocalOption
		wantIfMatch string
	}{
		"with concurrency checks":    {[]sandbox.LocalOption{sandbox.WithConcurrencyChecks()}, `"e1"`},
		"without concurrency checks": {nil, ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			ifMatch := make(chan string, 1)
			socket := serveOnUnixSocket(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/v0/features":
					writeJSON(w, http.StatusOK, sliceFeaturesJSON)
				case r.Method == http.MethodPatch:
					ifMatch <- r.Header.Get("If-Match")
					writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e2"))
				default:
					writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e1"))
				}
			})
			client := localDaemonClient(t, socket, c.opts...)
			ctx := context.Background()
			box, err := client.Sandboxes.Get(ctx, "sbx1")
			if err != nil {
				t.Fatal(err)
			}

			if err := box.Update(ctx, sandbox.SandboxPatch{DisplayName: "renamed"}); err != nil {
				t.Fatal(err)
			}

			if got := <-ifMatch; got != c.wantIfMatch {
				t.Fatalf("If-Match = %q, want %q", got, c.wantIfMatch)
			}
		})
	}
}

func TestNewLocalClientDialsTheComputedSocketOnlyOnTheFirstCall(t *testing.T) {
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
	accepted := listenAndServe(t, socket, serveFeatures)

	client, err := sandbox.NewLocalClient()
	if err != nil {
		t.Fatal(err)
	}
	if n := accepted(); n != 0 {
		t.Fatalf("connections after NewLocalClient = %d, want 0", n)
	}
	callFeatures(t, client, 1)

	if n := accepted(); n != 1 {
		t.Fatalf("connections after one call = %d, want 1", n)
	}
}

func TestNewLocalClientComputesTheDefaultAddressWhateverTheEnvironment(t *testing.T) {
	skipOnWindows(t)
	home := socketDir(t)
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", "")
	setRemovedVariables(t)
	socket, err := sandbox.DefaultSocketPathForTest(runtime.GOOS, home, os.Getuid(), os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(socket), 0o700); err != nil {
		t.Fatal(err)
	}
	accepted := listenAndServe(t, socket, serveFeatures)

	client, err := sandbox.NewLocalClient()
	if err != nil {
		t.Fatal(err)
	}
	callFeatures(t, client, 1)

	if n := accepted(); n != 1 {
		t.Fatalf("connections to the default socket = %d, want 1", n)
	}
}

func TestNewLocalClientWithoutAHomeDirectoryIsAnError(t *testing.T) {
	skipOnWindows(t)
	t.Setenv("HOME", "")

	_, err := sandbox.NewLocalClient()

	if err == nil || !containsAll(err.Error(), "home directory", "WithSocketPath") {
		t.Fatalf("error = %v, want one naming the home directory and WithSocketPath", err)
	}
}

func TestNewLocalClientRefusesARelativeXDGStateHome(t *testing.T) {
	skipOnWindows(t)
	if runtime.GOOS == "darwin" {
		t.Skip("macOS ignores XDG_STATE_HOME")
	}
	t.Setenv("HOME", socketDir(t))
	t.Setenv("XDG_STATE_HOME", "state")

	_, err := sandbox.NewLocalClient()

	if err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("error = %v, want one asking for an absolute socket path", err)
	}
}

func TestLocalDaemonNotRunningFailsTheCallNamingTheSocket(t *testing.T) {
	cases := map[string]func(t *testing.T, socket string){
		"no socket": func(*testing.T, string) {},
		"nothing listening on the path": func(t *testing.T, socket string) {
			if err := os.WriteFile(socket, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, prepare := range cases {
		t.Run(name, func(t *testing.T) {
			skipOnWindows(t)
			socket := filepath.Join(socketDir(t), "api.sock")
			prepare(t, socket)
			client := localDaemonClient(t, socket, sandbox.WithRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 1}))

			_, err := client.Features.Get(context.Background())

			if err == nil || !strings.Contains(err.Error(), "the local daemon is not running at "+socket) {
				t.Fatalf("error = %v, want one saying the local daemon is not running at %s", err, socket)
			}
		})
	}
}

func TestDefaultSocketPathFollowsTheDaemonLayout(t *testing.T) {
	linuxHome := func(bytes int) string { return "/home/" + strings.Repeat("a", bytes-len("/home/")) }
	macHome := func(bytes int) string { return "/Users/" + strings.Repeat("a", bytes-len("/Users/")) }
	multibyteHome := "/home/" + strings.Repeat("é", 23)
	const (
		linuxState = "/.local/state/sandboxes/sandboxes/sandboxd/sandboxd.sock"
		macState   = "/Library/Application Support/com.docker.sandboxes/sandboxes/sandboxd/sandboxd.sock"
		runAlias   = "/.sbx/run/d/sandboxd.sock"
		tmpAlias   = "/tmp/sboxd-1000-sandboxes/sandboxd.sock"
	)
	xdg := map[string]string{"XDG_STATE_HOME": "/var/state"}
	cases := map[string]struct {
		goos, home string
		env        map[string]string
		want       string
	}{
		"Linux state directory":                                           {"linux", "/home/alice", nil, "/home/alice" + linuxState},
		"Linux state directory under XDG_STATE_HOME":                      {"linux", "/home/alice", xdg, "/var/state/sandboxes/sandboxes/sandboxd/sandboxd.sock"},
		"Linux relative XDG_STATE_HOME is used as given":                  {"linux", "/home/alice", map[string]string{"XDG_STATE_HOME": "state"}, "state/sandboxes/sandboxes/sandboxd/sandboxd.sock"},
		"macOS state directory ignores XDG_STATE_HOME":                    {"darwin", "/Users/alice", xdg, "/Users/alice" + macState},
		"Linux path of 107 bytes is kept":                                 {"linux", linuxHome(51), nil, linuxHome(51) + linuxState},
		"Linux path of 108 bytes uses the run directory alias":            {"linux", linuxHome(52), nil, linuxHome(52) + runAlias},
		"macOS path of 103 bytes is kept":                                 {"darwin", macHome(21), nil, macHome(21) + macState},
		"macOS path of 104 bytes uses the run directory alias":            {"darwin", macHome(22), nil, macHome(22) + runAlias},
		"lengths are counted in bytes":                                    {"linux", multibyteHome, nil, multibyteHome + runAlias},
		"Linux run directory alias with a containerd socket of 104 bytes": {"linux", linuxHome(60), nil, linuxHome(60) + runAlias},
		"Linux containerd socket of 105 bytes moves the alias to tmp":     {"linux", linuxHome(61), nil, tmpAlias},
		"macOS run directory alias with a containerd socket of 103 bytes": {"darwin", macHome(59), nil, macHome(59) + runAlias},
		"macOS containerd socket of 104 bytes moves the alias to tmp":     {"darwin", macHome(60), nil, tmpAlias},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := sandbox.DefaultSocketPathForTest(c.goos, c.home, 1000, func(name string) string { return c.env[name] })

			if err != nil || got != c.want {
				t.Fatalf("socket = %q, %v; want %q", got, err, c.want)
			}
		})
	}
}

func TestLocalDaemonServedByTheCallerIsAccepted(t *testing.T) {
	socket, seen := recordingDaemon(t, serveOnUnixSocket)
	var checks atomic.Int64
	client := localDaemonClient(t, socket, sandbox.WithExpectedDaemonUIDForTest(func() int {
		checks.Add(1)
		return os.Geteuid()
	}))

	callFeatures(t, client, 1)

	if checks.Load() != 1 || len(seen()) != 1 {
		t.Fatalf("connections checked = %d, requests = %q, want one of each", checks.Load(), seen())
	}
}

func TestLocalDaemonServedByAnotherUserIsRefusedBeforeAnyByteIsSent(t *testing.T) {
	socket, received := firstConnectionBytes(t)
	var checks atomic.Int64
	client := localDaemonClient(t, socket, sandbox.WithExpectedDaemonUIDForTest(func() int {
		checks.Add(1)
		return os.Geteuid() + 1
	}))

	_, err := client.Features.Get(context.Background())

	if err == nil {
		t.Fatal("expected an error")
	}
	if got := receive(t, received); len(got) != 0 {
		t.Fatalf("the daemon received %q, want nothing", got)
	}
	if checks.Load() != 1 {
		t.Fatalf("connections checked = %d, want 1: a refused daemon is not retried", checks.Load())
	}
}

func TestLocalDaemonServedByAnotherUserErrorNamesTheSocket(t *testing.T) {
	socket, _ := firstConnectionBytes(t)
	client := localDaemonClient(t, socket, sandbox.WithExpectedDaemonUIDForTest(func() int { return os.Geteuid() + 1 }))

	_, err := client.Features.Get(context.Background())

	if want := "the local daemon at " + socket + " is served by another user: "; err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want one containing %q", err, want)
	}
}

func TestLocalDaemonThatCannotBeVerifiedIsRefusedBeforeAnyByteIsSent(t *testing.T) {
	socket, received := firstConnectionBytes(t)
	var checks atomic.Int64
	client := localDaemonClient(t, socket, sandbox.WithExpectedDaemonUIDForTest(func() int {
		checks.Add(1)
		return -1
	}))

	_, err := client.Features.Get(context.Background())

	if want := "the local daemon at " + socket + " could not be verified: "; err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want one containing %q", err, want)
	}
	if got := receive(t, received); len(got) != 0 {
		t.Fatalf("the daemon received %q, want nothing", got)
	}
	if checks.Load() != 1 {
		t.Fatalf("connections checked = %d, want 1", checks.Load())
	}
}

func TestLocalDaemonSymlinkToTheCallersOwnSocketIsAccepted(t *testing.T) {
	socket, seen := recordingDaemon(t, serveOnUnixSocket)
	link := filepath.Join(socketDir(t), "link.sock")
	if err := os.Symlink(socket, link); err != nil {
		t.Fatal(err)
	}

	callFeatures(t, localDaemonClient(t, link), 1)

	if len(seen()) != 1 {
		t.Fatalf("requests = %q, want one", seen())
	}
}

func TestLocalClientAddressOnEachOperatingSystem(t *testing.T) {
	cases := map[string]struct {
		goos, home string
		opts       []sandbox.LocalOption
		want       string
		wantErr    []string
	}{
		"Windows default is the default instance's pipe":                  {goos: "windows", home: `C:\Users\alice`, want: `\\.\pipe\docker_kaname_sandboxd`},
		"Windows default needs no home directory":                         {goos: "windows", want: `\\.\pipe\docker_kaname_sandboxd`},
		"Windows option with backslashes":                                 {goos: "windows", opts: []sandbox.LocalOption{sandbox.WithSocketPath(`\\.\pipe\other`)}, want: `\\.\pipe\other`},
		"Windows option with forward slashes is dialled with backslashes": {goos: "windows", opts: []sandbox.LocalOption{sandbox.WithSocketPath("//./pipe/other")}, want: `\\.\pipe\other`},
		"Windows refuses a Unix socket path in the option":                {goos: "windows", opts: []sandbox.LocalOption{sandbox.WithSocketPath("/tmp/api.sock")}, wantErr: []string{"WithSocketPath", "named pipe"}},
		"Windows refuses a file path in the option":                       {goos: "windows", opts: []sandbox.LocalOption{sandbox.WithSocketPath(`C:\Users\alice\sandboxd.sock`)}, wantErr: []string{"WithSocketPath", "named pipe"}},
		"Linux refuses a pipe in the option":                              {goos: "linux", home: "/home/alice", opts: []sandbox.LocalOption{sandbox.WithSocketPath(`\\.\pipe\other`)}, wantErr: []string{"WithSocketPath", "Unix socket"}},
		"macOS refuses a pipe in the option":                              {goos: "darwin", home: "/Users/alice", opts: []sandbox.LocalOption{sandbox.WithSocketPath("//./pipe/other")}, wantErr: []string{"WithSocketPath", "Unix socket"}},
		"FreeBSD refuses a Unix socket":                                   {goos: "freebsd", home: "/home/alice", opts: []sandbox.LocalOption{sandbox.WithSocketPath("/run/api.sock")}, wantErr: []string{"WithSocketPath", "cannot read the UID"}},
		"Windows refuses an empty pipe name with backslashes":             {goos: "windows", opts: []sandbox.LocalOption{sandbox.WithSocketPath(`\\.\pipe\`)}, wantErr: []string{"WithSocketPath", "no separator"}},
		"Windows refuses an empty pipe name with forward slashes":         {goos: "windows", opts: []sandbox.LocalOption{sandbox.WithSocketPath("//./pipe/")}, wantErr: []string{"WithSocketPath", "no separator"}},
		"Windows refuses a pipe name with a backslash":                    {goos: "windows", opts: []sandbox.LocalOption{sandbox.WithSocketPath(`\\.\pipe\a\b`)}, wantErr: []string{"WithSocketPath", "no separator"}},
		"Windows refuses a pipe name with a forward slash":                {goos: "windows", opts: []sandbox.LocalOption{sandbox.WithSocketPath("//./pipe/a/b")}, wantErr: []string{"WithSocketPath", "no separator"}},
		"Windows refuses a pipe path that leaves the pipe namespace":      {goos: "windows", opts: []sandbox.LocalOption{sandbox.WithSocketPath(`\\.\pipe\..\UNC\server\pipe\x`)}, wantErr: []string{"WithSocketPath", "no separator"}},
		"Windows refuses a remote pipe":                                   {goos: "windows", opts: []sandbox.LocalOption{sandbox.WithSocketPath(`\\server\pipe\x`)}, wantErr: []string{"WithSocketPath", "named pipe"}},
		"Windows refuses a pipe in the Win32 file namespace":              {goos: "windows", opts: []sandbox.LocalOption{sandbox.WithSocketPath(`\\?\pipe\x`)}, wantErr: []string{"WithSocketPath", "named pipe"}},
		"macOS default is the computed socket":                            {goos: "darwin", home: "/Users/alice", want: "/Users/alice/Library/Application Support/com.docker.sandboxes/sandboxes/sandboxd/sandboxd.sock"},
		"FreeBSD refuses the default socket":                              {goos: "freebsd", home: "/home/alice", wantErr: []string{"the local daemon's default socket", "cannot read the UID"}},
		"Linux option is the socket path":                                 {goos: "linux", home: "/home/alice", opts: []sandbox.LocalOption{sandbox.WithSocketPath("/run/api.sock")}, want: "/run/api.sock"},
		"Linux default is the computed socket":                            {goos: "linux", home: "/home/alice", want: "/home/alice/.local/state/sandboxes/sandboxes/sandboxd/sandboxd.sock"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := sandbox.LocalDaemonAddressForTest(c.goos, c.home, 1000, func(string) string { return "" }, c.opts...)

			if c.wantErr != nil {
				if err == nil || !containsAll(err.Error(), c.wantErr...) {
					t.Fatalf("error = %v, want one naming %q", err, c.wantErr)
				}
				return
			}
			if err != nil || got != c.want {
				t.Fatalf("address = %q, %v; want %q", got, err, c.want)
			}
		})
	}
}

func TestVerifyPipeServerIdentity(t *testing.T) {
	const (
		pipe   = `\\.\pipe\docker_kaname_sandboxd`
		caller = "user"
	)
	failure := errors.New("inspection failed")
	cases := []struct {
		name                string
		owner, server       string
		ownerErr, serverErr error
		want                string
		serverCalls         int
	}{
		{name: "same user", owner: "user", server: "user", serverCalls: 1},
		{name: "foreign owner", owner: "foreign", server: "user", want: "is served by another user"},
		{name: "missing owner", want: "could not be verified"},
		{name: "owner API failure", ownerErr: failure, want: "could not be verified"},
		{name: "foreign process", owner: "user", server: "foreign", want: "is served by another user", serverCalls: 1},
		{name: "missing process user", owner: "user", want: "could not be verified", serverCalls: 1},
		{name: "process API failure", owner: "user", serverErr: failure, want: "could not be verified", serverCalls: 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			serverCalls := 0
			err := sandbox.VerifyPipeServerIdentityForTest(pipe, caller,
				func() (string, error) { return c.owner, c.ownerErr },
				func() (string, error) { serverCalls++; return c.server, c.serverErr })

			if c.want == "" && err != nil {
				t.Fatalf("error = %v, want none", err)
			}
			if c.want != "" && (err == nil || !strings.HasPrefix(err.Error(), "the local daemon at "+pipe+" "+c.want)) {
				t.Fatalf("error = %v, want one starting with the local daemon at %s %s", err, pipe, c.want)
			}
			if (c.ownerErr != nil || c.serverErr != nil) && !errors.Is(err, failure) {
				t.Fatalf("error = %v, want it to wrap the inspection failure", err)
			}
			if serverCalls != c.serverCalls {
				t.Fatalf("server process read %d times, want %d", serverCalls, c.serverCalls)
			}
		})
	}
}

func TestLocalDaemonRequestsReachThePipeWithoutAuthorization(t *testing.T) {
	skipUnlessWindows(t)
	pipe, seen := recordingDaemon(t, serveOnNamedPipe)

	callFeatures(t, localDaemonClient(t, pipe), 1)

	if got, want := seen(), []string{"GET localhost/v0/features auth= ua=" + wantUserAgent()}; !reflect.DeepEqual(got, want) {
		t.Fatalf("requests = %q, want %q", got, want)
	}
}

func TestLocalDaemonNotRunningFailsTheCallNamingThePipe(t *testing.T) {
	skipUnlessWindows(t)
	pipe := randomPipePath(t)
	client := localDaemonClient(t, pipe, sandbox.WithRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 1}))

	_, err := client.Features.Get(context.Background())

	if err == nil || !strings.Contains(err.Error(), "the local daemon is not running at "+pipe) {
		t.Fatalf("error = %v, want one saying the local daemon is not running at %s", err, pipe)
	}
}

func randomPipePath(t *testing.T) string {
	t.Helper()
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	return `\\.\pipe\sdk-test-` + hex.EncodeToString(suffix[:])
}
