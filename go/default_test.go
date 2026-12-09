package sandbox_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	sandbox "github.com/docker/sandbox-sdk/go"
)

const defaultClientFeaturesJSON = `{"etag":"rev-1","actions":{` +
	`"feature.get":{"served":true},` +
	`"kit.resolve":{"served":true},` +
	`"sandbox.create":{"served":true},"sandbox.get":{"served":true},"sandbox.list":{"served":true},"sandbox.delete":{"served":true},` +
	`"secret.create":{"served":true,"replay":"optional","secret_types":["token"]},` +
	`"secret.get":{"served":true},"secret.list":{"served":true},"secret.delete":{"served":true,"replay":"unsupported"}},` +
	`"_info":"Features of this deployment."}`

// daemonAtDefaultAddress serves handler at the address the default client computes for a fresh HOME, and makes the next package-level call build it.
func daemonAtDefaultAddress(t *testing.T, handler http.HandlerFunc) (seen func() []string, featureHits func() int) {
	t.Helper()
	skipOnWindows(t)
	home, err := os.MkdirTemp("/tmp", "sdk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", "")
	socket, err := sandbox.DefaultSocketPathForTest(runtime.GOOS, home, os.Getuid(), os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(socket), 0o700); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var requests []string
	var features int
	listenAndServe(t, socket, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v0/features" {
			mu.Lock()
			features++
			mu.Unlock()
			writeJSON(w, http.StatusOK, defaultClientFeaturesJSON)
			return
		}
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path+" auth="+r.Header.Get("Authorization"))
		mu.Unlock()
		handler(w, r)
	})
	sandbox.SetDefaultClient(nil)
	t.Cleanup(func() { sandbox.SetDefaultClient(nil) })
	return func() []string {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(requests)
		}, func() int {
			mu.Lock()
			defer mu.Unlock()
			return features
		}
}

func TestPackageLevelSandboxFunctionsCallTheLocalDaemonAtItsDefaultAddressWithoutCredentials(t *testing.T) {
	seen, _ := daemonAtDefaultAddress(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v0/sandboxes":
			writeJSON(w, http.StatusOK, `{"sandboxes":[{"id":"sbx1","status":"running","display_name":"demo"}],"total_count":1,"_info":"A page."}`)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			createdAs201(w, r)
		}
	})
	ctx := context.Background()

	box, err := sandbox.CreateSandbox(ctx, sandbox.WithDisplayName("demo"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sandbox.GetSandbox(ctx, box.ID()); err != nil {
		t.Fatal(err)
	}
	var listed []string
	for listedBox, err := range sandbox.ListSandboxes(ctx, sandbox.SandboxListOptions{}) {
		if err != nil {
			t.Fatal(err)
		}
		listed = append(listed, listedBox.ID())
	}
	if err := sandbox.DeleteSandbox(ctx, box.ID()); err != nil {
		t.Fatal(err)
	}

	want := []string{
		"POST /v0/sandboxes auth=", "GET /v0/sandboxes/sbx1 auth=",
		"GET /v0/sandboxes/sbx1 auth=",
		"GET /v0/sandboxes auth=",
		"DELETE /v0/sandboxes/sbx1 auth=",
	}
	if got := seen(); !slices.Equal(got, want) || !slices.Equal(listed, []string{"sbx1"}) {
		t.Fatalf("requests = %q, listed = %q; want %q and [sbx1]", got, listed, want)
	}
}

func TestPackageLevelSecretFunctionsCallTheLocalDaemonAtItsDefaultAddressWithoutCredentials(t *testing.T) {
	seen, _ := daemonAtDefaultAddress(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v0/secrets" {
			writeJSON(w, http.StatusOK, secretListJSON(secretJSON("sec1", "e1")))
			return
		}
		serveSecret("e1")(w, r)
	})
	ctx := context.Background()

	secret, err := sandbox.CreateSecret(ctx, "gh", sandbox.TokenMaterial("github", dummyToken))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sandbox.GetSecret(ctx, secret.ID()); err != nil {
		t.Fatal(err)
	}
	var listed []string
	for listedSecret, err := range sandbox.ListSecrets(ctx, sandbox.SecretListOptions{}) {
		if err != nil {
			t.Fatal(err)
		}
		listed = append(listed, listedSecret.ID())
	}
	if err := sandbox.DeleteSecret(ctx, secret.ID()); err != nil {
		t.Fatal(err)
	}

	want := []string{"POST /v0/secrets auth=", "GET /v0/secrets/sec1 auth=", "GET /v0/secrets auth=", "DELETE /v0/secrets/sec1 auth="}
	if got := seen(); !slices.Equal(got, want) || !slices.Equal(listed, []string{"sec1"}) {
		t.Fatalf("requests = %q, listed = %q; want %q and [sec1]", got, listed, want)
	}
}

func TestPackageLevelResolveKitsCallsTheLocalDaemonAtItsDefaultAddressWithoutCredentials(t *testing.T) {
	seen, _ := daemonAtDefaultAddress(t, serveJSON(http.StatusOK, compositionJSON))

	got, err := sandbox.ResolveKits(context.Background(), sandbox.NewSpec(sandbox.WithKit("docker.io/acme/agent:1")))
	if err != nil {
		t.Fatal(err)
	}

	if requests := seen(); !slices.Equal(requests, []string{"POST /v0/kits/resolve auth="}) || len(got.Kits) != 2 || got.Kits[0].Name != "agent" {
		t.Fatalf("requests = %q, kits = %+v; want one resolve on the daemon returning the composition", requests, got.Kits)
	}
}

func TestPackageLevelFunctionsShareOneDefaultClient(t *testing.T) {
	_, featureHits := daemonAtDefaultAddress(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e1"))
	})
	ctx := context.Background()

	for range 2 {
		if _, err := sandbox.GetSandbox(ctx, "sbx1"); err != nil {
			t.Fatal(err)
		}
	}

	if hits := featureHits(); hits != 1 {
		t.Fatalf("features fetched %d times, want once by the one client both calls share", hits)
	}
}

func TestEveryPackageLevelFunctionReturnsTheErrorOfBuildingTheDefaultClient(t *testing.T) {
	skipOnWindows(t)
	t.Setenv("HOME", "")
	sandbox.SetDefaultClient(nil)
	t.Cleanup(func() { sandbox.SetDefaultClient(nil) })
	ctx := context.Background()
	firstOf := func(seq func(func(*sandbox.Sandbox, error) bool)) error {
		for _, err := range seq {
			return err
		}
		return nil
	}
	firstSecretOf := func(seq func(func(*sandbox.Secret, error) bool)) error {
		for _, err := range seq {
			return err
		}
		return nil
	}

	calls := map[string]func() error{
		"CreateSandbox": func() error { _, err := sandbox.CreateSandbox(ctx, sandbox.WithDisplayName("demo")); return err },
		"GetSandbox":    func() error { _, err := sandbox.GetSandbox(ctx, "sbx1"); return err },
		"ListSandboxes": func() error { return firstOf(sandbox.ListSandboxes(ctx, sandbox.SandboxListOptions{})) },
		"DeleteSandbox": func() error { return sandbox.DeleteSandbox(ctx, "sbx1") },
		"ResolveKits":   func() error { _, err := sandbox.ResolveKits(ctx, sandbox.NewSpec()); return err },
		"CreateSecret": func() error {
			_, err := sandbox.CreateSecret(ctx, "gh", sandbox.TokenMaterial("github", dummyToken))
			return err
		},
		"GetSecret":    func() error { _, err := sandbox.GetSecret(ctx, "sec1"); return err },
		"ListSecrets":  func() error { return firstSecretOf(sandbox.ListSecrets(ctx, sandbox.SecretListOptions{})) },
		"DeleteSecret": func() error { return sandbox.DeleteSecret(ctx, "sec1") },
	}
	for name, call := range calls {
		if err := call(); err == nil || !strings.Contains(err.Error(), "HOME") {
			t.Errorf("%s: error = %v, want the default client's error naming HOME", name, err)
		}
	}
}

func TestSetDefaultClientMakesThePackageLevelFunctionsUseIt(t *testing.T) {
	client, log := sandboxClient(t, serveJSON(http.StatusOK, sandboxJSON("sbx1", "running", "e1")))
	sandbox.SetDefaultClient(client)
	t.Cleanup(func() { sandbox.SetDefaultClient(nil) })

	if _, err := sandbox.GetSandbox(context.Background(), "sbx1"); err != nil {
		t.Fatal(err)
	}

	requests := log.all()
	if !slices.Equal(log.lines(), []string{"GET /v0/sandboxes/sbx1"}) || requests[0].header.Get("Authorization") != "Bearer t" {
		t.Fatalf("requests = %v, want GET /v0/sandboxes/sbx1 with the client's bearer", requests)
	}
}

func TestSetDefaultClientWithNilRestoresTheLocalDaemonAtItsDefaultAddress(t *testing.T) {
	seen, _ := daemonAtDefaultAddress(t, serveJSON(http.StatusOK, sandboxJSON("sbx1", "running", "e1")))
	cloud, log := sandboxClient(t, serveJSON(http.StatusOK, sandboxJSON("sbx1", "running", "e1")))
	sandbox.SetDefaultClient(cloud)

	sandbox.SetDefaultClient(nil)
	if _, err := sandbox.GetSandbox(context.Background(), "sbx1"); err != nil {
		t.Fatal(err)
	}

	if got := seen(); !slices.Equal(got, []string{"GET /v0/sandboxes/sbx1 auth="}) || len(log.all()) != 0 {
		t.Fatalf("daemon requests = %q, cloud requests = %v; want the Get on the daemon alone", got, log.all())
	}
}

func TestSetDefaultClientReplacesADefaultClientThatFailedToBuild(t *testing.T) {
	skipOnWindows(t)
	t.Setenv("HOME", "")
	sandbox.SetDefaultClient(nil)
	t.Cleanup(func() { sandbox.SetDefaultClient(nil) })
	ctx := context.Background()
	if _, err := sandbox.GetSandbox(ctx, "sbx1"); err == nil {
		t.Fatal("Get succeeded without HOME, want the default client's error")
	}
	client, _ := sandboxClient(t, serveJSON(http.StatusOK, sandboxJSON("sbx1", "running", "e1")))

	sandbox.SetDefaultClient(client)
	_, err := sandbox.GetSandbox(ctx, "sbx1")

	if err != nil {
		t.Fatalf("Get after SetDefaultClient: %v", err)
	}
}
