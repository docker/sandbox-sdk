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
	`"sandbox.create":{"served":true},"sandbox.get":{"served":true}},` +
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

func TestCreateCallsTheLocalDaemonAtItsDefaultAddressWithoutCredentials(t *testing.T) {
	seen, _ := daemonAtDefaultAddress(t, createdAs201)

	box, err := sandbox.Create(context.Background(), sandbox.WithDisplayName("demo"))
	if err != nil {
		t.Fatal(err)
	}

	want := []string{"POST /v0/sandboxes auth=", "GET /v0/sandboxes/sbx1 auth="}
	if got := seen(); !slices.Equal(got, want) || box.ID() != "sbx1" {
		t.Fatalf("requests = %q, id = %q; want %q and sbx1", got, box.ID(), want)
	}
}

func TestCreateCallsShareOneDefaultClient(t *testing.T) {
	_, featureHits := daemonAtDefaultAddress(t, createdAs201)
	ctx := context.Background()

	for range 2 {
		if _, err := sandbox.Create(ctx, sandbox.WithDisplayName("demo")); err != nil {
			t.Fatal(err)
		}
	}

	if hits := featureHits(); hits != 1 {
		t.Fatalf("features fetched %d times, want once by the one client both calls share", hits)
	}
}

func TestCreateReturnsTheErrorOfBuildingTheDefaultClient(t *testing.T) {
	skipOnWindows(t)
	t.Setenv("HOME", "")
	sandbox.SetDefaultClient(nil)
	t.Cleanup(func() { sandbox.SetDefaultClient(nil) })

	if _, err := sandbox.Create(context.Background(), sandbox.WithDisplayName("demo")); err == nil || !strings.Contains(err.Error(), "HOME") {
		t.Fatalf("error = %v, want the default client's error naming HOME", err)
	}
}

func TestSetDefaultClientMakesCreateUseIt(t *testing.T) {
	client, log := sandboxClient(t, createdAs201)
	sandbox.SetDefaultClient(client)
	t.Cleanup(func() { sandbox.SetDefaultClient(nil) })

	if _, err := sandbox.Create(context.Background(), sandbox.WithDisplayName("demo")); err != nil {
		t.Fatal(err)
	}

	requests := log.all()
	if !slices.Equal(log.lines(), []string{"POST /v0/sandboxes", "GET /v0/sandboxes/sbx1"}) || requests[0].header.Get("Authorization") != "Bearer t" {
		t.Fatalf("requests = %v, want POST /v0/sandboxes and GET /v0/sandboxes/sbx1 with the client's bearer", requests)
	}
}

func TestSetDefaultClientWithNilRestoresTheLocalDaemonAtItsDefaultAddress(t *testing.T) {
	seen, _ := daemonAtDefaultAddress(t, createdAs201)
	cloud, log := sandboxClient(t, createdAs201)
	sandbox.SetDefaultClient(cloud)

	sandbox.SetDefaultClient(nil)
	if _, err := sandbox.Create(context.Background(), sandbox.WithDisplayName("demo")); err != nil {
		t.Fatal(err)
	}

	want := []string{"POST /v0/sandboxes auth=", "GET /v0/sandboxes/sbx1 auth="}
	if got := seen(); !slices.Equal(got, want) || len(log.all()) != 0 {
		t.Fatalf("daemon requests = %q, cloud requests = %v; want %q on the daemon alone", got, log.all(), want)
	}
}

func TestSetDefaultClientReplacesADefaultClientThatFailedToBuild(t *testing.T) {
	skipOnWindows(t)
	t.Setenv("HOME", "")
	sandbox.SetDefaultClient(nil)
	t.Cleanup(func() { sandbox.SetDefaultClient(nil) })
	ctx := context.Background()
	if _, err := sandbox.Create(ctx, sandbox.WithDisplayName("demo")); err == nil {
		t.Fatal("Create succeeded without HOME, want the default client's error")
	}
	client, _ := sandboxClient(t, createdAs201)

	sandbox.SetDefaultClient(client)
	_, err := sandbox.Create(ctx, sandbox.WithDisplayName("demo"))

	if err != nil {
		t.Fatalf("Create after SetDefaultClient: %v", err)
	}
}
