package sandbox_test

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func TestStaticTokenIsSentAsBearer(t *testing.T) {
	var authorization string
	api := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		authorization = r.Header.Get("Authorization")
		serveFeatures(w, r)
	})

	if _, err := newClient(t, api, withToken("static-1")).Features.Get(context.Background()); err != nil {
		t.Fatal(err)
	}

	if authorization != "Bearer static-1" {
		t.Fatalf("Authorization = %q", authorization)
	}
}

func TestEachCallSendsAFreshRequestID(t *testing.T) {
	var ids []string
	api := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		ids = append(ids, r.Header.Get("X-Request-Id"))
		serveFeatures(w, r)
	})
	client := newClient(t, api, withToken("t"))

	for range 2 {
		if _, err := client.Features.Get(context.Background()); err != nil {
			t.Fatal(err)
		}
	}

	valid := regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	if len(ids) != 2 || ids[0] == ids[1] || !valid.MatchString(ids[0]) || !valid.MatchString(ids[1]) {
		t.Fatalf("request ids = %q", ids)
	}
}

func TestUserAgentNamesSDKVersionRuntimeAndPlatform(t *testing.T) {
	var userAgent string
	api := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		userAgent = r.Header.Get("User-Agent")
		serveFeatures(w, r)
	})

	if _, err := newClient(t, api, withToken("t")).Features.Get(context.Background()); err != nil {
		t.Fatal(err)
	}

	if want := wantUserAgent(); userAgent != want {
		t.Fatalf("User-Agent = %q, want %q", userAgent, want)
	}
}

func TestUserAgentRuntimeVersionKeepsOnlyItsLeadingToken(t *testing.T) {
	for goVersion, want := range map[string]string{
		"go1.25.3":                "1.25.3",
		"go1.26rc1":               "1.26rc1",
		"go1.25.3 X:boringcrypto": "1.25.3",
		"go1.25.3(custom)":        "1.25.3",
		"go1.25.3;custom":         "1.25.3",
		"devel go1.27-4b1d0e2 Tue Nov 3 10:00:00 2026 +0000": "devel",
		"(custom)": "unknown",
		"go":       "unknown",
		"":         "unknown",
	} {
		if got := sandbox.RuntimeVersionTokenForTest(goVersion); got != want {
			t.Errorf("runtime version of %q = %q, want %q", goVersion, got, want)
		}
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	var targetHits atomic.Int32
	target := newAPI(t, func(http.ResponseWriter, *http.Request) { targetHits.Add(1) })
	api := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v0/features", http.StatusFound)
	})

	_, err := newClient(t, api, withToken("secret-token")).Features.Get(context.Background())

	var apiErr *sandbox.Error
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusFound {
		t.Fatalf("error = %v, want *sandbox.Error with status 302", err)
	}
	if targetHits.Load() != 0 {
		t.Fatal("the redirect target received a request")
	}
	if strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("error = %v, contains the token", err)
	}
}
