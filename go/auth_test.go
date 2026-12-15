package sandbox_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func TestNewCloudClientRefusesAnAuthNotMadeByItsConstructors(t *testing.T) {
	cases := map[string]struct {
		auth sandbox.Auth
		want string
	}{
		"zero Auth":        {sandbox.Auth{}, "PATAuth or TokenAuth"},
		"TokenAuth of nil": {sandbox.TokenAuth(nil), "TokenAuth needs a token source"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			api, requests := countingAPI(t)

			client, err := sandbox.NewCloudClient(c.auth, sandbox.WithCloudEndpoints(api.URL, ""), sandbox.WithCloudHTTPClient(api.Client()))

			if client != nil || err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("client = %v, error = %v, want no client and an error containing %q", client, err, c.want)
			}
			if requests.Load() != 0 {
				t.Fatalf("%d requests, want 0", requests.Load())
			}
		})
	}
}

func TestEachAuthSendsItsTokenAsTheBearer(t *testing.T) {
	t.Run("TokenAuth", func(t *testing.T) {
		api, bearer := bearerRecorder(t)

		callFeatures(t, newClient(t, api, sandbox.TokenAuth(sandbox.StaticToken("static-token"))), 1)

		if *bearer != "Bearer static-token" {
			t.Fatalf("Authorization = %q", *bearer)
		}
	})
	t.Run("PATAuth", func(t *testing.T) {
		jwt := fakeJWT(time.Now().Add(time.Hour))
		var login string
		hub := newHub(t, http.StatusOK, jwt, func(_ *http.Request, body []byte) { login = string(body) })
		api, bearer := bearerRecorder(t)
		client, err := sandbox.NewCloudClient(sandbox.PATAuth("robot", "pat-secret"), sandbox.WithCloudEndpoints(api.URL, hub.URL+"/v2/auth/token"), sandbox.WithCloudHTTPClient(api.Client()))
		if err != nil {
			t.Fatal(err)
		}

		callFeatures(t, client, 1)

		if *bearer != "Bearer "+jwt || !containsAll(login, "robot", "pat-secret") {
			t.Fatalf("Authorization = %q, login body = %q", *bearer, login)
		}
	})
}

func TestNoFormOfAPATAuthShowsThePAT(t *testing.T) {
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if shown := fmt.Sprintf(verb, sandbox.PATAuth("robot", "pat-secret")); strings.Contains(shown, "pat-secret") {
			t.Fatalf("%s shows the PAT: %s", verb, shown)
		}
	}
}
