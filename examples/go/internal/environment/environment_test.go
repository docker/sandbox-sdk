package environment_test

import (
	"strings"
	"testing"

	"github.com/docker/sandbox-sdk/examples/go/internal/environment"
)

func TestDeploymentRefusesALocalDaemonURLNamingTheExamplesVariables(t *testing.T) {
	for _, apiBaseURL := range []string{"unix:///tmp/sandboxd.sock", "npipe:////./pipe/docker_kaname_sandboxd"} {
		t.Run(apiBaseURL, func(t *testing.T) {
			t.Setenv("DOCKER_API_BASE_URL", apiBaseURL)
			t.Setenv("DOCKER_HUB_LOGIN_URL", "")

			_, err := environment.Deployment()

			if err == nil || !strings.Contains(err.Error(), "EXAMPLES_LOCAL") || !strings.Contains(err.Error(), "EXAMPLES_SOCKET") {
				t.Fatalf("error = %v, want one naming EXAMPLES_LOCAL and EXAMPLES_SOCKET", err)
			}
		})
	}
}

func TestDeploymentNamesTheInvalidVariable(t *testing.T) {
	cases := map[string]struct{ apiBaseURL, hubLoginURL, want string }{
		"http API base URL":                 {"http://api.example.com", "", "DOCKER_API_BASE_URL"},
		"http Hub login URL":                {"https://api.example.com", "http://hub.example.com/login", "DOCKER_HUB_LOGIN_URL"},
		"Hub login URL alone":               {"", "https://hub.example.com/login", "DOCKER_HUB_LOGIN_URL"},
		"API base URL with an empty query":  {"https://api.example.com?", "", "DOCKER_API_BASE_URL"},
		"Hub login URL with an empty query": {"https://api.example.com", "https://hub.example.com/login?", "DOCKER_HUB_LOGIN_URL"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Setenv("DOCKER_API_BASE_URL", c.apiBaseURL)
			t.Setenv("DOCKER_HUB_LOGIN_URL", c.hubLoginURL)

			_, err := environment.Deployment()

			if err == nil || !strings.HasPrefix(err.Error(), c.want) {
				t.Fatalf("error = %v, want one starting with %s", err, c.want)
			}
		})
	}
}
