// Package environment builds the example programs' client for the server their variables name, and reads the hosted API's credentials and deployment from the environment.
package environment

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	sandbox "github.com/docker/sandbox-sdk/go"
)

const (
	productionAPIBaseURL  = "https://public-api.docker.com"
	productionHubLoginURL = "https://hub.docker.com/v2/users/login"
)

// TargetsLocalDaemon reports whether EXAMPLES_SOCKET or EXAMPLES_LOCAL is set, which makes NewClient build a client of the local daemon.
func TargetsLocalDaemon() bool {
	return os.Getenv("EXAMPLES_SOCKET") != "" || os.Getenv("EXAMPLES_LOCAL") != ""
}

// NewClient builds a client of the local daemon at EXAMPLES_SOCKET when it is set, else at its default address when EXAMPLES_LOCAL is set, else of the hosted API with what Cloud reads; opts configure either.
func NewClient(opts ...sandbox.Option) (*sandbox.Client, error) {
	return NewClientWithCloudOptions(nil, opts...)
}

// NewClientWithCloudOptions is NewClient with cloudOnly passed to the hosted API's client and left out of the local daemon's.
func NewClientWithCloudOptions(cloudOnly []sandbox.CloudOption, opts ...sandbox.Option) (*sandbox.Client, error) {
	if !TargetsLocalDaemon() {
		auth, deployment, err := Cloud()
		if err != nil {
			return nil, err
		}
		cloudOpts := append([]sandbox.CloudOption{deployment}, cloudOnly...)
		for _, opt := range opts {
			cloudOpts = append(cloudOpts, opt)
		}
		return sandbox.NewCloudClient(auth, cloudOpts...)
	}
	var localOpts []sandbox.LocalOption
	if socket := os.Getenv("EXAMPLES_SOCKET"); socket != "" {
		localOpts = append(localOpts, sandbox.WithSocketPath(socket))
	}
	for _, opt := range opts {
		localOpts = append(localOpts, opt)
	}
	return sandbox.NewLocalClient(localOpts...)
}

// Cloud returns what NewClient passes to NewCloudClient: the Auth that Auth reads and the endpoints option that Deployment reads.
func Cloud() (sandbox.Auth, sandbox.CloudOption, error) {
	auth, err := Auth()
	if err != nil {
		return sandbox.Auth{}, nil, err
	}
	deployment, err := Deployment()
	if err != nil {
		return sandbox.Auth{}, nil, err
	}
	return auth, deployment, nil
}

// Auth is the first that is set of DOCKER_API_TOKEN_CMD, DOCKER_API_TOKEN, and DOCKER_API_USERNAME with DOCKER_API_PAT; an empty variable counts as unset.
func Auth() (sandbox.Auth, error) {
	if argv := strings.Fields(os.Getenv("DOCKER_API_TOKEN_CMD")); len(argv) > 0 {
		return sandbox.TokenAuth(sandbox.CommandToken(argv[0], argv[1:]...)), nil
	}
	if token := os.Getenv("DOCKER_API_TOKEN"); token != "" {
		return sandbox.TokenAuth(sandbox.StaticToken(token)), nil
	}
	username, pat := os.Getenv("DOCKER_API_USERNAME"), os.Getenv("DOCKER_API_PAT")
	switch {
	case username != "" && pat == "":
		return sandbox.Auth{}, errors.New("DOCKER_API_USERNAME is set but DOCKER_API_PAT is not")
	case username == "" && pat != "":
		return sandbox.Auth{}, errors.New("DOCKER_API_PAT is set but DOCKER_API_USERNAME is not")
	case username != "":
		return sandbox.PATAuth(username, pat), nil
	}
	return sandbox.Auth{}, errors.New("no credentials: set DOCKER_API_TOKEN_CMD (for example to `sbx-token --no-login` after `sbx login`), DOCKER_API_TOKEN, or DOCKER_API_USERNAME with DOCKER_API_PAT")
}

// Deployment is WithEndpoints of DOCKER_API_BASE_URL and DOCKER_HUB_LOGIN_URL, of production's endpoints when neither is set.
func Deployment() (sandbox.CloudOption, error) {
	apiBaseURL, hubLoginURL := os.Getenv("DOCKER_API_BASE_URL"), os.Getenv("DOCKER_HUB_LOGIN_URL")
	switch {
	case strings.HasPrefix(apiBaseURL, "unix://") || strings.HasPrefix(apiBaseURL, "npipe://"):
		return nil, fmt.Errorf("DOCKER_API_BASE_URL %q names a local daemon: set EXAMPLES_LOCAL, or EXAMPLES_SOCKET to its socket or named pipe, instead", apiBaseURL)
	case apiBaseURL == "" && hubLoginURL != "":
		return nil, errors.New("DOCKER_HUB_LOGIN_URL is set but DOCKER_API_BASE_URL is not")
	case apiBaseURL == "":
		return sandbox.WithEndpoints(productionAPIBaseURL, productionHubLoginURL), nil
	}
	if err := requireHTTPS("DOCKER_API_BASE_URL", apiBaseURL); err != nil {
		return nil, err
	}
	if hubLoginURL != "" {
		if err := requireHTTPS("DOCKER_HUB_LOGIN_URL", hubLoginURL); err != nil {
			return nil, err
		}
	}
	return sandbox.WithEndpoints(apiBaseURL, hubLoginURL), nil
}

func requireHTTPS(name, value string) error {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return fmt.Errorf("%s %q must be an absolute https URL without user info, query or fragment", name, value)
	}
	return nil
}
