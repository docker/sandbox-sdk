package sandbox

import (
	"fmt"
	"net/url"
	"strings"
)

// deployment is an API base URL with the Docker Hub login endpoint that issues its tokens, or a local daemon's socket.
type deployment struct {
	apiBaseURL  string
	hubLoginURL string
	socketPath  string // the Unix socket or, on Windows, the named pipe of a local daemon; empty for a deployment over https
}

func newDeployment(apiBaseURL, hubLoginURL, apiBaseURLName, hubLoginURLName string) (deployment, error) {
	api, err := requireHTTPS(apiBaseURL, apiBaseURLName)
	if err != nil {
		return deployment{}, err
	}
	login := ""
	if hubLoginURL != "" {
		if login, err = requireHTTPS(hubLoginURL, hubLoginURLName); err != nil {
			return deployment{}, err
		}
	}
	return deployment{apiBaseURL: strings.TrimRight(api, "/"), hubLoginURL: login}, nil
}

func productionDeployment() deployment {
	return deployment{
		apiBaseURL:  "https://public-api.docker.com",
		hubLoginURL: "https://hub.docker.com/v2/auth/token",
	}
}

func cloudDeployment(o options) (deployment, error) {
	if !o.hasEndpoints {
		return productionDeployment(), nil
	}
	if isLocalDaemonURL(o.apiBaseURL) {
		return deployment{}, fmt.Errorf("sandbox: WithCloudEndpoints apiBaseURL %q names a local daemon, which NewCloudClient does not reach; use NewLocalClient", o.apiBaseURL)
	}
	return newDeployment(o.apiBaseURL, o.hubLoginURL, "WithCloudEndpoints apiBaseURL", "WithCloudEndpoints hubLoginURL")
}

func isLocalDaemonURL(apiBaseURL string) bool {
	return strings.HasPrefix(apiBaseURL, "unix://") || strings.HasPrefix(apiBaseURL, "npipe://")
}

func (d deployment) isLocal() bool { return d.socketPath != "" }

func requireHTTPS(raw, what string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", fmt.Errorf("sandbox: %s %q must be an absolute https URL without user info, query or fragment", what, raw)
	}
	return raw, nil
}
