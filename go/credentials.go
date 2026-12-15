package sandbox

import (
	"errors"
	"net/http"
)

func newPATSource(d deployment, username, pat string, client *http.Client) (TokenSource, error) {
	if username == "" || pat == "" {
		return nil, errors.New("sandbox: PATAuth needs a username and a PAT")
	}
	if d.hubLoginURL == "" {
		return nil, errors.New("sandbox: PATAuth needs a Hub login URL: pass one to WithCloudEndpoints")
	}
	return &patSource{loginURL: d.hubLoginURL, username: username, pat: pat, http: client}, nil
}
