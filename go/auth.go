package sandbox

import (
	"errors"
	"net/http"
)

// Auth configures authentication for NewCloudClient; construct with PATAuth or TokenAuth.
type Auth struct {
	tokenSource func(deployment, *http.Client) (TokenSource, error) // a closure, so that no format of an Auth prints a PAT
}

// PATAuth exchanges a Docker username and PAT for a bearer token.
func PATAuth(username, pat string) Auth {
	return Auth{tokenSource: func(d deployment, client *http.Client) (TokenSource, error) {
		return newPATSource(d, username, pat, client)
	}}
}

// TokenAuth authenticates using tokens from source.
func TokenAuth(source TokenSource) Auth {
	return Auth{tokenSource: func(deployment, *http.Client) (TokenSource, error) {
		if source == nil {
			return nil, errors.New("sandbox: TokenAuth needs a token source")
		}
		return source, nil
	}}
}
