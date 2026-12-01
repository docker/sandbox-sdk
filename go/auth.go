package sandbox

import (
	"errors"
	"net/http"
)

// Auth is how NewCloudClient authenticates: PATAuth or TokenAuth makes one, and NewCloudClient refuses any other, such as the zero Auth.
type Auth struct {
	tokenSource func(deployment, *http.Client) (TokenSource, error) // a closure, so that no format of an Auth prints a PAT
}

// PATAuth authenticates with a username and a PAT, exchanged for a token at the deployment's Hub create-access-token endpoint (/v2/auth/token).
func PATAuth(username, pat string) Auth {
	return Auth{tokenSource: func(d deployment, client *http.Client) (TokenSource, error) {
		return newPATSource(d, username, pat, client)
	}}
}

// TokenAuth authenticates with the tokens of source: StaticToken, CommandToken or the caller's own TokenSource.
func TokenAuth(source TokenSource) Auth {
	return Auth{tokenSource: func(deployment, *http.Client) (TokenSource, error) {
		if source == nil {
			return nil, errors.New("sandbox: TokenAuth needs a token source")
		}
		return source, nil
	}}
}
