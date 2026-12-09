package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	maxBodyBytes = 1 << 20
	loginTimeout = 30 * time.Second
)

type patSource struct {
	loginURL string
	username string
	pat      string
	http     *http.Client
}

func (p *patSource) Token(ctx context.Context) (Token, error) {
	ctx, cancel := context.WithTimeout(ctx, loginTimeout)
	defer cancel()
	body, err := json.Marshal(map[string]string{"identifier": p.username, "secret": p.pat})
	if err != nil {
		return Token{}, fmt.Errorf("sandbox: encode hub login: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.loginURL, bytes.NewReader(body))
	if err != nil {
		return Token{}, fmt.Errorf("sandbox: hub login request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := p.http.Do(req)
	if err != nil {
		return Token{}, fmt.Errorf("sandbox: hub login: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Token{}, fmt.Errorf("sandbox: hub login answered HTTP %d", resp.StatusCode)
	}
	var login struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBodyBytes)).Decode(&login); err != nil {
		return Token{}, fmt.Errorf("sandbox: decode hub login answer: %w", err)
	}
	if login.AccessToken == "" {
		return Token{}, errors.New("sandbox: hub login answered without an access token")
	}
	return Token{Value: login.AccessToken, Expiry: jwtExpiry(login.AccessToken)}, nil
}
