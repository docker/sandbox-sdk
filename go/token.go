package sandbox

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const (
	commandTimeout   = 4 * time.Minute
	commandWaitDelay = 5 * time.Second
	stderrTail       = 2048
)

// Token is a bearer token and its expiry; a zero Expiry means unknown, and the token is then used until the API rejects it.
type Token struct {
	Value  string
	Expiry time.Time
}

// TokenSource supplies bearer tokens; the client caches them and asks again before they expire or after the API rejects them.
type TokenSource interface {
	Token(ctx context.Context) (Token, error)
}

type staticSource string

func (s staticSource) Token(context.Context) (Token, error) {
	return Token{Value: string(s), Expiry: jwtExpiry(string(s))}, nil
}

// StaticToken is a source that always returns the given token.
func StaticToken(value string) TokenSource { return staticSource(value) }

type commandSource struct {
	name string
	args []string
}

// CommandToken is a source that runs a command and takes its trimmed standard output as the token.
func CommandToken(name string, args ...string) TokenSource {
	return commandSource{name: name, args: args}
}

func (c commandSource) Token(ctx context.Context) (Token, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.name, c.args...)
	cmd.WaitDelay = commandWaitDelay
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		tail := stderr.Bytes()
		if len(tail) > stderrTail {
			tail = tail[len(tail)-stderrTail:]
		}
		return Token{}, fmt.Errorf("sandbox: token command failed: %w: %s", err, strings.TrimSpace(string(tail)))
	}
	value := strings.TrimSpace(stdout.String())
	if value == "" {
		return Token{}, errors.New("sandbox: token command printed no token")
	}
	return Token{Value: value, Expiry: jwtExpiry(value)}, nil
}

// The server is the only party that verifies the token; the SDK reads exp only to schedule a refresh.
func jwtExpiry(token string) time.Time {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}
	}
	var claims struct {
		Exp float64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp <= 0 {
		return time.Time{}
	}
	return time.Unix(int64(claims.Exp), 0)
}
