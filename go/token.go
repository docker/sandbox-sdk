package sandbox

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"strings"
	"time"
)

const (
	commandTimeout   = 30 * time.Second
	commandWaitDelay = 5 * time.Second
	stderrTail       = 2048
)

// Token is a bearer token and its optional expiry (zero means unknown).
type Token struct {
	Value  string
	Expiry time.Time
}

type TokenSource interface {
	Token(ctx context.Context) (Token, error)
}

// staticSource always formats, logs, and marshals as [REDACTED].
// It holds the token behind a pointer, and is used through one, because fmt prints the unexported fields of a struct without calling Format: it shows an address, not the token.
type staticSource struct{ value *string }

func (*staticSource) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

func (*staticSource) LogValue() slog.Value { return slog.StringValue(redacted) }

func (*staticSource) MarshalJSON() ([]byte, error) { return json.Marshal(redacted) }

func (s *staticSource) Token(context.Context) (Token, error) {
	return Token{Value: *s.value, Expiry: jwtExpiry(*s.value)}, nil
}

// StaticToken returns a TokenSource that always yields value.
func StaticToken(value string) TokenSource { return &staticSource{value: &value} }

// commandSource always formats, logs, and marshals as [REDACTED].
// Like staticSource, it holds what it prints behind a pointer.
type commandSource struct{ command *commandLine }

type commandLine struct {
	name string
	args []string
}

func (*commandSource) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

func (*commandSource) LogValue() slog.Value { return slog.StringValue(redacted) }

func (*commandSource) MarshalJSON() ([]byte, error) { return json.Marshal(redacted) }

// CommandToken returns a TokenSource that runs name with args and uses its trimmed stdout as the token.
func CommandToken(name string, args ...string) TokenSource {
	return &commandSource{command: &commandLine{name: name, args: args}}
}

func (c *commandSource) Token(ctx context.Context) (Token, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.command.name, c.command.args...)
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
