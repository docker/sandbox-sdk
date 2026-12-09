package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/docker/sandbox-sdk/go/internal/wire"
)

type bearerTransport struct {
	apiHost string
	tokens  *tokenCache
	base    http.RoundTripper
}

func (b *bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.Host != b.apiHost {
		return b.base.RoundTrip(req)
	}
	token, err := b.tokens.bearer(req.Context())
	if err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, &tokenError{err: err}
	}
	signed := req.Clone(req.Context())
	signed.Header.Set("Authorization", "Bearer "+token)
	resp, err := b.base.RoundTrip(signed)
	if err == nil && resp.StatusCode == http.StatusUnauthorized {
		b.tokens.drop(token)
	}
	return resp, err
}

// tokenError marks a failure to obtain a token: nothing was sent, so nothing is retried.
type tokenError struct{ err error }

func (e *tokenError) Error() string { return e.err.Error() }
func (e *tokenError) Unwrap() error { return e.err }

type transport struct {
	baseURL string
	http    *http.Client
	// plain is the client without the bearer, for a WebSocket handshake that carries the token as a subprotocol.
	plain *http.Client
	// tokens is nil for a local daemon, which takes no credentials.
	tokens *tokenCache
	retry  RetryPolicy

	pollInterval      time.Duration
	attachIdleTimeout time.Duration
}

type request struct {
	method         string
	path           string
	query          url.Values
	body           []byte
	contentType    string
	idempotencyKey string
	ifMatch        string
	ifNoneMatch    string
	// single is sent once, whatever the answer, except for one retry after a 401.
	single bool
	// maxBody bounds the answer read; zero keeps the default.
	maxBody int64
}

type response struct {
	status int
	header http.Header
	body   []byte
}

func (r *response) decode(out any) error {
	if err := json.Unmarshal(r.body, out); err != nil {
		return fmt.Errorf("sandbox: decode answer: %w", err)
	}
	return nil
}

// do sends the request, retrying by the client's RetryPolicy; a 2xx or 304 answer is a response, any other is an *Error.
func (t *transport) do(ctx context.Context, req request) (*response, error) {
	unauthorizedRetried := false
	for attempt := 1; ; attempt++ {
		resp, err := t.attempt(ctx, req)
		if err == nil || attempt >= t.retry.MaxAttempts || (req.single && !isUnauthorized(err)) {
			return resp, err
		}
		wait, retry := t.retryWait(req, err, &unauthorizedRetried)
		if !retry {
			return resp, err
		}
		if deadline, ok := ctx.Deadline(); ok && time.Now().Add(wait).After(deadline) {
			return resp, err
		}
		if ctxErr := sleep(ctx, wait); ctxErr != nil {
			return nil, fmt.Errorf("sandbox: %w while waiting to retry; last failure: %w", ctxErr, err)
		}
	}
}

func isUnauthorized(err error) bool {
	var apiErr *Error
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized
}

func (t *transport) retryWait(req request, err error, unauthorizedRetried *bool) (time.Duration, bool) {
	var apiErr *Error
	if !errors.As(err, &apiErr) {
		var token *tokenError
		var untrusted *untrustedDaemonError
		replayable := req.method == http.MethodGet || req.idempotencyKey != ""
		return t.retry.Delay, !errors.As(err, &token) && !errors.As(err, &untrusted) && replayable
	}
	switch {
	case apiErr.StatusCode == http.StatusUnauthorized && !*unauthorizedRetried:
		*unauthorizedRetried = true
		return 0, true
	case apiErr.StatusCode == http.StatusServiceUnavailable, apiErr.StatusCode == http.StatusTooManyRequests && apiErr.Details.Reason == reasonRateLimited:
		wait := t.retry.Delay
		if seconds, ok := apiErr.retryAfter(); ok {
			wait = seconds
		}
		return wait, wait <= t.retry.MaxDelay
	}
	return 0, false
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *transport) attempt(ctx context.Context, r request) (*response, error) {
	requestID, err := newRequestID()
	if err != nil {
		return nil, err
	}
	target := t.baseURL + r.path
	if len(r.query) > 0 {
		target += "?" + r.query.Encode()
	}
	var body io.Reader
	if r.body != nil {
		body = bytes.NewReader(r.body)
	}
	req, err := http.NewRequestWithContext(ctx, r.method, target, body)
	if err != nil {
		return nil, fmt.Errorf("sandbox: %s %s (request id %s): %w", r.method, r.path, requestID, err)
	}
	req.Header.Set("X-Request-Id", requestID)
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	contentType := r.contentType
	if r.body != nil && contentType == "" {
		contentType = "application/json"
	}
	for name, value := range map[string]string{
		"Content-Type":    contentType,
		"Idempotency-Key": r.idempotencyKey,
		"If-Match":        r.ifMatch,
		"If-None-Match":   r.ifNoneMatch,
	} {
		if value != "" {
			req.Header.Set(name, value)
		}
	}

	resp, err := t.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sandbox: %s %s (request id %s): %w", r.method, r.path, requestID, err)
	}
	limit := int64(maxBodyBytes)
	if r.maxBody > 0 {
		limit = r.maxBody
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, limit))
		_ = resp.Body.Close()
	}()

	limited := io.LimitReader(resp.Body, limit)
	if resp.StatusCode/100 != 2 && resp.StatusCode != http.StatusNotModified {
		apiErr := decodeError(resp, limited, requestID)
		apiErr.Method, apiErr.Path = r.method, r.path
		apiErr.retryAfterHeader = resp.Header.Get("Retry-After")
		apiErr.IdempotencyKey = r.idempotencyKey
		return nil, apiErr
	}
	payload, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("sandbox: %s %s (request id %s): read answer: %w", r.method, r.path, requestID, err)
	}
	if int64(len(payload)) > limit {
		return nil, fmt.Errorf("sandbox: %s %s (request id %s): the answer exceeds the SDK's %d-byte limit", r.method, r.path, requestID, limit)
	}
	return &response{status: resp.StatusCode, header: resp.Header, body: payload}, nil
}

type errorBody struct {
	Error struct {
		Code    string             `json:"code"`
		Message string             `json:"message"`
		Details *wire.ErrorDetails `json:"details"`
	} `json:"error"`
	Info json.RawMessage `json:"_info"` //nolint:tagliatelle // the /v0 envelope names its hint _info
}

func decodeError(resp *http.Response, body io.Reader, sentRequestID string) *Error {
	apiErr := &Error{
		StatusCode: resp.StatusCode,
		Message:    http.StatusText(resp.StatusCode),
		RequestID:  resp.Header.Get("X-Request-Id"),
	}
	if apiErr.RequestID == "" {
		apiErr.RequestID = sentRequestID
	}
	var decoded errorBody
	if err := json.NewDecoder(body).Decode(&decoded); err == nil && decoded.Error.Code != "" {
		apiErr.Code = ErrorCode(decoded.Error.Code)
		apiErr.Message = decoded.Error.Message
		apiErr.Details = errorDetailsOf(decoded.Error.Details)
		_ = json.Unmarshal(decoded.Info, &apiErr.Info)
	}
	return apiErr
}

func errorDetailsOf(details *wire.ErrorDetails) ErrorDetails {
	if details == nil {
		return ErrorDetails{}
	}
	return ErrorDetails{
		Reason:    valueOf(details.Reason),
		Header:    valueOf(details.Header),
		Field:     valueOf(details.Field),
		State:     valueOf(details.State),
		Operation: valueOf(details.Operation),
		Aspect:    valueOf(details.Aspect),
	}
}

func newRequestID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("sandbox: generate request id: %w", err)
	}
	return hex.EncodeToString(raw), nil
}
