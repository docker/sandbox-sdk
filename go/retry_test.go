package sandbox_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	sandbox "github.com/docker/sandbox-sdk/go"
)

type scriptedAPI struct {
	requests    atomic.Int32
	requestIDs  []string
	ifNoneMatch []string
}

func scripted(t *testing.T, answer func(call int, w http.ResponseWriter, r *http.Request)) (*scriptedAPI, func(opts ...sandbox.CloudOption) *sandbox.Client) {
	t.Helper()
	return scriptedWithAuth(t, withToken("t"), answer)
}

func scriptedWithAuth(t *testing.T, auth sandbox.Auth, answer func(call int, w http.ResponseWriter, r *http.Request)) (*scriptedAPI, func(opts ...sandbox.CloudOption) *sandbox.Client) {
	t.Helper()
	log := &scriptedAPI{}
	api := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		call := int(log.requests.Add(1))
		log.requestIDs = append(log.requestIDs, r.Header.Get("X-Request-Id"))
		log.ifNoneMatch = append(log.ifNoneMatch, r.Header.Get("If-None-Match"))
		answer(call, w, r)
	})
	return log, func(opts ...sandbox.CloudOption) *sandbox.Client {
		return newClient(t, api, auth, opts...)
	}
}

func fastRetries(attempts int) sandbox.CloudOption {
	return sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: attempts, Delay: time.Millisecond, MaxDelay: time.Minute})
}

func retryAfter(seconds string, status int, reason string) func(int, http.ResponseWriter, *http.Request) {
	return func(call int, w http.ResponseWriter, r *http.Request) {
		if call > 1 {
			serveFeatures(w, r)
			return
		}
		w.Header().Set("Retry-After", seconds)
		serveError(status, "", errorEnvelope("unavailable", reason))(w, r)
	}
}

func TestUnavailableWithRetryAfterZeroIsRetriedAtOnce(t *testing.T) {
	log, newClient := scripted(t, retryAfter("0", http.StatusServiceUnavailable, ""))

	callFeatures(t, newClient(), 1)

	if log.requests.Load() != 2 || log.requestIDs[0] == log.requestIDs[1] {
		t.Fatalf("requests = %d, ids = %q", log.requests.Load(), log.requestIDs)
	}
}

func TestRateLimitedTooManyRequestsIsRetried(t *testing.T) {
	log, newClient := scripted(t, retryAfter("0", http.StatusTooManyRequests, "RATE_LIMITED"))

	callFeatures(t, newClient(), 1)

	if log.requests.Load() != 2 {
		t.Fatalf("requests = %d, want 2", log.requests.Load())
	}
}

func TestOtherTooManyRequestsIsNotRetried(t *testing.T) {
	log, newClient := scripted(t, retryAfter("0", http.StatusTooManyRequests, "QUOTA_EXCEEDED"))

	_, err := newClient().Features.Get(context.Background())

	var apiErr *sandbox.Error
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusTooManyRequests || log.requests.Load() != 1 {
		t.Fatalf("error = %v, requests = %d", err, log.requests.Load())
	}
}

func TestRetryAfterBeyondMaxDelayIsNotWaited(t *testing.T) {
	log, newClient := scripted(t, retryAfter("120", http.StatusServiceUnavailable, ""))

	_, err := newClient().Features.Get(context.Background())

	var apiErr *sandbox.Error
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusServiceUnavailable || log.requests.Load() != 1 {
		t.Fatalf("error = %v, requests = %d", err, log.requests.Load())
	}
}

func TestRetriesStopAtMaxAttempts(t *testing.T) {
	log, newClient := scripted(t, func(_ int, w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "0")
		serveError(http.StatusServiceUnavailable, "", errorEnvelope("unavailable", ""))(w, r)
	})

	_, err := newClient(fastRetries(3)).Features.Get(context.Background())

	if err == nil || log.requests.Load() != 3 {
		t.Fatalf("error = %v, requests = %d, want 3", err, log.requests.Load())
	}
}

func TestTransportErrorIsRetriedForARead(t *testing.T) {
	log, newClient := scripted(t, func(call int, w http.ResponseWriter, r *http.Request) {
		if call == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
			return
		}
		serveFeatures(w, r)
	})

	callFeatures(t, newClient(fastRetries(2)), 1)

	if log.requests.Load() != 2 {
		t.Fatalf("requests = %d, want 2", log.requests.Load())
	}
}

func TestCancellationWhileWaitingToRetryReturnsTheContextError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	sent := make(chan struct{})
	log, newClient := scripted(t, func(_ int, w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		serveError(http.StatusServiceUnavailable, "", errorEnvelope("unavailable", ""))(w, r)
		w.(http.Flusher).Flush()
		close(sent)
	})
	client := newClient(sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 4, Delay: time.Second, MaxDelay: 2 * time.Minute}))
	go func() {
		<-sent
		cancel()
	}()

	_, err := client.Features.Get(ctx)

	if !errors.Is(err, context.Canceled) || log.requests.Load() != 1 {
		t.Fatalf("error = %v, requests = %d", err, log.requests.Load())
	}
}

// cancelOnAnswer reads the whole answer before cancelling, so the cancellation lands in the wait before the retry.
type cancelOnAnswer struct {
	base   http.RoundTripper
	cancel context.CancelFunc
}

func (c cancelOnAnswer) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := c.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	c.cancel()
	return resp, nil
}

func TestCancellationWhileWaitingToRetryKeepsTheLastAPIError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	api := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		serveError(http.StatusServiceUnavailable, "req-unavailable", errorEnvelope("unavailable", ""))(w, r)
	})
	client := newClient(t, api, withToken("t"),
		sandbox.WithCloudHTTPClient(&http.Client{Transport: cancelOnAnswer{base: api.Client().Transport, cancel: cancel}}),
		sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 4, Delay: time.Second, MaxDelay: 2 * time.Minute}))

	_, err := client.Features.Get(ctx)

	var apiErr *sandbox.Error
	if !errors.Is(err, context.Canceled) || !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusServiceUnavailable || apiErr.RequestID != "req-unavailable" {
		t.Fatalf("error = %v", err)
	}
}

func TestCancellationWhileWaitingToRetryTheFeaturesCheckKeepsTheLastAPIError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var requests atomic.Int32
	api := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Retry-After", "60")
		serveError(http.StatusServiceUnavailable, "req-unavailable", errorEnvelope("unavailable", ""))(w, r)
	})
	client := newClient(t, api, withToken("t"),
		sandbox.WithCloudHTTPClient(&http.Client{Transport: cancelOnAnswer{base: api.Client().Transport, cancel: cancel}}),
		sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 4, Delay: time.Second, MaxDelay: 2 * time.Minute}))

	_, err := client.Sandboxes.Get(ctx, "sb-1")

	var apiErr *sandbox.Error
	if !errors.Is(err, context.Canceled) || !errors.As(err, &apiErr) || apiErr.RequestID != "req-unavailable" || requests.Load() != 1 {
		t.Fatalf("error = %v, requests = %d", err, requests.Load())
	}
}

func always503(retryAfterValue string) func(int, http.ResponseWriter, *http.Request) {
	return func(_ int, w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", retryAfterValue)
		serveError(http.StatusServiceUnavailable, "", errorEnvelope("unavailable", ""))(w, r)
	}
}

func TestRetryAfterHTTPDateIsRead(t *testing.T) {
	inAnHour := time.Now().Add(time.Hour).UTC().Format(http.TimeFormat)
	log, newClient := scripted(t, always503(inAnHour))

	_, err := newClient().Features.Get(context.Background())

	var apiErr *sandbox.Error
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusServiceUnavailable || log.requests.Load() != 1 {
		t.Fatalf("error = %v, requests = %d, want the 503 after one request: a date an hour ahead exceeds MaxDelay", err, log.requests.Load())
	}
}

func TestRetryWaitPastTheDeadlineReturnsTheAPIErrorAtOnce(t *testing.T) {
	log, newClient := scripted(t, always503("300"))
	client := newClient(sandbox.WithClientRetryPolicy(sandbox.RetryPolicy{MaxAttempts: 4, Delay: time.Second, MaxDelay: 10 * time.Minute}))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	_, err := client.Features.Get(ctx)

	var apiErr *sandbox.Error
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusServiceUnavailable || log.requests.Load() != 1 {
		t.Fatalf("error = %v, requests = %d", err, log.requests.Load())
	}
}

func TestOtherServerErrorIsNotRetried(t *testing.T) {
	log, newClient := scripted(t, func(_ int, w http.ResponseWriter, r *http.Request) {
		serveError(http.StatusBadGateway, "", errorEnvelope("upstream_error", ""))(w, r)
	})

	_, err := newClient().Features.Get(context.Background())

	if err == nil || log.requests.Load() != 1 {
		t.Fatalf("error = %v, requests = %d", err, log.requests.Load())
	}
}

func TestTokenSourceFailureIsNotRetried(t *testing.T) {
	source := &countingSource{next: func(context.Context, int) (sandbox.Token, error) { return sandbox.Token{}, errDeskDown }}
	log, newClient := scriptedWithAuth(t, sandbox.TokenAuth(source), func(_ int, w http.ResponseWriter, r *http.Request) { serveFeatures(w, r) })

	_, err := newClient(fastRetries(3)).Features.Get(context.Background())

	if !errors.Is(err, errDeskDown) || source.calls.Load() != 1 || log.requests.Load() != 0 {
		t.Fatalf("error = %v, token calls = %d, requests = %d", err, source.calls.Load(), log.requests.Load())
	}
}

func TestFeaturesETagIsTakenFromTheHeaderWhenTheBodyHasNone(t *testing.T) {
	log, newClient := scripted(t, func(call int, w http.ResponseWriter, _ *http.Request) {
		if call == 1 {
			w.Header().Set("ETag", `"hdr-1"`)
			writeJSON(w, http.StatusOK, `{"actions":{"feature.get":{"served":true}},"_info":"x"}`)
			return
		}
		w.WriteHeader(http.StatusNotModified)
	})
	client := newClient()

	first, err := client.Features.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Features.Get(context.Background()); err != nil {
		t.Fatal(err)
	}

	if first.ETag != "hdr-1" || log.ifNoneMatch[1] != `"hdr-1"` {
		t.Fatalf("etag = %q, If-None-Match = %q", first.ETag, log.ifNoneMatch)
	}
}

func TestNoIfNoneMatchIsSentWithoutAnETag(t *testing.T) {
	log, newClient := scripted(t, func(_ int, w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"actions":{"feature.get":{"served":true}},"_info":"x"}`)
	})
	client := newClient()

	callFeatures(t, client, 2)

	if log.ifNoneMatch[0] != "" || log.ifNoneMatch[1] != "" {
		t.Fatalf("If-None-Match = %q, want none", log.ifNoneMatch)
	}
}

func TestFeaturesGetReturnsADeepCopy(t *testing.T) {
	_, newClient := scripted(t, func(_ int, w http.ResponseWriter, r *http.Request) { serveFeatures(w, r) })
	client := newClient()
	first, err := client.Features.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	first.Actions["sandbox.create"].Inputs[0] = "mutated"
	second, err := client.Features.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if got := second.Actions["sandbox.create"].Inputs[0]; got != "policy_ids" {
		t.Fatalf("second result Inputs[0] = %q, want policy_ids", got)
	}
}

func TestOutcomeUnknownIsATypedError(t *testing.T) {
	log, newClient := scripted(t, func(_ int, w http.ResponseWriter, r *http.Request) {
		serveError(http.StatusGatewayTimeout, "", errorEnvelope("deadline_exceeded", "OUTCOME_UNKNOWN"))(w, r)
	})

	_, err := newClient().Features.Get(context.Background())

	if !errors.Is(err, sandbox.ErrOutcomeUnknown) || log.requests.Load() != 1 {
		t.Fatalf("error = %v, requests = %d", err, log.requests.Load())
	}
}

func TestFeaturesGetRevalidatesWithIfNoneMatch(t *testing.T) {
	log, newClient := scripted(t, func(call int, w http.ResponseWriter, r *http.Request) {
		if call == 1 {
			serveFeatures(w, r)
			return
		}
		w.WriteHeader(http.StatusNotModified)
	})
	client := newClient()

	first, err := client.Features.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	second, err := client.Features.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if log.ifNoneMatch[0] != "" || log.ifNoneMatch[1] != `"rev-1"` || second.ETag != first.ETag || len(second.Actions) != len(first.Actions) {
		t.Fatalf("If-None-Match = %q, first = %+v, second = %+v", log.ifNoneMatch, first, second)
	}
}
