package sandbox_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sandbox "github.com/docker/sandbox-sdk/go"
)

var errDeskDown = errors.New("desk down")

type countingSource struct {
	calls atomic.Int32
	next  func(ctx context.Context, call int) (sandbox.Token, error)
}

func (c *countingSource) Token(ctx context.Context) (sandbox.Token, error) {
	return c.next(ctx, int(c.calls.Add(1)))
}

func numberedTokens(ttl time.Duration) *countingSource {
	return &countingSource{next: func(_ context.Context, call int) (sandbox.Token, error) {
		token := sandbox.Token{Value: fmt.Sprintf("tok-%d", call)}
		if ttl != 0 {
			token.Expiry = time.Now().Add(ttl)
		}
		return token, nil
	}}
}

type bearerLog struct {
	mu       sync.Mutex
	bearers  []string
	rejected []string
}

func (l *bearerLog) serve(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	l.mu.Lock()
	l.bearers = append(l.bearers, token)
	rejected := slices.Contains(l.rejected, token)
	l.mu.Unlock()
	if rejected {
		serveError(http.StatusUnauthorized, "", errorEnvelope("unauthenticated", ""))(w, r)
		return
	}
	serveFeatures(w, r)
}

func (l *bearerLog) reject(token string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rejected = append(l.rejected, token)
}

func (l *bearerLog) seen() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.bearers)
}

func getConcurrently(client *sandbox.Client, callers int, whileWaiting func()) []error {
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() { _, errs[i] = client.Features.Get(context.Background()) })
	}
	whileWaiting()
	wg.Wait()
	return errs
}

func requireUnauthorized(t *testing.T, err error) {
	t.Helper()
	var apiErr *sandbox.Error
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("error = %v, want a 401 *sandbox.Error", err)
	}
}

func TestTokenWithUnknownExpiryIsReusedUntilTheAPIRejectsIt(t *testing.T) {
	log := &bearerLog{}
	client := newClient(t, newAPI(t, log.serve), sandbox.TokenAuth(numberedTokens(0)))

	callFeatures(t, client, 3)
	log.reject("tok-1")
	callFeatures(t, client, 2)

	if want := []string{"tok-1", "tok-1", "tok-1", "tok-1", "tok-2", "tok-2"}; !slices.Equal(log.seen(), want) {
		t.Fatalf("bearers = %v, want %v", log.seen(), want)
	}
}

func TestExpiredTokenFromSourceFailsTheCall(t *testing.T) {
	log := &bearerLog{}
	client := newClient(t, newAPI(t, log.serve), sandbox.TokenAuth(numberedTokens(-time.Minute)))

	_, err := client.Features.Get(context.Background())

	if err == nil || !strings.Contains(err.Error(), "expired") || strings.Contains(err.Error(), "tok-1") {
		t.Fatalf("error = %v, want the expired-token error without the token", err)
	}
	if len(log.seen()) != 0 {
		t.Fatal("a request was sent with an expired token")
	}
}

func TestTokenMoreThanFiveMinutesFromExpiryIsReusedWithoutFetch(t *testing.T) {
	source := numberedTokens(6 * time.Minute)
	log := &bearerLog{}
	client := newClient(t, newAPI(t, log.serve), sandbox.TokenAuth(source))

	callFeatures(t, client, 3)

	if got := source.calls.Load(); got != 1 {
		t.Fatalf("token fetches = %d, want 1", got)
	}
}

func TestTokenNearExpiryIsUsedWhileOneBackgroundRefreshRuns(t *testing.T) {
	refreshing := make(chan struct{})
	release := make(chan struct{})
	source := &countingSource{next: func(_ context.Context, call int) (sandbox.Token, error) {
		switch call {
		case 1:
			return sandbox.Token{Value: "old", Expiry: time.Now().Add(4 * time.Minute)}, nil
		case 2:
			close(refreshing)
			<-release
			return sandbox.Token{Value: "new", Expiry: time.Now().Add(time.Hour)}, nil
		default:
			t.Errorf("unexpected token fetch %d", call)
			return sandbox.Token{}, errDeskDown
		}
	}}
	log := &bearerLog{}
	client := newClient(t, newAPI(t, log.serve), sandbox.TokenAuth(source))

	callFeatures(t, client, 2)
	<-refreshing
	callFeatures(t, client, 1)
	if want := []string{"old", "old", "old"}; !slices.Equal(log.seen(), want) {
		t.Fatalf("bearers while refreshing = %v, want %v", log.seen(), want)
	}

	close(release)
	log.reject("old")
	// Either "new" is already cached, or "old" is answered 401, which drops it so the next call waits for "new".
	_, _ = client.Features.Get(context.Background())
	callFeatures(t, client, 1)

	if seen := log.seen(); seen[len(seen)-1] != "new" {
		t.Fatalf("bearers = %v, want the refreshed token last", seen)
	}
}

func TestFailedBackgroundRefreshIsNotAnErrorAndIsNotRetriedWithinThirtySeconds(t *testing.T) {
	refreshed := make(chan struct{})
	source := &countingSource{next: func(_ context.Context, call int) (sandbox.Token, error) {
		switch call {
		case 1:
			return sandbox.Token{Value: "old", Expiry: time.Now().Add(4 * time.Minute)}, nil
		case 2:
			close(refreshed)
		}
		return sandbox.Token{}, errDeskDown
	}}
	log := &bearerLog{}
	client := newClient(t, newAPI(t, log.serve), sandbox.TokenAuth(source))

	callFeatures(t, client, 2)
	<-refreshed
	callFeatures(t, client, 3)

	if got := source.calls.Load(); got != 2 {
		t.Fatalf("token fetches = %d, want 2", got)
	}
}

func TestCallsWithoutValidTokenShareOneFetch(t *testing.T) {
	const callers = 8
	started := make(chan struct{}, callers)
	release := make(chan struct{})
	source := &countingSource{next: func(context.Context, int) (sandbox.Token, error) {
		started <- struct{}{}
		<-release
		return sandbox.Token{Value: "shared", Expiry: time.Now().Add(time.Hour)}, nil
	}}
	log := &bearerLog{}
	client := newClient(t, newAPI(t, log.serve), sandbox.TokenAuth(source))

	errs := getConcurrently(client, callers, func() {
		<-started
		close(release)
	})

	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := source.calls.Load(); got != 1 {
		t.Fatalf("token fetches = %d, want 1", got)
	}
	if want := slices.Repeat([]string{"shared"}, callers); !slices.Equal(log.seen(), want) {
		t.Fatalf("bearers = %v, want %v", log.seen(), want)
	}
}

func TestFailedSharedFetchFailsEveryWaiterAndIsNotCached(t *testing.T) {
	const callers = 8
	started := make(chan struct{}, callers+1)
	release := make(chan struct{})
	var failing atomic.Bool
	failing.Store(true)
	source := &countingSource{next: func(context.Context, int) (sandbox.Token, error) {
		started <- struct{}{}
		<-release
		if failing.Load() {
			return sandbox.Token{}, errDeskDown
		}
		return sandbox.Token{Value: "tok", Expiry: time.Now().Add(time.Hour)}, nil
	}}
	log := &bearerLog{}
	client := newClient(t, newAPI(t, log.serve), sandbox.TokenAuth(source))

	errs := getConcurrently(client, callers, func() {
		<-started
		close(release)
	})

	for _, err := range errs {
		if !errors.Is(err, errDeskDown) {
			t.Fatalf("waiter error = %v, want the fetch's error", err)
		}
	}
	if len(log.seen()) != 0 {
		t.Fatal("a request was sent without a token")
	}
	failing.Store(false)
	callFeatures(t, client, 1)
}

func TestCanceledCallerGetsItsContextErrorWhileSharedFetchContinues(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var fetchCanceled atomic.Bool
	var deadline time.Time
	var hasDeadline bool
	source := &countingSource{next: func(ctx context.Context, call int) (sandbox.Token, error) {
		if call != 1 {
			t.Errorf("unexpected token fetch %d", call)
			return sandbox.Token{}, errDeskDown
		}
		deadline, hasDeadline = ctx.Deadline()
		close(started)
		select {
		case <-ctx.Done():
			fetchCanceled.Store(true)
			return sandbox.Token{}, ctx.Err()
		case <-release:
			return sandbox.Token{Value: "tok", Expiry: time.Now().Add(time.Hour)}, nil
		}
	}}
	log := &bearerLog{}
	client := newClient(t, newAPI(t, log.serve), sandbox.TokenAuth(source))

	ctxA, cancelA := context.WithCancel(context.Background())
	errA := make(chan error, 1)
	go func() {
		_, err := client.Features.Get(ctxA)
		errA <- err
	}()
	<-started
	cancelA()
	if err := <-errA; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled caller error = %v, want context.Canceled", err)
	}
	errB := make(chan error, 1)
	go func() {
		_, err := client.Features.Get(context.Background())
		errB <- err
	}()
	close(release)

	if err := <-errB; err != nil {
		t.Fatalf("second caller: %v", err)
	}
	if fetchCanceled.Load() {
		t.Fatal("the caller's cancellation reached the shared fetch")
	}
	if !hasDeadline || time.Until(deadline) > 5*time.Minute {
		t.Fatalf("shared fetch deadline = %v (set: %v), want one at most 5 minutes away", deadline, hasDeadline)
	}
}

func TestUnauthorizedAnswerIsRetriedOnceWithAFreshToken(t *testing.T) {
	log := &bearerLog{}
	log.reject("tok-1")
	client := newClient(t, newAPI(t, log.serve), sandbox.TokenAuth(numberedTokens(time.Hour)))

	callFeatures(t, client, 1)

	if want := []string{"tok-1", "tok-2"}; !slices.Equal(log.seen(), want) {
		t.Fatalf("bearers = %v, want %v", log.seen(), want)
	}
}

func TestSecondUnauthorizedAnswerFailsTheCall(t *testing.T) {
	log := &bearerLog{}
	log.reject("tok-1")
	log.reject("tok-2")
	client := newClient(t, newAPI(t, log.serve), sandbox.TokenAuth(numberedTokens(time.Hour)))

	_, err := client.Features.Get(context.Background())

	requireUnauthorized(t, err)
	if want := []string{"tok-1", "tok-2"}; !slices.Equal(log.seen(), want) {
		t.Fatalf("bearers = %v, want %v", log.seen(), want)
	}
}
