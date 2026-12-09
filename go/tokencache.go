package sandbox

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	refreshMargin        = 5 * time.Minute
	backgroundRefreshGap = 30 * time.Second
	fetchTimeout         = 5 * time.Minute
)

type tokenCache struct {
	source TokenSource

	mu                  sync.Mutex
	token               Token
	inflight            *tokenFetch
	backgroundStartedAt time.Time
}

type tokenFetch struct {
	done  chan struct{}
	token Token
	err   error
}

func newTokenCache(source TokenSource) *tokenCache { return &tokenCache{source: source} }

func (c *tokenCache) bearer(ctx context.Context) (string, error) {
	c.mu.Lock()
	now := time.Now()
	if valid(c.token, now) {
		value := c.token.Value
		if nearExpiry(c.token, now) && c.inflight == nil && now.Sub(c.backgroundStartedAt) >= backgroundRefreshGap {
			c.backgroundStartedAt = now
			c.startFetch(ctx)
		}
		c.mu.Unlock()
		return value, nil
	}
	fetch := c.inflight
	if fetch == nil {
		fetch = c.startFetch(ctx)
	}
	c.mu.Unlock()

	select {
	case <-fetch.done:
		return fetch.token.Value, fetch.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (c *tokenCache) drop(rejected string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token.Value == rejected {
		c.token = Token{}
	}
}

// startFetch runs one fetch detached from the caller's cancellation and bounded by fetchTimeout; c.mu must be held.
func (c *tokenCache) startFetch(ctx context.Context) *tokenFetch {
	fetch := &tokenFetch{done: make(chan struct{})}
	c.inflight = fetch
	go func() {
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
		defer cancel()
		token, err := c.source.Token(fetchCtx)
		if err == nil {
			err = checkFetched(token, time.Now())
		}
		if err != nil {
			token = Token{}
		}
		c.mu.Lock()
		fetch.token, fetch.err = token, err
		if err == nil {
			c.token = token
		}
		c.inflight = nil
		c.mu.Unlock()
		close(fetch.done)
	}()
	return fetch
}

func checkFetched(t Token, now time.Time) error {
	if t.Value == "" {
		return errors.New("sandbox: token source returned an empty token")
	}
	if !valid(t, now) {
		return fmt.Errorf("sandbox: token source returned a token that expired at %s; check the local clock", t.Expiry.UTC().Format(time.RFC3339))
	}
	return nil
}

func valid(t Token, now time.Time) bool {
	return t.Value != "" && (t.Expiry.IsZero() || now.Before(t.Expiry))
}

func nearExpiry(t Token, now time.Time) bool {
	return !t.Expiry.IsZero() && !now.Before(t.Expiry.Add(-refreshMargin))
}
