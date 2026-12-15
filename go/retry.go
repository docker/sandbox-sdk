package sandbox

import (
	"errors"
	"time"
)

// RetryPolicy bounds automatic retries.
type RetryPolicy struct {
	// MaxAttempts is the total number of attempts, including the first (1 disables retries).
	MaxAttempts int
	// Delay is the wait before a retry when the response provides no Retry-After.
	Delay time.Duration
	// MaxDelay caps retry waits, including Retry-After; a longer wait stops retrying.
	MaxDelay time.Duration
}

// DefaultRetryPolicy returns 4 attempts, 1s delay, and 30s max delay.
func DefaultRetryPolicy() RetryPolicy {
	return RetryPolicy{MaxAttempts: 4, Delay: time.Second, MaxDelay: 30 * time.Second}
}

func WithClientRetryPolicy(policy RetryPolicy) ClientOption {
	return func(o *options) { o.retry = policy }
}

func (p RetryPolicy) validate() error {
	if p.MaxAttempts < 1 || p.Delay < 0 || p.MaxDelay < 0 {
		return errors.New("sandbox: WithClientRetryPolicy needs MaxAttempts of at least 1 and non-negative durations")
	}
	return nil
}
