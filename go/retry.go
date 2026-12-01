package sandbox

import (
	"errors"
	"time"
)

// RetryPolicy bounds the SDK's own retries; see the Retries rules of the README.
type RetryPolicy struct {
	// MaxAttempts is the total number of attempts of a call, the first included; at least 1.
	MaxAttempts int
	// Delay is the wait before a retry when the answer gives none.
	Delay time.Duration
	// MaxDelay is the longest wait the SDK accepts, Retry-After included; a longer one ends the call with the last answer.
	MaxDelay time.Duration
}

// DefaultRetryPolicy is the policy of a client without WithRetryPolicy: 4 attempts, 1 second, at most 30 seconds.
func DefaultRetryPolicy() RetryPolicy {
	return RetryPolicy{MaxAttempts: 4, Delay: time.Second, MaxDelay: 30 * time.Second}
}

// WithRetryPolicy replaces the default retry policy; MaxAttempts 1 disables retries.
func WithRetryPolicy(policy RetryPolicy) Option { return func(o *options) { o.retry = policy } }

func (p RetryPolicy) validate() error {
	if p.MaxAttempts < 1 || p.Delay < 0 || p.MaxDelay < 0 {
		return errors.New("sandbox: WithRetryPolicy needs MaxAttempts of at least 1 and non-negative durations")
	}
	return nil
}
