package sandbox

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/docker/sandbox-sdk/go/internal/wire"
)

const (
	operationsPathPrefix = "/v0/operations/"
)

// OperationStatus is the progress of an operation.
type OperationStatus string

// The statuses an operation has.
const (
	OperationStatusRunning   OperationStatus = "running"
	OperationStatusSucceeded OperationStatus = "succeeded"
	OperationStatusFailed    OperationStatus = "failed"
)

// Failure says why a resource or an operation failed.
type Failure struct {
	Reason  string
	Message string
}

// OperationState is what the SDK last knew of an operation.
type OperationState struct {
	ID       string
	Kind     string
	Resource string
	Status   OperationStatus
	// Superseded is true when a later mutation replaced the operation; its status is then failed.
	Superseded bool
	Failure    *Failure
}

// OperationError is the error of an operation that ended in failure; it matches ErrOperationFailed.
type OperationError struct{ State OperationState }

func (e *OperationError) Error() string {
	reason, message := "unknown", ""
	if f := e.State.Failure; f != nil {
		reason, message = f.Reason, f.Message
	}
	return fmt.Sprintf("sandbox: operation %s (%s) failed: %s: %s", e.State.ID, e.State.Kind, reason, message)
}

// Is matches ErrOperationFailed.
func (e *OperationError) Is(target error) bool { return target == ErrOperationFailed }

// Operation is a mutation sent to the API; Wait blocks until it is done and returns the result of the mutation.
type Operation[T any] struct {
	poll       func(ctx context.Context) (OperationState, error)
	interval   time.Duration
	result     func(ctx context.Context) (T, error)
	resourceID string
	onFailure  func()
	failedOnce sync.Once

	mu        sync.Mutex
	state     OperationState
	hasResult bool
	value     T
}

func newOperation[T any](state OperationState, interval time.Duration, poll func(context.Context) (OperationState, error), result func(context.Context) (T, error)) *Operation[T] {
	return &Operation[T]{state: state, interval: interval, poll: poll, result: result}
}

func completed[T any](state OperationState, resourceID string, result func(context.Context) (T, error)) *Operation[T] {
	state.Status = OperationStatusSucceeded
	return &Operation[T]{state: state, result: result, resourceID: resourceID}
}

func returning[T any](value T) func(context.Context) (T, error) {
	return func(context.Context) (T, error) { return value, nil }
}

// ResourceID is the id of the resource the operation acts on, known from the start.
func (o *Operation[T]) ResourceID() string { return o.resourceID }

// State is the last known state of the operation; it moves only while Wait runs.
func (o *Operation[T]) State() OperationState {
	o.mu.Lock()
	defer o.mu.Unlock()
	state := o.state
	if state.Failure != nil {
		failure := *state.Failure
		state.Failure = &failure
	}
	return state
}

func (o *Operation[T]) setState(state OperationState) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.state = state
}

func (o *Operation[T]) fail(state OperationState) error {
	o.failedOnce.Do(func() {
		if o.onFailure != nil {
			o.onFailure()
		}
	})
	return &OperationError{State: state}
}

func (o *Operation[T]) memoizedResult(ctx context.Context) (T, error) {
	o.mu.Lock()
	if o.hasResult {
		value := o.value
		o.mu.Unlock()
		return value, nil
	}
	o.mu.Unlock()
	value, err := o.result(ctx)
	if err != nil {
		var zero T
		return zero, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.hasResult {
		o.value, o.hasResult = value, true
	}
	return o.value, nil
}

// Wait polls the operation until it is done, every poll interval, or until the context ends, which leaves the operation to wait on again.
// Every Wait returns the same result; a failed operation is an *OperationError.
func (o *Operation[T]) Wait(ctx context.Context) (T, error) {
	var zero T
	for {
		state := o.State()
		switch state.Status {
		case OperationStatusSucceeded:
			return o.memoizedResult(ctx)
		case OperationStatusFailed:
			return zero, o.fail(state)
		}
		polled, err := o.poll(ctx)
		if err != nil {
			return zero, err
		}
		o.setState(polled)
		if polled.Status != OperationStatusSucceeded && polled.Status != OperationStatusFailed {
			if err := sleep(ctx, o.interval); err != nil {
				return zero, err
			}
		}
	}
}

type operationPoller struct {
	tr       *transport
	features *FeaturesClient
}

func (p operationPoller) poller(id string) func(context.Context) (OperationState, error) {
	return func(ctx context.Context) (OperationState, error) {
		if err := p.features.require(ctx, "operation.get"); err != nil {
			return OperationState{}, err
		}
		resp, err := p.tr.do(ctx, request{method: http.MethodGet, path: operationsPathPrefix + url.PathEscape(id)})
		if err != nil {
			return OperationState{}, err
		}
		var op wire.Operation
		if err := resp.decode(&op); err != nil {
			return OperationState{}, err
		}
		state := OperationState{ID: op.Id, Kind: op.Kind, Resource: op.Resource, Status: OperationStatus(op.Status), Superseded: op.Superseded}
		if op.Failure != nil {
			state.Failure = &Failure{Reason: op.Failure.Reason, Message: op.Failure.Message}
		}
		return state, nil
	}
}

func operationID(baseURL, location string) (string, error) {
	refused := fmt.Errorf("sandbox: operation location %q is not an operation of the API host", location)
	base, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}
	target, err := base.Parse(location)
	if err != nil || target.Scheme != base.Scheme || target.Host != base.Host {
		return "", refused
	}
	rest, found := strings.CutPrefix(target.EscapedPath(), operationsPathPrefix)
	if !found || rest == "" || strings.Contains(rest, "/") {
		return "", refused
	}
	id, err := url.PathUnescape(rest)
	if err != nil || id == "" || strings.Contains(id, "/") {
		return "", refused
	}
	return id, nil
}
