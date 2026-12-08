package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/docker/sandbox-sdk/go/internal/wire"
)

// FeaturesClient reads the features of the deployment and caches them with their ETag.
type FeaturesClient struct {
	tr *transport
	// slot holds one token; whoever takes it owns cached, and a waiting caller still honours its context.
	slot      chan struct{}
	cached    *Features
	validator string
	fetchedAt time.Time
	maxAge    time.Duration
}

func newFeaturesClient(tr *transport, maxAge time.Duration) *FeaturesClient {
	slot := make(chan struct{}, 1)
	slot <- struct{}{}
	return &FeaturesClient{tr: tr, slot: slot, maxAge: maxAge}
}

func (f *FeaturesClient) acquire(ctx context.Context) error {
	select {
	case <-f.slot:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (f *FeaturesClient) release() { f.slot <- struct{}{} }

// FeatureAspect states whether a behaviour is supported; values the SDK does not know are kept as received.
type FeatureAspect string

// The aspect values the API documents.
const (
	FeatureAspectUnsupported FeatureAspect = "unsupported"
	FeatureAspectOptional    FeatureAspect = "optional"
	FeatureAspectRequired    FeatureAspect = "required"
)

// ActionAuthority says who answers an action; values the SDK does not know are kept as received.
type ActionAuthority string

// The authority values the API documents.
const (
	ActionAuthorityHost      ActionAuthority = "host"
	ActionAuthorityDelegated ActionAuthority = "delegated"
)

// FeaturesLimits are the limits of an action; zero means not stated.
type FeaturesLimits struct {
	MaxBytes            int64
	MaxOutputBytes      int64
	MaxPageSize         int
	MaxFrameBytes       int
	MaxPathBytes        int
	MaxStorageEntries   int
	MaxStoragePathBytes int
}

// FeaturesAction describes the behaviour of one operation; an empty aspect means it does not apply.
type FeaturesAction struct {
	Served            bool
	Authority         ActionAuthority
	Revisions         FeatureAspect
	Replay            FeatureAspect
	Streaming         FeatureAspect
	Resume            FeatureAspect
	Filtering         FeatureAspect
	Ordering          FeatureAspect
	Inputs            []string
	Pagination        []string
	SecretTypes       []string
	OAuthServiceTypes []string
	Limits            FeaturesLimits
}

// Features describes what the deployment serves.
type Features struct {
	ETag string
	// Actions is keyed by action name, `<resource>.<snake action>`.
	Actions map[string]FeaturesAction
}

type featuresAnswer struct {
	Etag    *wire.ETagValue                `json:"etag"`
	Actions map[string]wire.FeaturesAction `json:"actions"`
}

// Get revalidates the cached features with If-None-Match, or reads GET /v0/features when there are none.
func (f *FeaturesClient) Get(ctx context.Context) (Features, error) {
	if err := f.acquire(ctx); err != nil {
		return Features{}, err
	}
	defer f.release()
	if err := f.refresh(ctx); err != nil {
		return Features{}, err
	}
	return f.snapshot(), nil
}

func (f *FeaturesClient) snapshot() Features {
	actions := make(map[string]FeaturesAction, len(f.cached.Actions))
	for name, action := range f.cached.Actions {
		actions[name] = action.clone()
	}
	return Features{ETag: f.cached.ETag, Actions: actions}
}

func (a FeaturesAction) clone() FeaturesAction {
	a.Inputs = slices.Clone(a.Inputs)
	a.Pagination = slices.Clone(a.Pagination)
	a.SecretTypes = slices.Clone(a.SecretTypes)
	a.OAuthServiceTypes = slices.Clone(a.OAuthServiceTypes)
	return a
}

func (f *FeaturesClient) refresh(ctx context.Context) error {
	req := request{method: http.MethodGet, path: "/v0/features", ifNoneMatch: f.validator}
	resp, err := f.tr.do(ctx, req)
	if err != nil {
		return err
	}
	if resp.status == http.StatusNotModified && f.cached != nil {
		f.fetchedAt = time.Now()
		return nil
	}
	var answer featuresAnswer
	if err := resp.decode(&answer); err != nil {
		return err
	}
	headerETag := resp.header.Get("ETag")
	features := Features{ETag: valueOf(answer.Etag), Actions: make(map[string]FeaturesAction, len(answer.Actions))}
	f.validator = headerETag
	switch {
	case features.ETag == "":
		features.ETag = strings.Trim(headerETag, `"`)
	case headerETag == "":
		f.validator = quoted(features.ETag)
	}
	for name, action := range answer.Actions {
		features.Actions[name] = featureAction(action)
	}
	f.cached = &features
	f.fetchedAt = time.Now()
	return nil
}

// served returns the action when the deployment serves it, and ErrNotSupported when it does not.
// Features that cannot be fetched never fail a call: the check is skipped, the action is reported as unknown (nil) and the server answers; only the caller's own ended context is returned.
func (f *FeaturesClient) served(ctx context.Context, action string) (*FeaturesAction, error) {
	if err := f.acquire(ctx); err != nil {
		return nil, err
	}
	defer f.release()
	if f.cached == nil || time.Since(f.fetchedAt) >= f.maxAge {
		if err := f.refresh(ctx); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				if errors.Is(err, ctxErr) {
					return nil, err
				}
				return nil, ctxErr
			}
			return nil, nil
		}
	}
	served, ok := f.cached.Actions[action]
	if !ok || !served.Served {
		return nil, fmt.Errorf("%w: %s", ErrNotSupported, action)
	}
	return &served, nil
}

// require fails with ErrNotSupported when the deployment does not serve the action or does not list one of the inputs.
func (f *FeaturesClient) require(ctx context.Context, action string, inputs ...string) error {
	served, err := f.served(ctx, action)
	if err != nil || served == nil {
		return err
	}
	for _, input := range inputs {
		if !slices.Contains(served.Inputs, input) {
			return fmt.Errorf("%w: input %s of %s", ErrNotSupported, input, action)
		}
	}
	return nil
}

// requireSecretTypes fails with ErrNotSupported when the deployment serves the action and its secret types leave out one of the types.
func (f *FeaturesClient) requireSecretTypes(ctx context.Context, action string, secretTypes ...string) error {
	if len(secretTypes) == 0 {
		return nil
	}
	served, err := f.served(ctx, action)
	if err != nil || served == nil {
		return err
	}
	for _, secretType := range secretTypes {
		if !slices.Contains(served.SecretTypes, secretType) {
			return fmt.Errorf("%w: secret type %s of %s", ErrNotSupported, secretType, action)
		}
	}
	return nil
}

// requireResume fails with ErrNotSupported when the deployment serves the action but reports its resume as unsupported.
func (f *FeaturesClient) requireResume(ctx context.Context, action string) error {
	served, err := f.served(ctx, action)
	if err != nil || served == nil {
		return err
	}
	if served.Resume == FeatureAspectUnsupported {
		return fmt.Errorf("%w: resume of %s", ErrNotSupported, action)
	}
	return nil
}

func featureAction(a wire.FeaturesAction) FeaturesAction {
	action := FeaturesAction{
		Served:            a.Served,
		Authority:         ActionAuthority(valueOf(a.Authority)),
		Revisions:         FeatureAspect(valueOf(a.Revisions)),
		Replay:            FeatureAspect(valueOf(a.Replay)),
		Streaming:         FeatureAspect(valueOf(a.Streaming)),
		Resume:            FeatureAspect(valueOf(a.Resume)),
		Filtering:         FeatureAspect(valueOf(a.Filtering)),
		Ordering:          FeatureAspect(valueOf(a.Ordering)),
		SecretTypes:       valueOf(a.SecretTypes),
		OAuthServiceTypes: valueOf(a.OauthServiceTypes),
	}
	for _, input := range valueOf(a.Inputs) {
		action.Inputs = append(action.Inputs, string(input))
	}
	for _, pagination := range valueOf(a.Pagination) {
		action.Pagination = append(action.Pagination, string(pagination))
	}
	if l := a.Limits; l != nil {
		action.Limits = FeaturesLimits{
			MaxBytes:            valueOf(l.MaxBytes),
			MaxOutputBytes:      valueOf(l.MaxOutputBytes),
			MaxPageSize:         valueOf(l.MaxPageSize),
			MaxFrameBytes:       valueOf(l.MaxFrameBytes),
			MaxPathBytes:        valueOf(l.MaxPathBytes),
			MaxStorageEntries:   valueOf(l.MaxStorageEntries),
			MaxStoragePathBytes: valueOf(l.MaxStoragePathBytes),
		}
	}
	return action
}

func valueOf[T any](p *T) T {
	var zero T
	if p == nil {
		return zero
	}
	return *p
}
