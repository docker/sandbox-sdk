package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/docker/sandbox-sdk/go/internal/wire"
)

// SandboxStatus is the lifecycle status of a sandbox; values the SDK does not know are kept as received.
type SandboxStatus string

// The statuses the API documents.
const (
	SandboxStatusCreating    SandboxStatus = "creating"
	SandboxStatusStarting    SandboxStatus = "starting"
	SandboxStatusRunning     SandboxStatus = "running"
	SandboxStatusDegraded    SandboxStatus = "degraded"
	SandboxStatusStopping    SandboxStatus = "stopping"
	SandboxStatusStopped     SandboxStatus = "stopped"
	SandboxStatusDeleting    SandboxStatus = "deleting"
	SandboxStatusFailed      SandboxStatus = "failed"
	SandboxStatusUnspecified SandboxStatus = "unspecified"
)

// KitKind is the kind of a kit; values the SDK does not know are kept as received.
type KitKind string

// The kinds the API documents.
const (
	KitKindWorkload KitKind = "workload"
	KitKindMixin    KitKind = "mixin"
)

// SandboxCredentialBindingOutcome is how a credential a kit declares was answered; values the SDK does not know are kept as received.
type SandboxCredentialBindingOutcome string

// The credential binding outcomes the API documents.
const (
	SandboxCredentialBindingOutcomeBound   SandboxCredentialBindingOutcome = "bound"
	SandboxCredentialBindingOutcomeSkipped SandboxCredentialBindingOutcome = "skipped"
)

// SandboxVolumeBindingOutcome is how a volume path a kit declares was answered; values the SDK does not know are kept as received.
type SandboxVolumeBindingOutcome string

// The volume binding outcomes the API documents.
const (
	SandboxVolumeBindingOutcomeBound     SandboxVolumeBindingOutcome = "bound"
	SandboxVolumeBindingOutcomeEphemeral SandboxVolumeBindingOutcome = "ephemeral"
	SandboxVolumeBindingOutcomeRetained  SandboxVolumeBindingOutcome = "retained"
)

// SandboxCredentialBinding is the outcome of one credential service the kits of a sandbox declare; SecretID is set only when it is bound.
type SandboxCredentialBinding struct {
	Service    string
	SecretID   string
	Outcome    SandboxCredentialBindingOutcome
	DeclaredBy string
}

// SandboxVolumeBinding is the outcome of one volume path the kits of a sandbox declare; VolumeID is set only when it is bound.
type SandboxVolumeBinding struct {
	Path       string
	VolumeID   string
	Outcome    SandboxVolumeBindingOutcome
	DeclaredBy string
}

// SandboxBindings is how the credentials and volumes the kits of a sandbox declare were answered, as a read reports them; empty when it reports none.
type SandboxBindings struct {
	Credentials []SandboxCredentialBinding
	Volumes     []SandboxVolumeBinding
}

// SandboxKit is a kit a sandbox applied.
type SandboxKit struct {
	Ref    string
	Digest string
	Kind   KitKind
	Name   string
	Args   map[string]string
}

// SandboxInfo is the state of a sandbox when it was read; ETag is its revision without quotes.
// A handle from a list leaves Environment, Labels and Failure empty; Refresh reads the full resource.
type SandboxInfo struct {
	ID          string
	DisplayName string
	Status      SandboxStatus
	ETag        string
	CreatedAt   time.Time
	ImageRef    string
	Kits        []SandboxKit
	Bindings    SandboxBindings
	Environment map[string]string
	Labels      map[string]string
	OnTimeout   OnTimeout
	Failure     *Failure
}

func sandboxInfo(s wire.Sandbox) SandboxInfo {
	info := SandboxInfo{
		ID:          s.Id,
		DisplayName: valueOf(s.DisplayName),
		Status:      SandboxStatus(s.Status),
		ETag:        valueOf(s.Etag),
		CreatedAt:   valueOf(s.CreatedAt),
		ImageRef:    valueOf(s.ImageRef),
		Bindings:    sandboxBindings(valueOf(s.Bindings)),
		Environment: maps.Clone(valueOf(s.Environment)),
		Labels:      maps.Clone(valueOf(s.Labels)),
		OnTimeout:   OnTimeout(valueOf(s.OnTimeout)),
	}
	for _, kit := range valueOf(s.Kits) {
		info.Kits = append(info.Kits, SandboxKit{Ref: kit.Ref, Digest: valueOf(kit.Digest), Kind: KitKind(kit.Kind), Name: valueOf(kit.Name), Args: maps.Clone(valueOf(kit.Args))})
	}
	if s.Failure != nil {
		info.Failure = &Failure{Reason: s.Failure.Reason, Message: s.Failure.Message}
	}
	return info
}

func sandboxBindings(b wire.SandboxBindings) SandboxBindings {
	var bindings SandboxBindings
	for _, credential := range b.Credentials {
		bindings.Credentials = append(bindings.Credentials, SandboxCredentialBinding{Service: credential.Service, SecretID: valueOf(credential.SecretId), Outcome: SandboxCredentialBindingOutcome(credential.Outcome), DeclaredBy: credential.DeclaredBy})
	}
	for _, volume := range b.Volumes {
		bindings.Volumes = append(bindings.Volumes, SandboxVolumeBinding{Path: volume.Path, VolumeID: valueOf(volume.VolumeId), Outcome: SandboxVolumeBindingOutcome(volume.Outcome), DeclaredBy: volume.DeclaredBy})
	}
	return bindings
}

func (i SandboxInfo) clone() SandboxInfo {
	i.Kits = slices.Clone(i.Kits)
	for k := range i.Kits {
		i.Kits[k].Args = maps.Clone(i.Kits[k].Args)
	}
	i.Bindings.Credentials = slices.Clone(i.Bindings.Credentials)
	i.Bindings.Volumes = slices.Clone(i.Bindings.Volumes)
	i.Environment = maps.Clone(i.Environment)
	i.Labels = maps.Clone(i.Labels)
	if i.Failure != nil {
		failure := *i.Failure
		i.Failure = &failure
	}
	return i
}

// Sandbox is a live handle to a sandbox: it holds the state last read and replaces it when a call on it succeeds; it is safe for concurrent use.
type Sandbox struct {
	client *SandboxesClient
	id     string
	state  handleState[SandboxInfo]

	createdFrom *SandboxSpec
}

// ID is the id of the sandbox.
func (s *Sandbox) ID() string { return s.id }

// DisplayName is the display name of the sandbox as last read.
func (s *Sandbox) DisplayName() string { return s.state.current().DisplayName }

// Status is the status of the sandbox as last read.
func (s *Sandbox) Status() SandboxStatus { return s.state.current().Status }

// Info is a copy of the state last read.
func (s *Sandbox) Info() SandboxInfo { return s.state.current().clone() }

// String is the id, display name and status of the sandbox as last read, such as `sbx1 "demo" (running)`; empty for a zero Sandbox.
func (s *Sandbox) String() string {
	info, ok := s.state.load()
	if !ok {
		return ""
	}
	return fmt.Sprintf("%s %q (%s)", s.id, info.DisplayName, info.Status)
}

func (s *Sandbox) storeAnswer(resp *response) error {
	info, err := decodeSandboxInfo(resp)
	if err != nil {
		return err
	}
	answerReportsBindings := len(info.Bindings.Credentials) > 0 || len(info.Bindings.Volumes) > 0
	// An answer that reports no bindings keeps those of the state it replaces.
	s.state.storeFrom(s.state.ticket(), func(replaced SandboxInfo) SandboxInfo {
		if !answerReportsBindings {
			info.Bindings = replaced.Bindings
		}
		return info
	})
	return nil
}

type callOptions struct {
	idempotencyKey string
}

// CallOption adjusts one call of a method that takes options.
type CallOption func(*callOptions)

// WithIdempotencyKey supplies the Idempotency-Key of the call instead of a generated one.
func WithIdempotencyKey(key string) CallOption {
	return func(o *callOptions) { o.idempotencyKey = key }
}

var validIdempotencyKey = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func resolve(opts []CallOption) (callOptions, error) {
	var o callOptions
	for _, opt := range opts {
		opt(&o)
	}
	if o.idempotencyKey != "" && !validIdempotencyKey.MatchString(o.idempotencyKey) {
		return o, fmt.Errorf("sandbox: idempotency key %q must be 1 to 128 characters from [A-Za-z0-9._:-]", o.idempotencyKey)
	}
	if o.idempotencyKey == "" {
		key, err := newRequestID()
		if err != nil {
			return o, err
		}
		o.idempotencyKey = key
	}
	return o, nil
}

// SandboxesClient works on the sandboxes of the account.
type SandboxesClient struct {
	tr                *transport
	features          *FeaturesClient
	concurrencyChecks bool
	kits              *KitsClient
	secrets           *SecretsClient
}

func (c *SandboxesClient) handle(info SandboxInfo) *Sandbox {
	s := &Sandbox{client: c, id: info.ID}
	s.state.init(info)
	return s
}

func sandboxPath(id string) string { return "/v0/sandboxes/" + url.PathEscape(id) }

const (
	operationKindCreate = "sandbox-create"
	operationKindStart  = "sandbox-start"
	operationKindStop   = "sandbox-stop"
	operationKindDelete = "sandbox-delete"
)

func sandboxOperation(kind, id string) OperationState {
	return OperationState{Kind: kind, Resource: sandboxPath(id)}
}

func decodeSandboxInfo(resp *response) (SandboxInfo, error) {
	var s wire.Sandbox
	if err := resp.decode(&s); err != nil {
		return SandboxInfo{}, err
	}
	if s.Etag == nil {
		if etag := strings.Trim(resp.header.Get("ETag"), `"`); etag != "" {
			s.Etag = &etag
		}
	}
	return sandboxInfo(s), nil
}

func (c *SandboxesClient) read(ctx context.Context, id string) (SandboxInfo, error) {
	if err := c.features.require(ctx, "sandbox.get"); err != nil {
		return SandboxInfo{}, err
	}
	resp, err := c.tr.do(ctx, request{method: http.MethodGet, path: sandboxPath(id)})
	if err != nil {
		return SandboxInfo{}, err
	}
	return decodeSandboxInfo(resp)
}

// Get reads GET /v0/sandboxes/{id} into a new handle.
func (c *SandboxesClient) Get(ctx context.Context, id string) (*Sandbox, error) {
	info, err := c.read(ctx, id)
	if err != nil {
		return nil, err
	}
	return c.handle(info), nil
}

// GetByDisplayName lists the sandboxes filtered on display_name, keeps those whose display name is exactly displayName,
// and reads the one it finds as Get does.
// No match is an error that matches ErrNotFound; several are an error that matches ErrDisplayNameNotUnique and names their ids.
func (c *SandboxesClient) GetByDisplayName(ctx context.Context, displayName string) (*Sandbox, error) {
	if displayName == "" {
		return nil, errors.New("sandbox: GetByDisplayName needs a display name")
	}
	var ids []string
	for found, err := range c.List(ctx, SandboxListOptions{DisplayName: displayName}) {
		if err != nil {
			return nil, err
		}
		if found.DisplayName() == displayName {
			ids = append(ids, found.ID())
		}
	}
	switch len(ids) {
	case 0:
		return nil, fmt.Errorf("%w: no sandbox has the display name %q", ErrNotFound, displayName)
	case 1:
		return c.Get(ctx, ids[0])
	default:
		return nil, fmt.Errorf("%w %q: %s", ErrDisplayNameNotUnique, displayName, strings.Join(ids, ", "))
	}
}

// CreateOption is what Create and BeginCreate take: WithDisplayName, a SpecOption such as WithKit, a SandboxSpec, or a CallOption such as WithIdempotencyKey.
type CreateOption interface{ applyCreate(*createOptions) }

type createOptions struct {
	displayName string
	specs       []SandboxSpec
	specOptions []SpecOption
	calls       []CallOption
}

type createOption func(*createOptions)

func (f createOption) applyCreate(c *createOptions) { f(c) }
func (o SpecOption) applyCreate(c *createOptions)   { c.specOptions = append(c.specOptions, o) }
func (s SandboxSpec) applyCreate(c *createOptions)  { c.specs = append(c.specs, s) }
func (o CallOption) applyCreate(c *createOptions)   { c.calls = append(c.calls, o) }

// WithDisplayName sets the display name of the created sandbox; an empty name sends none.
func WithDisplayName(displayName string) CreateOption {
	return createOption(func(c *createOptions) { c.displayName = displayName })
}

func (c createOptions) spec() (SandboxSpec, error) {
	var base SandboxSpec
	switch len(c.specs) {
	case 0:
	case 1:
		base = c.specs[0]
	default:
		return SandboxSpec{}, errors.New("sandbox: Create takes at most one SandboxSpec")
	}
	spec := base.with(c.specOptions)
	if err := spec.checkSize(); err != nil {
		return SandboxSpec{}, err
	}
	if err := spec.checkInlineSecrets(); err != nil {
		return SandboxSpec{}, err
	}
	return spec, nil
}

// Create creates a sandbox and waits until its creation is done, or until the context ends.
// Options given beside a SandboxSpec apply on top of it and leave it unchanged.
// When the create fails after the API accepted it, the SDK deletes the sandbox, best effort, and returns the original error.
func (c *SandboxesClient) Create(ctx context.Context, opts ...CreateOption) (*Sandbox, error) {
	op, err := c.BeginCreate(ctx, opts...)
	if err != nil {
		return nil, err
	}
	created, err := op.Wait(ctx)
	if err != nil {
		if !errors.Is(err, ErrOperationFailed) {
			c.discard(ctx, op.ResourceID())
		}
		return nil, err
	}
	return created, nil
}

// BeginCreate sends the create of Create and returns at once with the operation to wait for; the sandbox is deleted, best effort, when the operation ends in failure.
func (c *SandboxesClient) BeginCreate(ctx context.Context, opts ...CreateOption) (*Operation[*Sandbox], error) {
	var create createOptions
	for _, opt := range opts {
		opt.applyCreate(&create)
	}
	spec, err := create.spec()
	if err != nil {
		return nil, err
	}
	if err := c.features.require(ctx, "sandbox.create", spec.inputs()...); err != nil {
		return nil, err
	}
	if err := c.features.requireSecretTypes(ctx, "sandbox.create", spec.inlineSecretTypes()...); err != nil {
		return nil, err
	}
	call, err := resolve(create.calls)
	if err != nil {
		return nil, err
	}
	spec, err = c.BindDefaultSecrets(ctx, spec)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(spec.createRequest(create.displayName))
	if err != nil {
		return nil, fmt.Errorf("sandbox: encode sandbox spec: %w", err)
	}
	secretValues := spec.inlineSecretValues()
	resp, err := c.tr.do(ctx, request{method: http.MethodPost, path: "/v0/sandboxes", body: body, idempotencyKey: call.idempotencyKey})
	if err != nil {
		return nil, redactEchoes(err, secretValues)
	}
	info, err := decodeSandboxInfo(resp)
	if err != nil {
		return nil, err
	}
	created := c.handle(info)
	created.createdFrom = &SandboxSpec{kits: slices.Clone(spec.kits)}
	read := redactingEchoes(created.refreshed, secretValues)
	if resp.status != http.StatusAccepted {
		return completed(sandboxOperation(operationKindCreate, created.ID()), created.ID(), read), nil
	}
	op, err := awaitAccepted(c, resp, operationKindCreate, created.ID(), read)
	if err != nil {
		c.discard(ctx, created.ID())
		return nil, err
	}
	op.poll = pollRedactingEchoes(op.poll, secretValues)
	op.onFailure = func() { c.discard(ctx, created.ID()) }
	return op, nil
}

const discardTimeout = 30 * time.Second

// discard deletes a sandbox nobody holds a handle to; it is best effort, ignores its own error and does not wait for the delete operation.
func (c *SandboxesClient) discard(ctx context.Context, id string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), discardTimeout)
	defer cancel()
	key, _ := newRequestID()
	_, _ = c.tr.do(ctx, request{method: http.MethodDelete, path: sandboxPath(id), query: url.Values{"force": {"true"}}, idempotencyKey: key})
}

// redactingEchoes calls call and replaces the submitted values the server echoes in its error, as redactEchoes does.
func redactingEchoes[T any](call func(context.Context) (T, error), values []string) func(context.Context) (T, error) {
	return func(ctx context.Context) (T, error) {
		value, err := call(ctx)
		return value, redactEchoes(err, values)
	}
}

// pollRedactingEchoes polls as redactingEchoes does and also replaces the submitted values the server echoes in the operation's Failure.Message.
func pollRedactingEchoes(poll func(context.Context) (OperationState, error), values []string) func(context.Context) (OperationState, error) {
	replacer := echoReplacer(values)
	if replacer == nil {
		return poll
	}
	redactingPoll := redactingEchoes(poll, values)
	return func(ctx context.Context) (OperationState, error) {
		state, err := redactingPoll(ctx)
		if state.Failure != nil {
			state.Failure.Message = replacer.Replace(state.Failure.Message)
		}
		return state, err
	}
}

func awaitAccepted[T any](c *SandboxesClient, resp *response, kind, id string, result func(context.Context) (T, error)) (*Operation[T], error) {
	opID, err := operationID(c.tr.baseURL, resp.header.Get("Location"))
	if err != nil {
		return nil, fmt.Errorf("%w (sandbox %s: the mutation was accepted)", err, id)
	}
	poller := operationPoller{tr: c.tr, features: c.features}
	state := sandboxOperation(kind, id)
	state.ID, state.Status = opID, OperationStatusRunning
	op := newOperation(state, c.tr.pollInterval, poller.poller(opID), result)
	op.resourceID = id
	return op, nil
}

// SandboxOrder is an ordering of a sandbox list.
type SandboxOrder string

// The orderings of a sandbox list.
const (
	SandboxOrderCreatedAtAsc  SandboxOrder = "created_at asc"
	SandboxOrderCreatedAtDesc SandboxOrder = "created_at desc"
	SandboxOrderIDAsc         SandboxOrder = "id asc"
	SandboxOrderIDDesc        SandboxOrder = "id desc"
)

// SandboxListOptions filters, orders and sizes the pages of a sandbox list; the zero value lists everything.
type SandboxListOptions struct {
	Status      SandboxStatus
	DisplayName string
	KitName     string
	OrderBy     SandboxOrder
	// Limit is the number of items per page; zero leaves it to the deployment.
	Limit int
}

func (o SandboxListOptions) query(pageCursor string) (url.Values, error) {
	for _, value := range []string{o.DisplayName, o.KitName, string(o.Status)} {
		if strings.Contains(value, ",") {
			return nil, fmt.Errorf("sandbox: filter value %q contains a comma", value)
		}
	}
	query := url.Values{}
	var terms []string
	if o.DisplayName != "" {
		terms = append(terms, "display_name="+o.DisplayName)
	}
	if o.KitName != "" {
		terms = append(terms, "kit_name="+o.KitName)
	}
	if o.Status != "" {
		terms = append(terms, "status="+string(o.Status))
	}
	if len(terms) > 0 {
		query.Set("filter", strings.Join(terms, ","))
	}
	if o.OrderBy != "" {
		query.Set("order_by", string(o.OrderBy))
	}
	if o.Limit > 0 {
		query.Set("limit", strconv.Itoa(o.Limit))
	}
	if pageCursor != "" {
		query.Set("page_cursor", pageCursor)
	}
	return query, nil
}

// ListPage reads one page of GET /v0/sandboxes; an empty cursor reads the first. Each handle holds a partial state until Refresh.
func (c *SandboxesClient) ListPage(ctx context.Context, opts SandboxListOptions, pageCursor string) (Page[*Sandbox], error) {
	if err := c.features.require(ctx, "sandbox.list"); err != nil {
		return Page[*Sandbox]{}, err
	}
	query, err := opts.query(pageCursor)
	if err != nil {
		return Page[*Sandbox]{}, err
	}
	resp, err := c.tr.do(ctx, request{method: http.MethodGet, path: "/v0/sandboxes", query: query})
	if err != nil {
		return Page[*Sandbox]{}, err
	}
	var list wire.SandboxList
	if err := resp.decode(&list); err != nil {
		return Page[*Sandbox]{}, err
	}
	page := Page[*Sandbox]{NextPageCursor: valueOf(list.NextPageCursor), TotalCount: list.TotalCount}
	for _, summary := range list.Sandboxes {
		page.Items = append(page.Items, c.handle(sandboxInfo(summaryAsSandbox(summary))))
	}
	return page, nil
}

func summaryAsSandbox(s wire.SandboxSummary) wire.Sandbox {
	return wire.Sandbox{Id: s.Id, Status: s.Status, Etag: s.Etag, CreatedAt: s.CreatedAt, DisplayName: s.DisplayName, ImageRef: s.ImageRef, Kits: s.Kits, Bindings: s.Bindings, OnTimeout: s.OnTimeout}
}

// List iterates over the sandboxes, fetching a page only when the loop asks for more items; an error ends the iteration.
func (c *SandboxesClient) List(ctx context.Context, opts SandboxListOptions) iter.Seq2[*Sandbox, error] {
	return pages(ctx, func(ctx context.Context, pageCursor string) (Page[*Sandbox], error) {
		return c.ListPage(ctx, opts, pageCursor)
	})
}

func quoted(etag string) string {
	if etag == "" {
		return ""
	}
	return `"` + etag + `"`
}

func (s *Sandbox) precondition() (string, error) {
	if !s.client.concurrencyChecks {
		return "", nil
	}
	etag := s.state.current().ETag
	if etag == "" {
		return "", fmt.Errorf("sandbox: the handle of sandbox %s has no ETag; call Refresh first", s.id)
	}
	return quoted(etag), nil
}

func (s *Sandbox) action(ctx context.Context, name string, req request) (*response, error) {
	if err := s.client.features.require(ctx, name); err != nil {
		return nil, err
	}
	return s.client.tr.do(ctx, req)
}

// Refresh reads the sandbox again and replaces the state of the handle.
func (s *Sandbox) Refresh(ctx context.Context) error {
	ticket := s.state.ticket()
	info, err := s.client.read(ctx, s.id)
	if err != nil {
		return err
	}
	s.state.store(ticket, info)
	return nil
}

func (s *Sandbox) refreshed(ctx context.Context) (*Sandbox, error) {
	if err := s.Refresh(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// SandboxPatch is a JSON Merge Patch of a sandbox; an empty field is left unchanged.
type SandboxPatch struct {
	DisplayName string
}

// Update patches the sandbox and stores the answer in the handle; under WithConcurrencyChecks it sends If-Match with the handle's ETag, a stale ETag is an error that matches ErrFailedPrecondition, and a handle without an ETag is refused before any request.
func (s *Sandbox) Update(ctx context.Context, patch SandboxPatch, opts ...CallOption) error {
	ifMatch, err := s.precondition()
	if err != nil {
		return err
	}
	call, err := resolve(opts)
	if err != nil {
		return err
	}
	var wirePatch wire.SandboxPatch
	if patch.DisplayName != "" {
		wirePatch.DisplayName = &patch.DisplayName
	}
	body, err := json.Marshal(wirePatch)
	if err != nil {
		return fmt.Errorf("sandbox: encode sandbox patch: %w", err)
	}
	resp, err := s.action(ctx, "sandbox.update", request{
		method: http.MethodPatch, path: sandboxPath(s.id), body: body, contentType: "application/merge-patch+json",
		idempotencyKey: call.idempotencyKey, ifMatch: ifMatch,
	})
	if err != nil {
		return err
	}
	return s.storeAnswer(resp)
}

// Start starts the sandbox and waits until it is done, or until the context ends; under WithConcurrencyChecks it is conditional on the handle's ETag, as Update is.
func (s *Sandbox) Start(ctx context.Context, opts ...CallOption) error {
	op, err := s.BeginStart(ctx, opts...)
	if err != nil {
		return err
	}
	_, err = op.Wait(ctx)
	return err
}

// BeginStart sends the start and returns at once with the operation to wait for; its Wait updates the handle and returns it.
func (s *Sandbox) BeginStart(ctx context.Context, opts ...CallOption) (*Operation[*Sandbox], error) {
	return s.transition(ctx, "sandbox.start", operationKindStart, "/start", opts)
}

// Stop stops the sandbox and waits until it is done, or until the context ends; under WithConcurrencyChecks it is conditional on the handle's ETag, as Update is.
func (s *Sandbox) Stop(ctx context.Context, opts ...CallOption) error {
	op, err := s.BeginStop(ctx, opts...)
	if err != nil {
		return err
	}
	_, err = op.Wait(ctx)
	return err
}

// BeginStop sends the stop and returns at once with the operation to wait for; its Wait updates the handle and returns it.
func (s *Sandbox) BeginStop(ctx context.Context, opts ...CallOption) (*Operation[*Sandbox], error) {
	return s.transition(ctx, "sandbox.stop", operationKindStop, "/stop", opts)
}

func (s *Sandbox) transition(ctx context.Context, feature, kind, suffix string, opts []CallOption) (*Operation[*Sandbox], error) {
	call, err := resolve(opts)
	if err != nil {
		return nil, err
	}
	ifMatch, err := s.precondition()
	if err != nil {
		return nil, err
	}
	resp, err := s.action(ctx, feature, request{
		method: http.MethodPost, path: sandboxPath(s.id) + suffix, idempotencyKey: call.idempotencyKey, ifMatch: ifMatch,
	})
	if err != nil {
		return nil, err
	}
	if resp.status != http.StatusAccepted {
		if err := s.storeAnswer(resp); err != nil {
			return nil, err
		}
		return completed(sandboxOperation(kind, s.id), s.id, returning(s)), nil
	}
	return awaitAccepted(s.client, resp, kind, s.id, s.refreshed)
}

// Delete deletes the sandbox, even when it is running, and waits until it is done, or until the context ends; a sandbox that is already gone is success.
// Under WithConcurrencyChecks it is conditional on the handle's ETag, as Update is.
func (s *Sandbox) Delete(ctx context.Context, opts ...CallOption) error {
	op, err := s.BeginDelete(ctx, opts...)
	if err != nil {
		return err
	}
	_, err = op.Wait(ctx)
	return err
}

// BeginDelete sends the delete and returns at once with the operation to wait for; it never reads the features.
func (s *Sandbox) BeginDelete(ctx context.Context, opts ...CallOption) (*Operation[struct{}], error) {
	call, err := resolve(opts)
	if err != nil {
		return nil, err
	}
	ifMatch, err := s.precondition()
	if err != nil {
		return nil, err
	}
	return s.client.beginDelete(ctx, s.id, call.idempotencyKey, ifMatch)
}

func (c *SandboxesClient) beginDelete(ctx context.Context, id, idempotencyKey, ifMatch string) (*Operation[struct{}], error) {
	resp, err := c.tr.do(ctx, request{
		method: http.MethodDelete, path: sandboxPath(id), query: url.Values{"force": {"true"}},
		idempotencyKey: idempotencyKey, ifMatch: ifMatch,
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	if err != nil || resp.status != http.StatusAccepted {
		return completed(sandboxOperation(operationKindDelete, id), id, returning(struct{}{})), nil
	}
	return awaitAccepted(c, resp, operationKindDelete, id, returning(struct{}{}))
}

// Delete deletes the sandbox with the id as Sandbox.Delete does, without a handle and without If-Match, even under WithConcurrencyChecks.
func (c *SandboxesClient) Delete(ctx context.Context, id string, opts ...CallOption) error {
	op, err := c.BeginDelete(ctx, id, opts...)
	if err != nil {
		return err
	}
	_, err = op.Wait(ctx)
	return err
}

// BeginDelete sends the delete of Delete and returns at once with the operation to wait for; it never reads the features.
func (c *SandboxesClient) BeginDelete(ctx context.Context, id string, opts ...CallOption) (*Operation[struct{}], error) {
	if id == "" {
		return nil, errors.New("sandbox: Sandboxes.Delete needs a sandbox id")
	}
	call, err := resolve(opts)
	if err != nil {
		return nil, err
	}
	return c.beginDelete(ctx, id, call.idempotencyKey, "")
}

// RenewTimeout resets the deadline of the sandbox to now plus the timeout, rounded up to whole seconds; it takes no idempotency key.
func (s *Sandbox) RenewTimeout(ctx context.Context, timeout time.Duration) error {
	body, err := json.Marshal(wire.SandboxRenewTimeoutRequest{TimeoutSeconds: seconds(timeout)})
	if err != nil {
		return fmt.Errorf("sandbox: encode renew-timeout request: %w", err)
	}
	resp, err := s.action(ctx, "sandbox.renew_timeout", request{method: http.MethodPost, path: sandboxPath(s.id) + "/renew-timeout", body: body})
	if err != nil {
		return err
	}
	return s.storeAnswer(resp)
}
