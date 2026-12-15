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

type SandboxStatus string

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

type KitKind string

const (
	KitKindWorkload KitKind = "workload"
	KitKindMixin    KitKind = "mixin"
)

type SandboxCredentialBindingOutcome string

const (
	SandboxCredentialBindingOutcomeBound   SandboxCredentialBindingOutcome = "bound"
	SandboxCredentialBindingOutcomeSkipped SandboxCredentialBindingOutcome = "skipped"
)

type SandboxVolumeBindingOutcome string

const (
	SandboxVolumeBindingOutcomeBound     SandboxVolumeBindingOutcome = "bound"
	SandboxVolumeBindingOutcomeEphemeral SandboxVolumeBindingOutcome = "ephemeral"
	SandboxVolumeBindingOutcomeRetained  SandboxVolumeBindingOutcome = "retained"
)

type SandboxCredentialBinding struct {
	Service    string
	SecretID   string
	Outcome    SandboxCredentialBindingOutcome
	DeclaredBy string
}

type SandboxVolumeBinding struct {
	Path       string
	VolumeID   string
	Outcome    SandboxVolumeBindingOutcome
	DeclaredBy string
}

type SandboxBindings struct {
	Credentials []SandboxCredentialBinding
	Volumes     []SandboxVolumeBinding
}

type SandboxKit struct {
	Ref    string
	Digest string
	Kind   KitKind
	Name   string
	Args   map[string]string
}

// SandboxPort is a port of a sandbox.
// Protocol is the lowercase protocol name, for example tcp, udp, tcp4, tcp6, udp4 or udp6.
type SandboxPort struct {
	Number   int
	Protocol PortProtocol
	URL      string
}

// SandboxEndpoint is the endpoint of a sandbox as the API reports it.
// Protocol is the lowercase endpoint protocol, for example http.
type SandboxEndpoint struct {
	URI        string
	Protocol   string
	APIVersion string
	SandboxID  string
	Audience   string
}

// SandboxInfo is a snapshot of a sandbox.
// Handles returned by List/ListPage omit Environment, Labels, Ports, Endpoint, and Failure until Refresh; Partial reports that.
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
	Ports       []SandboxPort
	// Endpoint is nil when the API reports none.
	Endpoint *SandboxEndpoint
	// Partial is true for a snapshot that came from a list and has not been refreshed since.
	Partial bool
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
	for _, port := range valueOf(s.Ports) {
		info.Ports = append(info.Ports, SandboxPort{Number: int(port.SandboxPort), Protocol: PortProtocol(valueOf(port.Protocol)), URL: valueOf(port.Url)})
	}
	if s.Endpoint != nil {
		info.Endpoint = &SandboxEndpoint{
			URI: s.Endpoint.Uri, Protocol: s.Endpoint.Protocol, APIVersion: s.Endpoint.ApiVersion,
			SandboxID: s.Endpoint.SandboxId, Audience: valueOf(s.Endpoint.Audience),
		}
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
	i.Ports = slices.Clone(i.Ports)
	if i.Endpoint != nil {
		i.Endpoint = new(*i.Endpoint)
	}
	if i.Failure != nil {
		failure := *i.Failure
		i.Failure = &failure
	}
	return i
}

// Sandbox is a handle to a sandbox; safe for concurrent use.
type Sandbox struct {
	client *SandboxesClient
	id     string
	state  handleState[SandboxInfo]

	createdFrom *SandboxSpec
}

func (s *Sandbox) ID() string { return s.id }

func (s *Sandbox) DisplayName() string { return s.state.current().DisplayName }

func (s *Sandbox) Status() SandboxStatus { return s.state.current().Status }

func (s *Sandbox) Info() SandboxInfo { return s.state.current().clone() }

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

// CallOption is not tied to one family: it is accepted by the calls whose signature takes ...CallOption, and by every call that takes a CreateOption or a ProcessOption.
type CallOption func(*callOptions)

// WithIdempotencyKey supplies the Idempotency-Key header instead of generating one.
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

// Get fetches a sandbox by id.
func (c *SandboxesClient) Get(ctx context.Context, id string) (*Sandbox, error) {
	info, err := c.read(ctx, id)
	if err != nil {
		return nil, err
	}
	return c.handle(info), nil
}

// GetByDisplayName returns the single sandbox matching displayName, or ErrNotFound / ErrDisplayNameNotUnique.
func (c *SandboxesClient) GetByDisplayName(ctx context.Context, displayName string) (*Sandbox, error) {
	if displayName == "" {
		return nil, errors.New("sandbox: GetByDisplayName needs a display name")
	}
	var ids []string
	for found, err := range c.List(ctx, ListSandboxesOptions{DisplayName: displayName}) {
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

// CreateOption is accepted by Sandboxes.Create, Sandboxes.BeginCreate and the package-level CreateSandbox; a SpecOption, a SandboxSpec and a CallOption are also CreateOptions.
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

// WithCreateDisplayName sets the display name of the created sandbox; an empty name sends none.
func WithCreateDisplayName(displayName string) CreateOption {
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

// Create creates a sandbox and waits until it is ready.
// On failure after acceptance, the sandbox is deleted best-effort.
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

// BeginCreate starts creating a sandbox and returns an Operation to wait on.
// If the operation fails, the sandbox is deleted best-effort.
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

type SandboxOrder string

const (
	SandboxOrderCreatedAtAsc  SandboxOrder = "created_at asc"
	SandboxOrderCreatedAtDesc SandboxOrder = "created_at desc"
	SandboxOrderIDAsc         SandboxOrder = "id asc"
	SandboxOrderIDDesc        SandboxOrder = "id desc"
)

type ListSandboxesOptions struct {
	Status      SandboxStatus
	DisplayName string
	KitName     string
	OrderBy     SandboxOrder
	Limit       int
}

func (o ListSandboxesOptions) query(pageCursor string) (url.Values, error) {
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

// ListPage returns one page of sandboxes (empty pageCursor starts at the first page).
// Returned handles hold partial state until Refresh.
func (c *SandboxesClient) ListPage(ctx context.Context, opts ListSandboxesOptions, pageCursor string) (Page[*Sandbox], error) {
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
		info := sandboxInfo(summaryAsSandbox(summary))
		info.Partial = true
		page.Items = append(page.Items, c.handle(info))
	}
	return page, nil
}

func summaryAsSandbox(s wire.SandboxSummary) wire.Sandbox {
	return wire.Sandbox{Id: s.Id, Status: s.Status, Etag: s.Etag, CreatedAt: s.CreatedAt, DisplayName: s.DisplayName, ImageRef: s.ImageRef, Kits: s.Kits, Bindings: s.Bindings, OnTimeout: s.OnTimeout}
}

// List lazily iterates over matching sandboxes.
func (c *SandboxesClient) List(ctx context.Context, opts ListSandboxesOptions) iter.Seq2[*Sandbox, error] {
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

// Refresh reloads the sandbox state from the API.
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

type SandboxPatch struct {
	DisplayName string
}

// Update patches the sandbox; empty fields are unchanged.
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

// Start starts the sandbox and waits until it is running.
func (s *Sandbox) Start(ctx context.Context, opts ...CallOption) error {
	op, err := s.BeginStart(ctx, opts...)
	if err != nil {
		return err
	}
	_, err = op.Wait(ctx)
	return err
}

// BeginStart starts the sandbox asynchronously.
func (s *Sandbox) BeginStart(ctx context.Context, opts ...CallOption) (*Operation[*Sandbox], error) {
	return s.transition(ctx, "sandbox.start", operationKindStart, "/start", opts)
}

// Stop stops the sandbox and waits until it is stopped.
func (s *Sandbox) Stop(ctx context.Context, opts ...CallOption) error {
	op, err := s.BeginStop(ctx, opts...)
	if err != nil {
		return err
	}
	_, err = op.Wait(ctx)
	return err
}

// BeginStop stops the sandbox asynchronously.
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

// Delete force-deletes the sandbox and waits until completion; an already-deleted sandbox succeeds.
func (s *Sandbox) Delete(ctx context.Context, opts ...CallOption) error {
	op, err := s.BeginDelete(ctx, opts...)
	if err != nil {
		return err
	}
	_, err = op.Wait(ctx)
	return err
}

// BeginDelete force-deletes the sandbox asynchronously.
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

// Delete force-deletes a sandbox by id without If-Match; an already-deleted sandbox succeeds.
func (c *SandboxesClient) Delete(ctx context.Context, id string, opts ...CallOption) error {
	op, err := c.BeginDelete(ctx, id, opts...)
	if err != nil {
		return err
	}
	_, err = op.Wait(ctx)
	return err
}

// BeginDelete force-deletes a sandbox by id asynchronously, without If-Match.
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

// RenewTimeout resets the sandbox deadline to now plus timeout, rounded up to whole seconds.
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
