package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/docker/sandbox-sdk/go/internal/wire"
)

// SecretType is the type of a secret; values the SDK does not know are kept as received.
type SecretType string

// The secret types the API documents.
const (
	SecretTypeToken        SecretType = "token"
	SecretTypeOAuthRefresh SecretType = "oauth_refresh"
	SecretTypeCustom       SecretType = "custom"
)

// SecretOAuthConfig is the OAuth configuration the host knows for a secret; it carries no credential.
type SecretOAuthConfig struct {
	TokenEndpoint     string
	ClientID          string
	ExpiresAt         time.Time
	ProviderAccountID string
}

// SecretInjection says where and how a secret is injected into sandbox traffic; it stands for both schemas SecretInjection (read) and SecretInjectionInput (sent by CustomMaterial).
type SecretInjection struct {
	Hosts               []string
	Header              string
	Format              string
	EnvVar              string
	PlaceholderTemplate string
}

// SecretInfo is the state of a secret when it was read, without its material, which the API never returns; ETag is its revision without quotes.
type SecretInfo struct {
	ID          string
	DisplayName string
	Type        SecretType
	ServiceType string
	// SandboxID is the sandbox a secret belongs to; such a secret goes with its sandbox and is refused by Replace and Delete.
	SandboxID string
	// Default is true for the default secret of its service, the one SetDefault writes and Default reads.
	Default     bool
	OAuth       *SecretOAuthConfig
	Scopes      []string
	Injection   *SecretInjection
	Placeholder string
	CreatedAt   time.Time
	UpdatedAt   time.Time
	ETag        string
}

func secretInfo(s wire.Secret) SecretInfo {
	info := SecretInfo{
		ID:          s.Id,
		DisplayName: s.DisplayName,
		Type:        SecretType(s.Type),
		ServiceType: valueOf(s.ServiceType),
		SandboxID:   valueOf(s.SandboxId),
		Scopes:      slices.Clone(valueOf(s.Scopes)),
		Placeholder: valueOf(s.Placeholder),
		CreatedAt:   s.CreatedAt,
		UpdatedAt:   s.UpdatedAt,
		ETag:        s.Etag,
	}
	if o := s.Oauth; o != nil {
		info.OAuth = &SecretOAuthConfig{
			TokenEndpoint:     valueOf(o.TokenEndpoint),
			ClientID:          valueOf(o.ClientId),
			ExpiresAt:         valueOf(o.ExpiresAt),
			ProviderAccountID: valueOf(o.ProviderAccountId),
		}
	}
	if i := s.Injection; i != nil {
		info.Injection = &SecretInjection{
			Hosts:               slices.Clone(i.Hosts),
			Header:              i.Header,
			Format:              valueOf(i.Format),
			EnvVar:              valueOf(i.EnvVar),
			PlaceholderTemplate: valueOf(i.PlaceholderTemplate),
		}
	}
	return info
}

func (i SecretInfo) clone() SecretInfo {
	i.Scopes = slices.Clone(i.Scopes)
	if i.OAuth != nil {
		oauth := *i.OAuth
		i.OAuth = &oauth
	}
	if i.Injection != nil {
		injection := *i.Injection
		injection.Hosts = slices.Clone(injection.Hosts)
		i.Injection = &injection
	}
	return i
}

// sbxSecretPrefix starts the name the sbx CLI gives an account's secret for a service: docker-sbx:<service>.
const sbxSecretPrefix = "docker-sbx:"

func defaultSecretName(serviceType string) string { return sbxSecretPrefix + serviceType }

// isDefaultSecret reports whether the secret is the default of its service; a local daemon keeps one secret per service, so there each is, whatever its name.
func isDefaultSecret(info SecretInfo, local bool) bool {
	if info.Type == SecretTypeCustom || info.ServiceType == "" || info.SandboxID != "" {
		return false
	}
	return local || info.DisplayName == defaultSecretName(info.ServiceType)
}

type oauthMaterial struct {
	refreshToken       *string
	initialAccessToken *string
	expiresAt          time.Time
	idToken            *string
	scopes             []string
	providerAccountID  string
	clientID           string
}

// OAuthOption sets an optional member of the OAuth material that OAuthMaterial builds.
type OAuthOption func(*oauthMaterial)

// WithOAuthInitialAccessToken sends the access token the login issued, with its expiry; a zero expiresAt sends none.
func WithOAuthInitialAccessToken(token string, expiresAt time.Time) OAuthOption {
	return func(o *oauthMaterial) { o.initialAccessToken, o.expiresAt = &token, expiresAt }
}

// WithOAuthIDToken sends the ID token the login issued.
func WithOAuthIDToken(token string) OAuthOption {
	return func(o *oauthMaterial) { o.idToken = &token }
}

// WithOAuthScopes sends the scopes the login granted.
func WithOAuthScopes(scopes ...string) OAuthOption {
	return func(o *oauthMaterial) { o.scopes = slices.Clone(scopes) }
}

// WithOAuthProviderAccountID sends the account at the provider.
func WithOAuthProviderAccountID(id string) OAuthOption {
	return func(o *oauthMaterial) { o.providerAccountID = id }
}

// WithOAuthClientID sends the OAuth client the login used.
func WithOAuthClientID(id string) OAuthOption {
	return func(o *oauthMaterial) { o.clientID = id }
}

// SecretMaterial is what a secret holds and the API never returns, built by TokenMaterial, OAuthMaterial or CustomMaterial (Create and Replace refuse the zero value);
// fmt, log/slog and encoding/json show it as [REDACTED], never as its content.
type SecretMaterial struct {
	serviceType string
	// token, oauth and customValue are pointers because fmt prints the unexported fields of a struct without calling Format: it shows an address, not the material.
	token       *string
	oauth       *oauthMaterial
	customValue *string
	injection   SecretInjection
}

// TokenMaterial is the material of a secret of type token for a service.
func TokenMaterial(serviceType, value string) SecretMaterial {
	return SecretMaterial{serviceType: serviceType, token: &value}
}

// OAuthMaterial is the material of a secret of type oauth_refresh, imported from the refresh token of a login at the provider.
func OAuthMaterial(serviceType, refreshToken string, opts ...OAuthOption) SecretMaterial {
	oauth := &oauthMaterial{refreshToken: &refreshToken}
	for _, opt := range opts {
		opt(oauth)
	}
	return SecretMaterial{serviceType: serviceType, oauth: oauth}
}

// CustomMaterial is the material of a secret of type custom with the injection that says where it goes; it takes no service type, which the host assigns.
func CustomMaterial(value string, injection SecretInjection) SecretMaterial {
	injection.Hosts = slices.Clone(injection.Hosts)
	return SecretMaterial{customValue: &value, injection: injection}
}

// Format writes [REDACTED] for every verb.
func (SecretMaterial) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// LogValue logs [REDACTED].
func (SecretMaterial) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalJSON encodes [REDACTED].
func (SecretMaterial) MarshalJSON() ([]byte, error) { return json.Marshal(redacted) }

func (m SecretMaterial) isZero() bool {
	return m.token == nil && m.oauth == nil && m.customValue == nil
}

func (m SecretMaterial) secretType() SecretType {
	switch {
	case m.token != nil:
		return SecretTypeToken
	case m.oauth != nil:
		return SecretTypeOAuthRefresh
	default:
		return SecretTypeCustom
	}
}

func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

type secretWrite struct {
	serviceType *string
	token       *wire.SecretTokenInput
	oauth       *wire.SecretOAuthInput
	custom      *wire.SecretCustomInput
}

func (m SecretMaterial) write() secretWrite {
	w := secretWrite{serviceType: nonEmpty(m.serviceType)}
	switch {
	case m.token != nil:
		w.token = &wire.SecretTokenInput{Value: m.token}
	case m.oauth != nil:
		o := m.oauth
		input := &wire.SecretOAuthInput{
			RefreshToken:       o.refreshToken,
			InitialAccessToken: o.initialAccessToken,
			IdToken:            o.idToken,
			ProviderAccountId:  nonEmpty(o.providerAccountID),
			ClientId:           nonEmpty(o.clientID),
		}
		if !o.expiresAt.IsZero() {
			input.ExpiresAt = &o.expiresAt
		}
		if len(o.scopes) > 0 {
			scopes := slices.Clone(o.scopes)
			input.Scopes = &scopes
		}
		w.oauth = input
	default:
		i := m.injection
		w.custom = &wire.SecretCustomInput{
			Value: m.customValue,
			Injection: wire.SecretInjectionInput{
				Hosts:               slices.Clone(i.Hosts),
				Header:              i.Header,
				Format:              nonEmpty(i.Format),
				EnvVar:              nonEmpty(i.EnvVar),
				PlaceholderTemplate: nonEmpty(i.PlaceholderTemplate),
			},
		}
	}
	return w
}

const zeroSecretMaterial = "sandbox: a SecretMaterial is built by TokenMaterial, OAuthMaterial or CustomMaterial; this one is the zero value"

// SecretOrder is an ordering of a secret list.
type SecretOrder string

// The orderings of a secret list.
const (
	SecretOrderCreatedAtAsc  SecretOrder = "created_at asc"
	SecretOrderCreatedAtDesc SecretOrder = "created_at desc"
	SecretOrderIDAsc         SecretOrder = "id asc"
	SecretOrderIDDesc        SecretOrder = "id desc"
)

// SecretListOptions filters, orders and sizes the pages of a secret list; the zero value lists everything.
type SecretListOptions struct {
	DisplayName string
	SandboxID   string
	OrderBy     SecretOrder
	// Limit is the number of items per page; zero leaves it to the deployment.
	Limit int
}

func (o SecretListOptions) query(pageCursor string) (url.Values, error) {
	for _, value := range []string{o.DisplayName, o.SandboxID} {
		if strings.Contains(value, ",") {
			return nil, fmt.Errorf("sandbox: filter value %q contains a comma", value)
		}
	}
	query := url.Values{}
	var terms []string
	if o.DisplayName != "" {
		terms = append(terms, "display_name="+o.DisplayName)
	}
	if o.SandboxID != "" {
		terms = append(terms, "sandbox_id="+o.SandboxID)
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

// SecretsClient works on the stored secrets of the account.
type SecretsClient struct {
	tr                *transport
	features          *FeaturesClient
	concurrencyChecks bool
	local             bool
}

// Secret is a live handle to a secret: it holds the state last read and replaces it when a call on it succeeds; it is safe for concurrent use.
type Secret struct {
	client *SecretsClient
	id     string
	state  handleState[SecretInfo]
}

// ID is the id of the secret.
func (s *Secret) ID() string { return s.id }

// Info is a copy of the state last read.
func (s *Secret) Info() SecretInfo { return s.state.current().clone() }

// String is the id, display name and type of the secret as last read, such as `sec1 "gh" (token)`; empty for a zero Secret.
func (s *Secret) String() string {
	info, ok := s.state.load()
	if !ok {
		return ""
	}
	return fmt.Sprintf("%s %q (%s)", s.id, info.DisplayName, info.Type)
}

func (s *Secret) storeAnswer(resp *response) error {
	info, err := s.client.decodeSecretInfo(resp)
	if err != nil {
		return err
	}
	s.state.storeAnswer(info)
	return nil
}

func (c *SecretsClient) handle(info SecretInfo) *Secret {
	s := &Secret{client: c, id: info.ID}
	s.state.init(info)
	return s
}

func secretPath(id string) string { return "/v0/secrets/" + url.PathEscape(id) }

func (c *SecretsClient) info(s wire.Secret) SecretInfo {
	info := secretInfo(s)
	info.Default = isDefaultSecret(info, c.local)
	return info
}

func (c *SecretsClient) decodeSecretInfo(resp *response) (SecretInfo, error) {
	var s wire.Secret
	if err := resp.decode(&s); err != nil {
		return SecretInfo{}, err
	}
	if s.Etag == "" {
		s.Etag = strings.Trim(resp.header.Get("ETag"), `"`)
	}
	return c.info(s), nil
}

// requireWrite checks the action and the material's type against what the deployment lists; a list the deployment does not state accepts every value.
func (c *SecretsClient) requireWrite(ctx context.Context, action string, material SecretMaterial) (*FeaturesAction, error) {
	if material.isZero() {
		return nil, errors.New(zeroSecretMaterial)
	}
	served, err := c.features.served(ctx, action)
	if err != nil || served == nil {
		return served, err
	}
	secretType := string(material.secretType())
	if served.SecretTypes != nil && !slices.Contains(served.SecretTypes, secretType) {
		return nil, fmt.Errorf("%w: secret type %s of %s", ErrNotSupported, secretType, action)
	}
	if material.oauth != nil && served.OAuthServiceTypes != nil && !slices.Contains(served.OAuthServiceTypes, material.serviceType) {
		return nil, fmt.Errorf("%w: OAuth service type %s of %s", ErrNotSupported, material.serviceType, action)
	}
	return served, nil
}

// idempotencyKey is the key of a call, empty where the deployment reports replay unsupported for the action; a key the caller gave there is refused.
func idempotencyKey(served *FeaturesAction, action string, opts []CallOption) (string, error) {
	if served != nil && served.Replay == FeatureAspectUnsupported {
		var o callOptions
		for _, opt := range opts {
			opt(&o)
		}
		if o.idempotencyKey != "" {
			return "", fmt.Errorf("%w: Idempotency-Key of %s", ErrNotSupported, action)
		}
		return "", nil
	}
	call, err := resolve(opts)
	return call.idempotencyKey, err
}

func (c *SecretsClient) read(ctx context.Context, id string) (SecretInfo, error) {
	if err := c.features.require(ctx, "secret.get"); err != nil {
		return SecretInfo{}, err
	}
	resp, err := c.tr.do(ctx, request{method: http.MethodGet, path: secretPath(id)})
	if err != nil {
		return SecretInfo{}, err
	}
	return c.decodeSecretInfo(resp)
}

// Create creates a secret named displayName from the material and returns its handle.
// No Idempotency-Key is sent where the deployment reports replay unsupported for the action.
func (c *SecretsClient) Create(ctx context.Context, displayName string, material SecretMaterial, opts ...CallOption) (*Secret, error) {
	served, err := c.requireWrite(ctx, "secret.create", material)
	if err != nil {
		return nil, err
	}
	key, err := idempotencyKey(served, "secret.create", opts)
	if err != nil {
		return nil, err
	}
	w := material.write()
	body, err := json.Marshal(wire.SecretCreateRequest{DisplayName: displayName, ServiceType: w.serviceType, Token: w.token, Oauth: w.oauth, Custom: w.custom})
	if err != nil {
		return nil, fmt.Errorf("sandbox: encode secret: %w", err)
	}
	resp, err := c.tr.do(ctx, request{method: http.MethodPost, path: "/v0/secrets", body: body, idempotencyKey: key})
	if err != nil {
		return nil, redactEchoes(err, material.values())
	}
	info, err := c.decodeSecretInfo(resp)
	if err != nil {
		return nil, err
	}
	return c.handle(info), nil
}

// SetDefault writes the default secret of the material's service: it creates the secret named for the service and, when the default exists,
// replaces its material without If-Match, whatever the client's concurrency option. The last writer wins, and the call as a whole cannot be replayed.
func (c *SecretsClient) SetDefault(ctx context.Context, material SecretMaterial) (*Secret, error) {
	if material.isZero() {
		return nil, errors.New(zeroSecretMaterial)
	}
	if material.secretType() == SecretTypeCustom {
		return nil, errors.New("sandbox: a custom secret has no service, so it has no default secret; create it under a name with Secrets.Create")
	}
	created, errCreate := c.Create(ctx, defaultSecretName(material.serviceType), material)
	if !errors.Is(errCreate, ErrNameInUse) && !errors.Is(errCreate, ErrServiceTypeInUse) {
		return created, errCreate
	}
	existing, err := c.Default(ctx, material.serviceType)
	if errors.Is(err, ErrNotFound) {
		return nil, errCreate
	}
	if err != nil {
		return nil, err
	}
	if err := existing.replace(ctx, material, "", nil); err != nil {
		return nil, err
	}
	return existing, nil
}

// Default reads the default secret of the service: on a local daemon its one secret, elsewhere the secret named for it as sbx names it.
// None is an error that matches ErrNotFound; an empty service type is refused before any request.
func (c *SecretsClient) Default(ctx context.Context, serviceType string) (*Secret, error) {
	if serviceType == "" {
		return nil, errors.New("sandbox: Secrets.Default needs a service type")
	}
	opts := SecretListOptions{DisplayName: defaultSecretName(serviceType)}
	if c.local {
		opts = SecretListOptions{}
	}
	for secret, err := range c.List(ctx, opts) {
		if err != nil {
			return nil, err
		}
		if info := secret.state.current(); info.Default && info.ServiceType == serviceType {
			return secret, nil
		}
	}
	return nil, fmt.Errorf("%w: no default secret for service %s", ErrNotFound, serviceType)
}

// Get reads GET /v0/secrets/{id} into a new handle.
func (c *SecretsClient) Get(ctx context.Context, id string) (*Secret, error) {
	info, err := c.read(ctx, id)
	if err != nil {
		return nil, err
	}
	return c.handle(info), nil
}

// ListPage reads one page of GET /v0/secrets; an empty cursor reads the first.
func (c *SecretsClient) ListPage(ctx context.Context, opts SecretListOptions, pageCursor string) (Page[*Secret], error) {
	if err := c.features.require(ctx, "secret.list"); err != nil {
		return Page[*Secret]{}, err
	}
	query, err := opts.query(pageCursor)
	if err != nil {
		return Page[*Secret]{}, err
	}
	resp, err := c.tr.do(ctx, request{method: http.MethodGet, path: "/v0/secrets", query: query})
	if err != nil {
		return Page[*Secret]{}, err
	}
	var list wire.SecretList
	if err := resp.decode(&list); err != nil {
		return Page[*Secret]{}, err
	}
	page := Page[*Secret]{NextPageCursor: valueOf(list.NextPageCursor), TotalCount: list.TotalCount}
	for _, s := range list.Secrets {
		page.Items = append(page.Items, c.handle(c.info(s)))
	}
	return page, nil
}

// List iterates over the secrets, fetching a page only when the loop asks for more items; an error ends the iteration.
func (c *SecretsClient) List(ctx context.Context, opts SecretListOptions) iter.Seq2[*Secret, error] {
	return pages(ctx, func(ctx context.Context, pageCursor string) (Page[*Secret], error) {
		return c.ListPage(ctx, opts, pageCursor)
	})
}

func (c *SecretsClient) delete(ctx context.Context, id, ifMatch string) error {
	if err := c.features.require(ctx, "secret.delete"); err != nil {
		return err
	}
	_, err := c.tr.do(ctx, request{method: http.MethodDelete, path: secretPath(id), ifMatch: ifMatch})
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	return nil
}

// Delete deletes the secret with the id without a handle and without If-Match, even under WithConcurrencyChecks; a secret that is already gone is success.
func (c *SecretsClient) Delete(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("sandbox: Secrets.Delete needs a secret id")
	}
	return c.delete(ctx, id, "")
}

func (s *Secret) precondition() (string, error) {
	if !s.client.concurrencyChecks {
		return "", nil
	}
	return s.etagCondition()
}

func (s *Secret) etagCondition() (string, error) {
	etag := s.state.current().ETag
	if etag == "" {
		return "", fmt.Errorf("sandbox: the handle of secret %s has no ETag; call Refresh first", s.id)
	}
	return quoted(etag), nil
}

// Refresh reads the secret again and replaces the state of the handle.
func (s *Secret) Refresh(ctx context.Context) error {
	ticket := s.state.ticket()
	info, err := s.client.read(ctx, s.id)
	if err != nil {
		return err
	}
	s.state.store(ticket, info)
	return nil
}

// Replace replaces the material of the secret, sending its service type, which the host may refuse to change, and stores the answer in the handle; the display name cannot change.
// Under WithConcurrencyChecks it sends If-Match with the handle's ETag, a stale ETag is an error that matches ErrFailedPrecondition,
// and a handle without an ETag is refused before any request. No Idempotency-Key is sent where the deployment reports replay unsupported for the action.
func (s *Secret) Replace(ctx context.Context, material SecretMaterial, opts ...CallOption) error {
	ifMatch, err := s.precondition()
	if err != nil {
		return err
	}
	return s.replace(ctx, material, ifMatch, opts)
}

func (s *Secret) replace(ctx context.Context, material SecretMaterial, ifMatch string, opts []CallOption) error {
	served, err := s.client.requireWrite(ctx, "secret.replace", material)
	if err != nil {
		return err
	}
	key, err := idempotencyKey(served, "secret.replace", opts)
	if err != nil {
		return err
	}
	w := material.write()
	body, err := json.Marshal(wire.SecretUpdateRequest{ServiceType: w.serviceType, Token: w.token, Oauth: w.oauth, Custom: w.custom})
	if err != nil {
		return fmt.Errorf("sandbox: encode secret: %w", err)
	}
	resp, err := s.client.tr.do(ctx, request{method: http.MethodPut, path: secretPath(s.id), body: body, idempotencyKey: key, ifMatch: ifMatch})
	if err != nil {
		return redactEchoes(err, material.values())
	}
	return s.storeAnswer(resp)
}

// Delete deletes the secret; a secret that is already gone is success.
// Under WithConcurrencyChecks it is conditional on the handle's ETag, as Replace is.
func (s *Secret) Delete(ctx context.Context) error {
	ifMatch, err := s.precondition()
	if err != nil {
		return err
	}
	return s.client.delete(ctx, s.id, ifMatch)
}

// values are the credentials the material submits.
func (m SecretMaterial) values() []string {
	var values []string
	for _, value := range []*string{m.token, m.customValue} {
		if value != nil {
			values = append(values, *value)
		}
	}
	if o := m.oauth; o != nil {
		for _, value := range []*string{o.refreshToken, o.initialAccessToken, o.idToken} {
			if value != nil {
				values = append(values, *value)
			}
		}
	}
	return values
}

// echoReplacer replaces each non-empty value, as is and in the forms a JSON encoder escapes it to, with [REDACTED]; nil when there is none.
func echoReplacer(values []string) *strings.Replacer {
	var pairs []string
	for _, value := range values {
		if value == "" {
			continue
		}
		for _, form := range echoForms(value) {
			pairs = append(pairs, form, redacted)
		}
	}
	if len(pairs) == 0 {
		return nil
	}
	return strings.NewReplacer(pairs...)
}

func echoForms(value string) []string {
	forms := []string{value}
	for _, escapeHTML := range []bool{true, false} {
		var b strings.Builder
		encoder := json.NewEncoder(&b)
		encoder.SetEscapeHTML(escapeHTML)
		if err := encoder.Encode(value); err != nil {
			continue
		}
		escaped := strings.TrimSuffix(b.String(), "\n")
		escaped = escaped[1 : len(escaped)-1]
		if !slices.Contains(forms, escaped) {
			forms = append(forms, escaped)
		}
	}
	return forms
}

// redactEchoes replaces the submitted values the server echoed in the *Error that err carries: in its Message, Info, RequestID and
// every Details member but Reason. StatusCode, Code, Details.Reason, IdempotencyKey and the sentinels it matches are unchanged.
func redactEchoes(err error, values []string) error {
	var apiErr *Error
	replacer := echoReplacer(values)
	if replacer == nil || !errors.As(err, &apiErr) {
		return err
	}
	apiErr.Message = replacer.Replace(apiErr.Message)
	apiErr.Info = replacer.Replace(apiErr.Info)
	apiErr.RequestID = replacer.Replace(apiErr.RequestID)
	d := &apiErr.Details
	for _, text := range []*string{&d.Header, &d.Field, &d.State, &d.Operation, &d.Aspect} {
		*text = replacer.Replace(*text)
	}
	if err == error(apiErr) {
		return err
	}
	return &redactedError{message: replacer.Replace(err.Error()), errs: wrappedErrors(err)}
}

// redactedError stands for a wrapper of the *Error whose message was built before the redaction.
type redactedError struct {
	message string
	errs    []error
}

func (e *redactedError) Error() string   { return e.message }
func (e *redactedError) Unwrap() []error { return e.errs }

func wrappedErrors(err error) []error {
	switch wrapper := err.(type) {
	case interface{ Unwrap() []error }:
		return wrapper.Unwrap()
	case interface{ Unwrap() error }:
		return []error{wrapper.Unwrap()}
	}
	return nil
}
