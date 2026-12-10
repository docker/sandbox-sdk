package sandbox

import (
	"errors"
	"net/http"
	"net/url"
	"os"
	"time"
)

// Option configures a client of any kind: NewCloudClient, NewLocalClient and NewClientFromEnvironment all take it.
type Option func(*options)

// CloudOption configures NewCloudClient; every Option is one.
type CloudOption interface{ applyCloud(*options) }

// LocalOption configures NewLocalClient; every Option is one.
type LocalOption interface{ applyLocal(*options) }

// EnvironmentOption configures NewClientFromEnvironment; every Option is one, and so is WithHTTPClient, which is also a CloudOption.
type EnvironmentOption interface {
	CloudOption
	applyEnvironment(o *options, hosted bool)
}

type cloudOption func(*options)

type localOption func(*options)

type hostedOption func(*options)

func (f Option) applyCloud(o *options)               { f(o) }
func (f Option) applyLocal(o *options)               { f(o) }
func (f Option) applyEnvironment(o *options, _ bool) { f(o) }
func (f cloudOption) applyCloud(o *options)          { f(o) }
func (f localOption) applyLocal(o *options)          { f(o) }
func (f hostedOption) applyCloud(o *options)         { f(o) }
func (f hostedOption) applyEnvironment(o *options, hosted bool) {
	if hosted {
		f(o)
	}
}

type options struct {
	deployment        deployment
	apiBaseURL        string
	hubLoginURL       string
	hasEndpoints      bool
	auth              Auth
	httpClient        *http.Client
	socketPath        string
	hasSocketPath     bool
	daemonUID         func() int
	retry             RetryPolicy
	featuresMaxAge    time.Duration
	pollInterval      time.Duration
	attachIdleTimeout time.Duration
	concurrencyChecks bool
}

// WithEndpoints makes NewCloudClient target the API at apiBaseURL, whose tokens Docker Hub's create-access-token endpoint hubLoginURL (/v2/auth/token) issues, instead of production; hubLoginURL may be empty when no PAT is used, and NewCloudClient refuses either URL unless it is an absolute https URL without user info, query or fragment.
func WithEndpoints(apiBaseURL, hubLoginURL string) CloudOption {
	return cloudOption(func(o *options) { o.apiBaseURL, o.hubLoginURL, o.hasEndpoints = apiBaseURL, hubLoginURL, true })
}

// WithFeaturesMaxAge sets how long the cached features are trusted before they are revalidated with If-None-Match, 5 minutes by default; zero revalidates before every check.
func WithFeaturesMaxAge(maxAge time.Duration) Option {
	return func(o *options) { o.featuresMaxAge = maxAge }
}

// WithPollInterval sets the wait between two polls of an operation, 1 second by default.
func WithPollInterval(interval time.Duration) Option {
	return func(o *options) { o.pollInterval = interval }
}

// WithSocketPath makes NewLocalClient target the daemon at that address, the absolute path of a Unix socket or, on Windows, a named pipe, instead of the default.
func WithSocketPath(path string) LocalOption {
	return localOption(func(o *options) { o.socketPath, o.hasSocketPath = path, true })
}

// WithHTTPClient sets the HTTP client the SDK derives its hosted API clients from, and NewClientFromEnvironment applies it only when it selects the hosted API; nil selects a default one.
func WithHTTPClient(client *http.Client) EnvironmentOption {
	return hostedOption(func(o *options) { o.httpClient = client })
}

// WithConcurrencyChecks makes Update, Start, Stop and Delete on a sandbox handle, Replace and Delete on a secret handle, Update and Delete on a volume handle, and their Begin forms, send If-Match with the handle's ETag; without it no call sends If-Match.
func WithConcurrencyChecks() Option { return func(o *options) { o.concurrencyChecks = true } }

// Client talks to the /v0 API; it is immutable once built and safe for concurrent use.
type Client struct {
	// Features reads what the deployment serves.
	Features *FeaturesClient
	// Sandboxes works on the sandboxes of the account.
	Sandboxes *SandboxesClient
	// Secrets works on the stored secrets of the account.
	Secrets *SecretsClient
	// Kits composes and previews kits.
	Kits *KitsClient
	// Volumes works on the volumes of the account.
	Volumes *VolumesClient
}

// NewCloudClient builds a client of the hosted API that authenticates with auth; it validates auth and the options and makes no request until the first call.
func NewCloudClient(auth Auth, opts ...CloudOption) (*Client, error) {
	if auth.tokenSource == nil {
		return nil, errors.New("sandbox: NewCloudClient needs an Auth from PATAuth or TokenAuth")
	}
	o := newCloudOptions(opts)
	o.auth = auth
	var err error
	if o.deployment, err = cloudDeployment(o); err != nil {
		return nil, err
	}
	return newClient(o)
}

func defaultOptions() options {
	return options{daemonUID: os.Geteuid, retry: DefaultRetryPolicy(), featuresMaxAge: 5 * time.Minute, pollInterval: time.Second, attachIdleTimeout: time.Minute}
}

func newCloudOptions(opts []CloudOption) options {
	o := defaultOptions()
	for _, opt := range opts {
		opt.applyCloud(&o)
	}
	return o
}

func newEnvironmentOptions(opts []EnvironmentOption, hosted bool) options {
	o := defaultOptions()
	for _, opt := range opts {
		opt.applyEnvironment(&o, hosted)
	}
	return o
}

func newLocalOptions(opts []LocalOption) options {
	o := defaultOptions()
	for _, opt := range opts {
		opt.applyLocal(&o)
	}
	return o
}

func newClient(o options) (*Client, error) {
	if err := o.retry.validate(); err != nil {
		return nil, err
	}
	if o.featuresMaxAge < 0 || o.pollInterval < 0 {
		return nil, errors.New("sandbox: WithFeaturesMaxAge and WithPollInterval need non-negative durations")
	}

	base := &http.Client{}
	switch {
	case o.deployment.isLocal():
		base.Transport = localDaemonTransport(o.deployment.socketPath, o.daemonUID)
	case o.httpClient != nil:
		copied := *o.httpClient
		base = &copied
	}
	base.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	api := *base
	var tokens *tokenCache
	if !o.deployment.isLocal() {
		source, err := o.auth.tokenSource(o.deployment, base)
		if err != nil {
			return nil, err
		}
		apiURL, err := url.Parse(o.deployment.apiBaseURL)
		if err != nil {
			return nil, err
		}
		roundTripper := base.Transport
		if roundTripper == nil {
			roundTripper = http.DefaultTransport
		}
		tokens = newTokenCache(source)
		api.Transport = &bearerTransport{apiHost: apiURL.Host, tokens: tokens, base: roundTripper}
	}

	tr := &transport{baseURL: o.deployment.apiBaseURL, http: &api, plain: base, tokens: tokens, retry: o.retry, pollInterval: o.pollInterval, attachIdleTimeout: o.attachIdleTimeout}
	features := newFeaturesClient(tr, o.featuresMaxAge)
	kits := &KitsClient{tr: tr, features: features}
	secrets := &SecretsClient{tr: tr, features: features, concurrencyChecks: o.concurrencyChecks, local: o.deployment.isLocal()}
	sandboxes := &SandboxesClient{tr: tr, features: features, concurrencyChecks: o.concurrencyChecks, kits: kits, secrets: secrets}
	volumes := &VolumesClient{tr: tr, features: features, concurrencyChecks: o.concurrencyChecks}
	return &Client{Features: features, Sandboxes: sandboxes, Secrets: secrets, Kits: kits, Volumes: volumes}, nil
}
