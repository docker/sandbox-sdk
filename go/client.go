package sandbox

import (
	"errors"
	"net/http"
	"net/url"
	"time"
)

// ClientOption is accepted by NewCloudClient and NewLocalClient.
type ClientOption func(*options)

// CloudOption is accepted by NewCloudClient only; a ClientOption is also a CloudOption.
type CloudOption interface{ applyCloud(*options) }

// LocalOption is accepted by NewLocalClient only; a ClientOption is also a LocalOption.
type LocalOption interface{ applyLocal(*options) }

type cloudOption func(*options)

type localOption func(*options)

func (f ClientOption) applyCloud(o *options) { f(o) }
func (f ClientOption) applyLocal(o *options) { f(o) }
func (f cloudOption) applyCloud(o *options)  { f(o) }
func (f localOption) applyLocal(o *options)  { f(o) }

type options struct {
	deployment        deployment
	apiBaseURL        string
	hubLoginURL       string
	hasEndpoints      bool
	auth              Auth
	httpClient        *http.Client
	socketPath        string
	hasSocketPath     bool
	retry             RetryPolicy
	featuresMaxAge    time.Duration
	pollInterval      time.Duration
	attachIdleTimeout time.Duration
	concurrencyChecks bool
}

// WithCloudEndpoints targets a custom deployment instead of production.
// hubLoginURL may be empty when not using PATAuth.
func WithCloudEndpoints(apiBaseURL, hubLoginURL string) CloudOption {
	return cloudOption(func(o *options) { o.apiBaseURL, o.hubLoginURL, o.hasEndpoints = apiBaseURL, hubLoginURL, true })
}

// WithClientFeaturesMaxAge sets how long cached features are trusted before revalidation (default 5m; 0 revalidates every check).
func WithClientFeaturesMaxAge(maxAge time.Duration) ClientOption {
	return func(o *options) { o.featuresMaxAge = maxAge }
}

// WithClientPollInterval sets the wait between operation and process polls (default 1s).
func WithClientPollInterval(interval time.Duration) ClientOption {
	return func(o *options) { o.pollInterval = interval }
}

// WithLocalSocketPath targets a specific Unix socket or Windows named pipe instead of the default daemon address.
func WithLocalSocketPath(path string) LocalOption {
	return localOption(func(o *options) { o.socketPath, o.hasSocketPath = path, true })
}

// WithCloudHTTPClient sets the base HTTP client used by NewCloudClient.
func WithCloudHTTPClient(client *http.Client) CloudOption {
	return cloudOption(func(o *options) { o.httpClient = client })
}

// WithClientConcurrencyChecks sends If-Match with the handle's ETag on mutations.
func WithClientConcurrencyChecks() ClientOption {
	return func(o *options) { o.concurrencyChecks = true }
}

// Client is safe for concurrent use.
type Client struct {
	Features  *FeaturesClient
	Sandboxes *SandboxesClient
	Secrets   *SecretsClient
	Kits      *KitsClient
	Volumes   *VolumesClient
	Policies  *PoliciesClient
}

// NewCloudClient builds a client for the hosted API.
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
	return options{retry: DefaultRetryPolicy(), featuresMaxAge: 5 * time.Minute, pollInterval: time.Second, attachIdleTimeout: time.Minute}
}

func newCloudOptions(opts []CloudOption) options {
	o := defaultOptions()
	for _, opt := range opts {
		opt.applyCloud(&o)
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
		return nil, errors.New("sandbox: WithClientFeaturesMaxAge and WithClientPollInterval need non-negative durations")
	}

	base := &http.Client{}
	switch {
	case o.deployment.isLocal():
		base.Transport = localDaemonTransport(o.deployment.socketPath)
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
	policies := &PoliciesClient{tr: tr, features: features, concurrencyChecks: o.concurrencyChecks}
	return &Client{Features: features, Sandboxes: sandboxes, Secrets: secrets, Kits: kits, Volumes: volumes, Policies: policies}, nil
}
