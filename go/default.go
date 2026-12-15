package sandbox

import (
	"context"
	"sync"
)

// defaults holds the client CreateSandbox uses: the one SetDefaultClient gave, else the local daemon's client that NewLocalClient builds without options,
// built at the first call and kept, with its error, for every later one.
var defaults struct {
	mu     sync.Mutex
	client *Client
	err    error
	built  bool
}

// SetDefaultClient sets the client used by CreateSandbox; nil restores the default local daemon client.
func SetDefaultClient(client *Client) {
	defaults.mu.Lock()
	defer defaults.mu.Unlock()
	defaults.client, defaults.err, defaults.built = client, nil, client != nil
}

func defaultClient() (*Client, error) {
	defaults.mu.Lock()
	defer defaults.mu.Unlock()
	if !defaults.built {
		defaults.client, defaults.err = NewLocalClient()
		defaults.built = true
	}
	return defaults.client, defaults.err
}

// CreateSandbox calls Sandboxes.Create on the default client (the local daemon unless SetDefaultClient was called).
func CreateSandbox(ctx context.Context, opts ...CreateOption) (*Sandbox, error) {
	client, err := defaultClient()
	if err != nil {
		return nil, err
	}
	return client.Sandboxes.Create(ctx, opts...)
}
