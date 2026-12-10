package sandbox

import (
	"context"
	"sync"
)

// defaults holds the client Create uses: the one SetDefaultClient gave, else the local daemon's client that NewLocalClient builds without options,
// built at the first call and kept, with its error, for every later one.
var defaults struct {
	mu     sync.Mutex
	client *Client
	err    error
	built  bool
}

// SetDefaultClient makes Create use client from its next call on; nil restores the local daemon at its default address, built again at the next call.
// Handles returned before keep the client that returned them. It is safe for concurrent use.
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

// Create is Sandboxes.Create on the default client: it creates a sandbox on the local daemon and returns its handle once it runs.
func Create(ctx context.Context, opts ...CreateOption) (*Sandbox, error) {
	client, err := defaultClient()
	if err != nil {
		return nil, err
	}
	return client.Sandboxes.Create(ctx, opts...)
}
