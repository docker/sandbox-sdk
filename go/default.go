package sandbox

import (
	"context"
	"iter"
	"sync"
)

// defaults holds the client the package-level functions use: the one SetDefaultClient gave, else the local daemon's client that NewLocalClient builds without options,
// built at the first call and kept, with its error, for every later one.
var defaults struct {
	mu     sync.Mutex
	client *Client
	err    error
	built  bool
}

// SetDefaultClient makes the package-level functions use client from their next call on; nil restores the local daemon at its default address, built again at the next call.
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

func withDefault[T any](call func(*Client) (T, error)) (T, error) {
	client, err := defaultClient()
	if err != nil {
		var zero T
		return zero, err
	}
	return call(client)
}

func listWithDefault[T any](list func(*Client) iter.Seq2[T, error]) iter.Seq2[T, error] {
	client, err := defaultClient()
	if err != nil {
		return func(yield func(T, error) bool) {
			var zero T
			yield(zero, err)
		}
	}
	return list(client)
}

// CreateSandbox is Sandboxes.Create on the default client: it creates a sandbox on the local daemon and returns its handle once it runs.
func CreateSandbox(ctx context.Context, displayName string, opts ...CreateOption) (*Sandbox, error) {
	return withDefault(func(c *Client) (*Sandbox, error) { return c.Sandboxes.Create(ctx, displayName, opts...) })
}

// GetSandbox is Sandboxes.Get on the default client.
func GetSandbox(ctx context.Context, id string) (*Sandbox, error) {
	return withDefault(func(c *Client) (*Sandbox, error) { return c.Sandboxes.Get(ctx, id) })
}

// ListSandboxes is Sandboxes.List on the default client; a failure to build the client is the iterator's only element.
func ListSandboxes(ctx context.Context, opts SandboxListOptions) iter.Seq2[*Sandbox, error] {
	return listWithDefault(func(c *Client) iter.Seq2[*Sandbox, error] { return c.Sandboxes.List(ctx, opts) })
}

// DeleteSandbox is Sandboxes.Delete on the default client.
func DeleteSandbox(ctx context.Context, id string, opts ...CallOption) error {
	client, err := defaultClient()
	if err != nil {
		return err
	}
	return client.Sandboxes.Delete(ctx, id, opts...)
}

// ResolveKits is Kits.Resolve on the default client: the composition of the spec's kits, as a create of it would install them.
func ResolveKits(ctx context.Context, spec SandboxSpec) (KitComposition, error) {
	return withDefault(func(c *Client) (KitComposition, error) { return c.Kits.Resolve(ctx, spec) })
}

// CreateSecret is Secrets.Create on the default client.
func CreateSecret(ctx context.Context, displayName string, material SecretMaterial, opts ...CallOption) (*Secret, error) {
	return withDefault(func(c *Client) (*Secret, error) { return c.Secrets.Create(ctx, displayName, material, opts...) })
}

// GetSecret is Secrets.Get on the default client.
func GetSecret(ctx context.Context, id string) (*Secret, error) {
	return withDefault(func(c *Client) (*Secret, error) { return c.Secrets.Get(ctx, id) })
}

// ListSecrets is Secrets.List on the default client; a failure to build the client is the iterator's only element.
func ListSecrets(ctx context.Context, opts SecretListOptions) iter.Seq2[*Secret, error] {
	return listWithDefault(func(c *Client) iter.Seq2[*Secret, error] { return c.Secrets.List(ctx, opts) })
}

// DeleteSecret is Secrets.Delete on the default client.
func DeleteSecret(ctx context.Context, id string) error {
	client, err := defaultClient()
	if err != nil {
		return err
	}
	return client.Secrets.Delete(ctx, id)
}
