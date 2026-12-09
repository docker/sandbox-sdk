// Defaultclient uses the package-level functions: the kits of the default spec resolved, a sandbox created, a command run in it, the sandboxes read and listed,
// a secret created, read and listed, then both deleted. They reach the local daemon at its default address unless SetDefaultClient
// names another client; here it names the examples' client. When the create of the secret answers that a secret for groq exists,
// the program prints so and skips the secret.
//
// Run from sdk/go, with credentials and deployment as the README's Examples section describes:
//
//	go run ./examples/defaultclient
//
// It reads EXAMPLES_LOCAL and EXAMPLES_SOCKET, as the Examples section of the README describes.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/docker/sandbox-sdk/examples/go/internal/environment"
	sandbox "github.com/docker/sandbox-sdk/go"
)

const (
	displayName       = "example-defaultclient"
	secretDisplayName = "example-defaultclient-secret"
	serviceType       = "groq"
)

func main() {
	if err := run(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	client, err := environment.NewClient()
	if err != nil {
		return err
	}
	sandbox.SetDefaultClient(client)

	if err := sandboxes(ctx); err != nil {
		return err
	}
	return secrets(ctx)
}

func sandboxes(ctx context.Context) error {
	composition, err := sandbox.ResolveKits(ctx, sandbox.NewSpec())
	if err != nil {
		return err
	}
	for _, kit := range composition.Kits {
		fmt.Printf("the default spec installs %s %s (%s)\n", kit.Kind, kit.Name, kit.Ref)
	}

	box, err := sandbox.CreateSandbox(ctx, sandbox.WithDisplayName(displayName))
	if err != nil {
		return err
	}
	defer sandbox.DeleteSandbox(ctx, box.ID())

	out, err := box.Command("echo", "hello").Output(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("%s says %s", box, out)

	fetched, err := sandbox.GetSandbox(ctx, box.ID())
	if err != nil {
		return err
	}
	fmt.Printf("%s %q is %s\n", fetched.ID(), fetched.DisplayName(), fetched.Status())
	for listed, err := range sandbox.ListSandboxes(ctx, sandbox.SandboxListOptions{}) {
		if err != nil {
			return err
		}
		fmt.Println("listed", listed)
	}
	return nil
}

func secrets(ctx context.Context) error {
	secret, err := sandbox.CreateSecret(ctx, secretDisplayName, sandbox.TokenMaterial(serviceType, "not-a-real-token"))
	if errors.Is(err, sandbox.ErrNameInUse) || errors.Is(err, sandbox.ErrServiceTypeInUse) {
		fmt.Printf("a secret for %s exists; not overwritten\n", serviceType)
		return nil
	}
	if err != nil {
		return err
	}
	defer sandbox.DeleteSecret(ctx, secret.ID())

	read, err := sandbox.GetSecret(ctx, secret.ID())
	if err != nil {
		return err
	}
	fmt.Println("created", read)
	for listed, err := range sandbox.ListSecrets(ctx, sandbox.SecretListOptions{DisplayName: secretDisplayName}) {
		if err != nil {
			return err
		}
		fmt.Println("listed", listed)
	}
	return nil
}
