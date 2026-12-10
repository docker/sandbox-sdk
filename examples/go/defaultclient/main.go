package main

import (
	"context"
	"errors"
	"fmt"
	"os"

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
	client, err := sandbox.NewClientFromEnvironment(sandbox.EnvironmentVariables{
		LocalDaemon:  "EXAMPLES_LOCAL",
		SocketPath:   "EXAMPLES_SOCKET",
		APIBaseURL:   "DOCKER_API_BASE_URL",
		HubLoginURL:  "DOCKER_HUB_LOGIN_URL",
		CommandToken: "DOCKER_API_TOKEN_CMD",
		StaticToken:  "DOCKER_API_TOKEN",
		PATUsername:  "DOCKER_API_USERNAME",
		PAT:          "DOCKER_API_PAT",
	})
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
