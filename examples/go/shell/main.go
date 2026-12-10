package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	sandbox "github.com/docker/sandbox-sdk/go"
)

const (
	displayName = "example-shell"
	shell       = "bash"
)

func main() {
	err := run(context.Background())
	var exitErr *sandbox.ExitError
	switch {
	case errors.As(err, &exitErr):
		os.Exit(exitErr.ExitCode)
	case err != nil:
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
	box, err := client.Sandboxes.Create(ctx, sandbox.WithDisplayName(displayName))
	if err != nil {
		return err
	}
	defer box.Delete(ctx)

	cmd := box.Command(shell)
	cmd.Console = sandbox.CurrentConsole()
	return cmd.Run(ctx)
}
