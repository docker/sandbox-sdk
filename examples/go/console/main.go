package main

import (
	"context"
	"fmt"
	"os"

	sandbox "github.com/docker/sandbox-sdk/go"
)

const (
	displayName = "example-console"
	shell       = "bash"
)

func main() {
	exit, err := run(context.Background())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(exit.ExitCode)
}

func run(ctx context.Context) (sandbox.ProcessExit, error) {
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
		return sandbox.ProcessExit{}, err
	}
	box, err := client.Sandboxes.Create(ctx, sandbox.WithDisplayName(displayName))
	if err != nil {
		return sandbox.ProcessExit{}, err
	}
	defer box.Delete(ctx)

	console := sandbox.CurrentConsole()
	process, err := box.Command(shell).Start(ctx, sandbox.WithPTY(console.Size()))
	if err != nil {
		return sandbox.ProcessExit{}, err
	}
	return process.AttachConsole(ctx, console)
}
