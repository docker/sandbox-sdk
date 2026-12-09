package main

import (
	"context"
	"fmt"
	"os"

	"github.com/docker/sandbox-sdk/examples/go/internal/environment"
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
	client, err := environment.NewClient()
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
