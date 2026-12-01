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
	client, err := environment.NewClient()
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
