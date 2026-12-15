package main

import (
	"context"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func main() {
	ctx := context.Background()

	box, _ := sandbox.CreateSandbox(ctx)
	defer box.Delete(ctx)

	_ = box.Command("bash").Run(ctx, sandbox.WithProcessConsole(sandbox.CurrentConsole()))
}
