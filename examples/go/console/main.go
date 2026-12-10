package main

import (
	"context"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func main() {
	ctx := context.Background()

	box, _ := sandbox.Create(ctx)
	defer box.Delete(ctx)

	cmd := box.Command("bash")
	cmd.Console = sandbox.CurrentConsole()
	_ = cmd.Run(ctx)
}
