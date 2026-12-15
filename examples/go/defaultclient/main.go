package main

import (
	"context"
	"fmt"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func main() {
	ctx := context.Background()

	box, _ := sandbox.CreateSandbox(ctx)
	defer box.Delete(ctx)

	out, _ := box.Command("echo", "hello sandboxes!").Output(ctx)
	fmt.Printf("%s says %s", box.ID(), out)
}
