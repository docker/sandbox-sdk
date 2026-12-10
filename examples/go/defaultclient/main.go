package main

import (
	"context"
	"fmt"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func main() {
	ctx := context.Background()

	box, _ := sandbox.Create(ctx)
	defer box.Delete(ctx)

	out, _ := box.Command("echo", "hello sandboxes!").Exec(ctx)
	fmt.Printf("%s says %s", box.ID(), out.Stdout)
}
