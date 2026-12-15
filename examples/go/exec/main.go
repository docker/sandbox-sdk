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

	cmd := box.Command("sh", "-c", `echo "$GREETING from $(pwd)"`)
	cmd.Env = []string{"GREETING=hello"}
	cmd.Dir = "/tmp"
	out, _ := cmd.Output(ctx)
	fmt.Print(string(out))

	combined, _ := box.Command("sh", "-c", "echo out; echo err >&2").CombinedOutput(ctx)
	fmt.Print(string(combined))
}
