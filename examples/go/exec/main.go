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

	cmd := box.Command("sh", "-c", `echo "$GREETING from $(pwd)"`)
	cmd.Env = map[string]string{"GREETING": "hello"}
	cmd.WorkingDir = "/tmp"
	res, _ := cmd.Exec(ctx)
	fmt.Print(string(res.Stdout))

	out, _ := box.Command("sh", "-c", "echo out; echo err >&2").CombinedOutput(ctx)
	fmt.Print(string(out))
}
