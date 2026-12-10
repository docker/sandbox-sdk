package main

import (
	"context"
	"fmt"
	"os"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func main() {
	ctx := context.Background()

	client, _ := sandbox.NewCloudClient(sandbox.PATAuth(os.Getenv("DOCKER_API_USERNAME"), os.Getenv("DOCKER_API_PAT")))
	box, _ := client.Sandboxes.Create(ctx)
	defer box.Delete(ctx)

	cmd := box.Command("sh", "-c", `echo "$GREETING from $(pwd)"`)
	cmd.Env = map[string]string{"GREETING": "hello"}
	cmd.WorkingDir = "/tmp"
	res, _ := cmd.Exec(ctx)
	fmt.Print(string(res.Stdout))

	out, _ := box.Command("sh", "-c", "echo out; echo err >&2").CombinedOutput(ctx)
	fmt.Print(string(out))
}
