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
	sandbox.SetDefaultClient(client)

	box, _ := sandbox.CreateSandbox(ctx)
	defer box.Delete(ctx)

	out, _ := box.Command("echo", "hello sandboxes!").Output(ctx)
	fmt.Printf("%s says %s", box.ID(), out)
}
