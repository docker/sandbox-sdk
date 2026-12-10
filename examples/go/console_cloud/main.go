package main

import (
	"context"
	"os"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func main() {
	ctx := context.Background()

	client, _ := sandbox.NewCloudClient(sandbox.PATAuth(os.Getenv("DOCKER_API_USERNAME"), os.Getenv("DOCKER_API_PAT")))
	box, _ := client.Sandboxes.Create(ctx)
	defer box.Delete(ctx)

	cmd := box.Command("bash")
	cmd.Console = sandbox.CurrentConsole()
	_ = cmd.Run(ctx)
}
