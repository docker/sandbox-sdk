package main

import (
	"context"
	"fmt"
	"os"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func main() {
	ctx := context.Background()

	var client *sandbox.Client
	if user, pat := os.Getenv("DOCKER_API_USERNAME"), os.Getenv("DOCKER_API_PAT"); user != "" && pat != "" {
		client, _ = sandbox.NewCloudClient(sandbox.PATAuth(user, pat))
	} else {
		client, _ = sandbox.NewLocalClient()
	}

	box, _ := client.Sandboxes.Create(ctx)
	defer box.Delete(ctx)

	out, _ := box.Command("echo", "hello sandboxes!").Exec(ctx)
	fmt.Printf("%s says %s", box.ID(), out.Stdout)
}
