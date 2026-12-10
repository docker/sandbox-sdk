# Docker Sandboxes Go SDK

[![Go Reference](https://pkg.go.dev/badge/github.com/docker/sandbox-sdk/go.svg)](https://pkg.go.dev/github.com/docker/sandbox-sdk/go)

The Go SDK for Docker Sandboxes: isolated environments where you run code, agents and tools without touching your own machine. Create a sandbox, run commands in it, attach a terminal, and clean up, all from Go.

The same client works against the hosted Docker Sandboxes API and the sandbox daemon running on your machine.

## Install

```sh
go get github.com/docker/sandbox-sdk/go
```

## Quick start

```go
package main

import (
	"context"
	"fmt"
	"log"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func main() {
	ctx := context.Background()

	box, err := sandbox.CreateSandbox(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer box.Delete(ctx)

	out, err := box.Command("echo", "hello").Output(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Print(string(out))
}
```

This uses the local sandbox daemon. To use the hosted API, build a client with `sandbox.NewCloudClient` and your Docker credentials, or let `sandbox.NewClientFromEnvironment` choose from environment variables your program names.

## Examples

Runnable programs are in [`examples/go`](https://github.com/docker/sandbox-sdk/tree/main/examples/go).

## Status

The SDK follows the `/v0` API and is at version `0.x`: its API may change between releases.

## License

[Apache License 2.0](https://github.com/docker/sandbox-sdk/blob/main/LICENSE)
