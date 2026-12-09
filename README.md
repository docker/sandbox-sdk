# Docker Sandboxes SDK

This repository holds the SDKs for the [Docker Sandboxes API](https://docs.docker.com/ai/sandboxes-api/).
Use them to create sandboxes and run commands in them.
Sandboxes are isolated environments for agents, tools and jobs, running locally through the Docker Sandboxes daemon or in Docker Cloud.

> [!NOTE]
> The Docker Sandboxes API and its SDKs are experimental. Features, interfaces and behavior may change.

## SDKs

| Language | Package | Source | Examples |
| --- | --- | --- | --- |
| Go | `github.com/docker/sandbox-sdk/go` | [`go/`](go/) | [`examples/go/`](examples/go/) |

Each SDK lives in its own directory, and its examples live under `examples/<language>/`.

## Quick start

### Go

Requirements:

- Go 1.27 or later.
- A local Docker Sandboxes daemon, set up as described in the [Docker Sandboxes documentation](https://docs.docker.com/ai/sandboxes-api/).

Install the SDK:

```sh
go get github.com/docker/sandbox-sdk/go
```

Create a sandbox, run a command in it, and print the output:

```go
package main

import (
	"context"
	"fmt"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func main() {
	ctx := context.Background()

	box, err := sandbox.CreateSandbox(ctx)
	if err != nil {
		panic(err)
	}
	defer box.Delete(ctx)

	output, err := box.Command("echo", "hello world").CombinedOutput(ctx)
	if err != nil {
		panic(err)
	}
	fmt.Print(string(output))
}
```

The program creates a sandbox on the local daemon, prints `hello world`, and deletes the sandbox when `main` returns.
See [`go/README.md`](go/README.md) for using Docker Cloud from Go, and [`examples/go/`](examples/go/) for runnable programs.

## Documentation

- [Docker Sandboxes documentation](https://docs.docker.com/ai/sandboxes-api/)
- [Go SDK](go/README.md)

## Feedback

Report issues at [docker/sbx-releases](https://github.com/docker/sbx-releases/issues), with `[API]` in the title.

## License

The SDKs are licensed under the [Apache License 2.0](LICENSE).
