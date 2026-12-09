// Command exec runs commands in a new sandbox: with Cmd.Exec, one with its environment, working directory and user, run twice, one that exits non-zero and one whose output exceeds the deployment's cap; then with Run, its output written to this program's stdout and stderr, Output, CombinedOutput, and Output of a command that exits non-zero, whose *ExitError carries its stderr.
//
// Usage: go run ./examples/exec
//
// It reads EXAMPLES_LOCAL and EXAMPLES_SOCKET, as the Examples section of the README describes.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/docker/sandbox-sdk/examples/go/internal/environment"
	sandbox "github.com/docker/sandbox-sdk/go"
)

const (
	displayName = "example-exec"
	user        = "root"
)

func main() {
	if err := run(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	client, err := environment.NewClient()
	if err != nil {
		return err
	}
	box, err := client.Sandboxes.Create(ctx, sandbox.WithDisplayName(displayName))
	if err != nil {
		return err
	}
	defer box.Delete(ctx)

	greet := box.Command("sh", "-c", `echo "$GREETING from $(pwd) as $(id -un)"`)
	greet.Env = map[string]string{"GREETING": "hello"}
	greet.WorkingDir = "/tmp"
	greet.User = user
	res, err := greet.Exec(ctx)
	if err != nil {
		return err
	}
	fmt.Print(string(res.Stdout))

	greet.Env = map[string]string{"GREETING": "bonjour"}
	if res, err = greet.Exec(ctx); err != nil {
		return err
	}
	fmt.Print(string(res.Stdout))

	failed, err := box.Command("sh", "-c", "echo oops >&2; exit 3").Exec(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("exit code %d, stderr %q\n", failed.ExitCode, failed.Stderr)

	large, err := box.Command("head", "-c", "5000000", "/dev/zero").Exec(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("%d bytes kept, incomplete %t\n", len(large.Stdout), large.Incomplete)

	run := box.Command("sh", "-c", "echo first; sleep 2; echo second >&2")
	run.Stdout = os.Stdout
	run.Stderr = os.Stderr
	if err := run.Run(ctx); err != nil {
		return err
	}

	stdout, err := box.Command("uname", "-s").Output(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("output %q\n", stdout)

	combined, err := box.Command("sh", "-c", "echo out; echo err >&2").CombinedOutput(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("combined output in the order recorded: %q\n", combined)

	_, err = box.Command("sh", "-c", "echo oops >&2; exit 3").Output(ctx)
	var exitErr *sandbox.ExitError
	if !errors.As(err, &exitErr) {
		return err
	}
	fmt.Printf("%v, stderr %q\n", exitErr, exitErr.Stderr)
	return nil
}
