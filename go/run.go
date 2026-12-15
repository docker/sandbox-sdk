package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
)

// ExitError is returned by Run, Output, and CombinedOutput on a non-zero exit code.
type ExitError struct {
	ProcessExit
	// Stderr holds captured stderr when Output ran with Cmd.Stderr == nil.
	Stderr []byte
}

func (e *ExitError) Error() string {
	if e.Reason == "" {
		return fmt.Sprintf("sandbox: process exited with code %d", e.ExitCode)
	}
	return fmt.Sprintf("sandbox: process exited with code %d (%s)", e.ExitCode, e.Reason)
}

// Run starts the command and waits for it to exit.
// A non-zero exit returns *ExitError; an early failure after start sends SignalKill best-effort.
func (c *Cmd) Run(ctx context.Context, opts ...ProcessOption) error {
	c.setConsoleFrom(opts)
	if c.Console != nil {
		return c.runOnConsole(ctx, opts)
	}
	return c.run(ctx, "Cmd.Run", c.Stdout, c.Stderr, opts)
}

func (c *Cmd) runOnConsole(ctx context.Context, opts []ProcessOption) error {
	if err := c.check("Cmd.Run"); err != nil {
		return err
	}
	process, err := c.Start(ctx, opts...)
	if err != nil {
		return err
	}
	exited := false
	defer func() {
		if !exited {
			process.kill(ctx)
			process.console.restored()
		}
	}()
	exit, err := process.Wait(ctx)
	if err != nil {
		return err
	}
	exited = true
	return exitError(exit)
}

// Output runs the command and returns its standard output; Stdout and Console must be nil.
// When Stderr is nil, a non-zero exit populates ExitError.Stderr.
func (c *Cmd) Output(ctx context.Context, opts ...ProcessOption) ([]byte, error) {
	c.setConsoleFrom(opts)
	if err := c.checkTerminal("Cmd.Output", opts); err != nil {
		return nil, err
	}
	switch {
	case c.Stdout != nil:
		return nil, refuseCmd("Cmd.Output", "Stdout already set")
	case c.Console != nil:
		return nil, refuseCmd("Cmd.Output", "Console is set")
	}
	var stdout, collected bytes.Buffer
	stderr := c.Stderr
	if stderr == nil {
		stderr = &collected
	}
	err := c.run(ctx, "Cmd.Output", &stdout, stderr, opts)
	if exitErr := (*ExitError)(nil); c.Stderr == nil && errors.As(err, &exitErr) {
		exitErr.Stderr = collected.Bytes()
	}
	return stdout.Bytes(), err
}

// CombinedOutput runs the command and returns its combined stdout and stderr; Stdout, Stderr, and Console must be nil.
func (c *Cmd) CombinedOutput(ctx context.Context, opts ...ProcessOption) ([]byte, error) {
	c.setConsoleFrom(opts)
	if err := c.checkTerminal("Cmd.CombinedOutput", opts); err != nil {
		return nil, err
	}
	switch {
	case c.Stdout != nil:
		return nil, refuseCmd("Cmd.CombinedOutput", "Stdout already set")
	case c.Stderr != nil:
		return nil, refuseCmd("Cmd.CombinedOutput", "Stderr already set")
	case c.Console != nil:
		return nil, refuseCmd("Cmd.CombinedOutput", "Console is set")
	}
	var combined bytes.Buffer
	err := c.run(ctx, "Cmd.CombinedOutput", &combined, &combined, opts)
	return combined.Bytes(), err
}

func (c *Cmd) run(ctx context.Context, method string, stdout, stderr io.Writer, opts []ProcessOption) error {
	if err := c.checkTerminal(method, opts); err != nil {
		return err
	}
	if err := c.sandbox.client.features.require(ctx, "process.interact"); err != nil {
		return err
	}
	process, err := c.Start(ctx, opts...)
	if err != nil {
		return err
	}
	follower, err := process.follow(ctx, 0)
	if err != nil {
		process.kill(ctx)
		return err
	}
	defer func() { _ = follower.Close() }()
	stdinErr := startStdinCopy(c.Stdin, follower)
	for chunk, err := range follower.OutputChunked() {
		if err == nil {
			err = writeChunk(chunk, stdout, stderr)
		}
		if err != nil {
			process.kill(ctx)
			if sErr := readStdinErr(stdinErr); sErr != nil {
				return sErr
			}
			return err
		}
	}
	exit, err := follower.Wait()
	if err != nil {
		if sErr := readStdinErr(stdinErr); sErr != nil {
			return sErr
		}
		return err
	}
	return exitError(exit)
}

func startStdinCopy(r io.Reader, follower *Attachment) <-chan error {
	if r == nil {
		return nil
	}
	errCh := make(chan error, 1)
	go func() {
		stdin := follower.Stdin()
		_, err := io.Copy(stdin, r)
		if err == nil {
			err = stdin.Close()
		}
		if err != nil && !errors.Is(err, io.ErrClosedPipe) {
			errCh <- err
			_ = follower.Close()
			return
		}
		errCh <- nil
	}()
	return errCh
}

func readStdinErr(errCh <-chan error) error {
	if errCh == nil {
		return nil
	}
	select {
	case err := <-errCh:
		return err
	default:
		return nil
	}
}

func exitError(exit ProcessExit) error {
	if exit.ExitCode != 0 {
		return &ExitError{ProcessExit: exit}
	}
	return nil
}

func writeChunk(chunk ProcessOutputChunk, stdout, stderr io.Writer) error {
	var w io.Writer
	switch chunk.Stream {
	case OutputStreamStdout, OutputStreamPTY:
		w = stdout
	case OutputStreamStderr:
		w = stderr
	}
	if w == nil {
		return nil
	}
	n, err := w.Write(chunk.Data)
	if err == nil && n < len(chunk.Data) {
		err = io.ErrShortWrite
	}
	return err
}

// kill sends SignalKill best effort, on a context detached from the caller's cancellation and bounded at discardTimeout, and ignores its error.
func (p *Process) kill(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), discardTimeout)
	defer cancel()
	_ = p.Signal(ctx, SignalKill)
}
