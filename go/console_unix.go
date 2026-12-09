//go:build unix

package sandbox

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

func enableVirtualTerminalOutput() (restore func() error) { return func() error { return nil } }

func watchTerminalSize(ctx context.Context) <-chan ProcessTerminalSize {
	sizes := make(chan ProcessTerminalSize)
	winch := make(chan os.Signal, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	go func() {
		defer close(sizes)
		defer signal.Stop(winch)
		for {
			select {
			case <-winch:
				select {
				case sizes <- currentTerminalSize():
				case <-ctx.Done():
					return
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	return sizes
}

func readStandardInput(p []byte) (int, error) { return os.Stdin.Read(p) }
