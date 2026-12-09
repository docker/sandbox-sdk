//go:build !unix && !windows

package sandbox

import (
	"context"
	"os"
)

func enableVirtualTerminalOutput() (restore func() error) { return func() error { return nil } }

func watchTerminalSize(context.Context) <-chan ProcessTerminalSize { return nil }

func readStandardInput(p []byte) (int, error) { return os.Stdin.Read(p) }
