//go:build windows

package sandbox

import (
	"context"
	"os"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

// consoleSizePollInterval is how often the size is read, since Windows has no SIGWINCH.
const consoleSizePollInterval = 250 * time.Millisecond

// enableVirtualTerminalOutput makes the console interpret the escape sequences of the process; term.MakeRaw only turns on virtual terminal input.
func enableVirtualTerminalOutput() (restore func() error) {
	handle := windows.Handle(os.Stdout.Fd())
	var mode uint32
	if windows.GetConsoleMode(handle, &mode) != nil {
		return func() error { return nil }
	}
	if windows.SetConsoleMode(handle, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) != nil {
		return func() error { return nil }
	}
	return func() error { return windows.SetConsoleMode(handle, mode) }
}

func watchTerminalSize(ctx context.Context) <-chan ProcessTerminalSize {
	sizes := make(chan ProcessTerminalSize)
	go func() {
		defer close(sizes)
		ticker := time.NewTicker(consoleSizePollInterval)
		defer ticker.Stop()
		last := currentTerminalSize()
		for {
			select {
			case <-ticker.C:
				size := currentTerminalSize()
				if size == last {
					continue
				}
				last = size
				select {
				case sizes <- size:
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

func readStandardInput(p []byte) (int, error) {
	return readKeepingCtrlZ(os.Stdin.Read, term.IsTerminal(int(os.Stdin.Fd())), p)
}
