//go:build windows

package sandbox

import (
	"context"
	"errors"
	"io/fs"
	"net"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func dialLocalDaemon(ctx context.Context, pipe string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, localDaemonDialTimeout)
	defer cancel()
	conn, err := winio.DialPipeAccessImpLevel(ctx, pipe, uint32(windows.GENERIC_READ|windows.GENERIC_WRITE), winio.PipeImpLevelIdentification)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, daemonNotRunning(pipe, err)
	}
	if err != nil {
		return nil, daemonConnectError(pipe, err)
	}
	return conn, nil
}
