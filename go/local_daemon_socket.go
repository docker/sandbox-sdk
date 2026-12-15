//go:build !windows

package sandbox

import (
	"context"
	"errors"
	"net"
	"syscall"
)

func dialLocalDaemon(ctx context.Context, socket string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: localDaemonDialTimeout}
	conn, err := dialer.DialContext(ctx, "unix", socket)
	if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
		return nil, daemonNotRunning(socket, err)
	}
	if err != nil {
		return nil, daemonConnectError(socket, err)
	}
	return conn, nil
}
