//go:build !windows

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
)

func dialLocalDaemon(ctx context.Context, socket string, daemonUID func() int) (net.Conn, error) {
	dialer := net.Dialer{Timeout: localDaemonDialTimeout}
	conn, err := dialer.DialContext(ctx, "unix", socket)
	if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
		return nil, daemonNotRunning(socket, err)
	}
	if err != nil {
		return nil, err
	}
	if err := verifyDaemonServer(conn, socket, daemonUID()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func verifyDaemonServer(conn net.Conn, socket string, expectedUID int) error {
	if expectedUID < 0 {
		return couldNotVerify(socket, errors.New("the effective UID of this process is unknown"))
	}
	uid, err := peerUID(conn)
	if err != nil {
		return couldNotVerify(socket, err)
	}
	if uid != uint32(expectedUID) {
		return servedByAnotherUser(socket, fmt.Sprintf("UID %d, not %d", uid, expectedUID))
	}
	return nil
}

func peerUID(conn net.Conn) (uint32, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, errors.New("the connection is not a Unix socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var readErr error
	if err := raw.Control(func(fd uintptr) { uid, readErr = peerUIDOfSocket(int(fd)) }); err != nil {
		return 0, err
	}
	return uid, readErr
}
