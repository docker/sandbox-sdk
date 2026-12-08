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

func dialLocalDaemon(ctx context.Context, pipe string, _ func() int) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, localDaemonDialTimeout)
	defer cancel()
	conn, err := winio.DialPipeAccessImpLevel(ctx, pipe, uint32(windows.GENERIC_READ|windows.GENERIC_WRITE), winio.PipeImpLevelIdentification)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, daemonNotRunning(pipe, err)
	}
	if err != nil {
		return nil, err
	}
	if err := verifyPipeServer(pipe, conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func verifyPipeServer(pipe string, conn net.Conn) error {
	fd, ok := conn.(interface{ Fd() uintptr })
	if !ok || fd.Fd() == 0 {
		return couldNotVerify(pipe, errors.New("connection handle unavailable"))
	}
	handle := windows.Handle(fd.Fd())
	caller, err := processUser(windows.CurrentProcess())
	if err != nil {
		return couldNotVerify(pipe, err)
	}
	return verifyPipeServerIdentity(pipe, caller,
		func() (string, error) { return pipeOwner(handle) },
		func() (string, error) { return pipeServerUser(handle) })
}

func pipeOwner(handle windows.Handle) (string, error) {
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	if descriptor == nil {
		return "", errors.New("pipe security descriptor unavailable")
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return "", err
	}
	if owner == nil {
		return "", errors.New("pipe owner unavailable")
	}
	return owner.String(), nil
}

func pipeServerUser(handle windows.Handle) (string, error) {
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(handle, &pid); err != nil {
		return "", err
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer func() { _ = windows.CloseHandle(process) }()
	return processUser(process)
}

func processUser(process windows.Handle) (string, error) {
	var token windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); err != nil {
		return "", err
	}
	defer func() { _ = token.Close() }()
	user, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	if user == nil || user.User.Sid == nil {
		return "", errors.New("process token user unavailable")
	}
	return user.User.Sid.String(), nil
}
