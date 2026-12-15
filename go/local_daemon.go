package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path"
	"runtime"
	"strings"
	"time"
)

const (
	localAPIBaseURL = "http://localhost"
)

const (
	daemonAppName    = "sandboxes"
	daemonSocketName = "sandboxd.sock"
)

// NewLocalClient builds a client for the local sandbox daemon.
func NewLocalClient(opts ...LocalOption) (*Client, error) {
	o := newLocalOptions(opts)
	address, err := localDaemonAddress(o, currentLocalHost())
	if err != nil {
		return nil, err
	}
	o.deployment = localDaemonDeployment(address)
	return newClient(o)
}

type localHost struct {
	goos   string
	home   string
	uid    int
	getenv func(string) string
}

func currentLocalHost() localHost {
	home, _ := os.UserHomeDir()
	return localHost{goos: runtime.GOOS, home: home, uid: os.Getuid(), getenv: os.Getenv}
}

const defaultPipePath = `\\.\pipe\docker_kaname_sandboxd`

func localDaemonAddress(o options, host localHost) (string, error) {
	if o.hasSocketPath {
		return requireDaemonAddress(host.goos, o.socketPath, "WithLocalSocketPath")
	}
	if host.goos == "windows" {
		return defaultPipePath, nil
	}
	address, err := defaultSocketPath(host.goos, host.home, host.uid, host.getenv)
	if err != nil {
		return "", err
	}
	return requireDaemonAddress(host.goos, address, "the local daemon's default socket")
}

// defaultSocketPath is the socket of the daemon's default instance, computed as the daemon computes it: sandboxd.sock in the state directory when that path fits a Unix socket, else in the short symlink to the state directory the daemon creates, ~/.sbx/run/d or, when that is too long for its sockets, /tmp/sboxd-<uid>-<app>.
func defaultSocketPath(goos, home string, uid int, getenv func(string) string) (string, error) {
	if home == "" {
		return "", errors.New("sandbox: the local daemon's default socket needs a home directory (HOME); pass WithLocalSocketPath")
	}
	socket := path.Join(stateDir(goos, home, getenv), daemonSocketName)
	if len(socket) <= maxSocketPathBytes(goos) {
		return socket, nil
	}
	return path.Join(shortStateDirAlias(goos, home, uid), daemonSocketName), nil
}

func stateDir(goos, home string, getenv func(string) string) string {
	if goos == "darwin" {
		return path.Join(home, "Library", "Application Support", "com.docker.sandboxes", daemonAppName, "sandboxd")
	}
	base := getenv("XDG_STATE_HOME")
	if base == "" {
		base = path.Join(home, ".local", "state")
	}
	return path.Join(base, "sandboxes", daemonAppName, "sandboxd")
}

func maxSocketPathBytes(goos string) int {
	if goos == "darwin" {
		return 103
	}
	return 107
}

func maxContainerdSocketPathBytes(goos string) int { return min(maxSocketPathBytes(goos), 104) }

func shortStateDirAlias(goos, home string, uid int) string {
	if runDir := path.Join(home, ".sbx", "run", "d"); fitsContainerdSocket(goos, runDir) {
		return runDir
	}
	return fmt.Sprintf("/tmp/sboxd-%d-%s", uid, daemonAppName)
}

func fitsContainerdSocket(goos, dir string) bool {
	return len(path.Join(dir, "containerd", "containerd.sock.ttrpc")) <= maxContainerdSocketPathBytes(goos)
}

func localDaemonDeployment(address string) deployment {
	return deployment{apiBaseURL: localAPIBaseURL, socketPath: address}
}

func pipeName(address string) (name string, ok bool) {
	if name, ok := strings.CutPrefix(address, `\\.\pipe\`); ok {
		return name, true
	}
	return strings.CutPrefix(address, "//./pipe/")
}

func isNamedPipe(address string) bool {
	_, ok := pipeName(address)
	return ok
}

func operatingSystemName(goos string) string {
	switch goos {
	case "windows":
		return "Windows"
	case "darwin":
		return "macOS"
	case "linux":
		return "Linux"
	}
	return goos
}

func requireDaemonAddress(goos, address, what string) (string, error) {
	if goos == "windows" {
		name, ok := pipeName(address)
		if !ok {
			return "", fmt.Errorf(`sandbox: %s %q: on Windows the daemon listens on a named pipe; pass \\.\pipe\<name> or //./pipe/<name>`, what, address)
		}
		if name == "" || strings.ContainsAny(name, `\/`) {
			return "", fmt.Errorf(`sandbox: %s %q: a pipe name is not empty and has no separator; pass \\.\pipe\<name> or //./pipe/<name>`, what, address)
		}
		return `\\.\pipe\` + name, nil
	}
	if isNamedPipe(address) {
		return "", fmt.Errorf("sandbox: %s %q is a named pipe; on %s the daemon listens on a Unix socket; pass its absolute path", what, address, operatingSystemName(goos))
	}
	if !path.IsAbs(address) {
		return "", fmt.Errorf("sandbox: %s %q must be the absolute path of a Unix socket", what, address)
	}
	return address, nil
}

const localDaemonDialTimeout = 30 * time.Second

func daemonNotRunning(address string, err error) error {
	return fmt.Errorf("the local daemon is not running at %s (start it or pass WithLocalSocketPath): %w", address, err)
}

func daemonConnectError(address string, err error) error {
	return fmt.Errorf("could not connect to the local daemon at %s: %w", address, err)
}

func localDaemonTransport(address string) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialLocalDaemon(ctx, address)
		},
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}
