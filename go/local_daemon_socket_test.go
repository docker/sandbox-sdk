//go:build !windows

package sandbox_test

import (
	"net/http"
	"testing"
)

func serveOnNamedPipe(t *testing.T, _ http.HandlerFunc) string {
	t.Helper()
	t.Skip("the local daemon's named pipe exists only on Windows")
	return ""
}
