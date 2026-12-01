//go:build !linux && !darwin && !windows

package sandbox

import "errors"

func peerUIDOfSocket(int) (uint32, error) {
	return 0, errors.New("this system exposes no peer credentials")
}
