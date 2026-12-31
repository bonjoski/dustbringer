//go:build !linux

package sandbox

import "os"

func tryCloneRegularFile(_, _ *os.File) (bool, error) {
	return false, nil
}
