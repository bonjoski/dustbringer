//go:build !unix

package mutate

import (
	"errors"
	"fmt"
	"os"
	"time"
)

const noFollowFlag = 0

type stateFileLock struct {
	root *os.Root
	name string
}

func acquireStateLock(root *os.Root, name string) (*stateFileLock, error) {
	lockName := name + ".excl"
	for attempt := 0; attempt < 200; attempt++ {
		f, err := root.OpenFile(lockName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_ = f.Close()
			return &stateFileLock{root: root, name: lockName}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("create replay lock %s: %w", lockName, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return nil, fmt.Errorf("%w: timed out acquiring replay lock %s", ErrUnsafeStateDir, lockName)
}

func (l *stateFileLock) release() {
	if l == nil || l.root == nil {
		return
	}
	_ = l.root.Remove(l.name)
	l.root = nil
}
