//go:build unix

package mutate

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

const noFollowFlag = syscall.O_NOFOLLOW

type stateFileLock struct {
	file *os.File
}

func acquireStateLock(root *os.Root, name string) (*stateFileLock, error) {
	var f *os.File
	var openErr error
	for attempt := 0; attempt < 8; attempt++ {
		if linfo, err := root.Lstat(name); err == nil {
			if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
				return nil, fmt.Errorf("%w: %s is symlink or non-regular", ErrUnsafeStateDir, name)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("lstat %s: %w", name, err)
		}

		f, openErr = root.OpenFile(name, os.O_CREATE|os.O_RDWR|noFollowFlag, 0o600)
		if openErr == nil {
			if finfo, serr := f.Stat(); serr != nil || !finfo.Mode().IsRegular() {
				_ = f.Close()
				return nil, fmt.Errorf("%w: %s is non-regular after open", ErrUnsafeStateDir, name)
			}
			break
		}
		if !errors.Is(openErr, os.ErrNotExist) {
			return nil, fmt.Errorf("open replay lock %s: %w", name, openErr)
		}
	}
	if f == nil {
		return nil, fmt.Errorf("open replay lock %s: %w", name, openErr)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock replay state: %w", err)
	}
	return &stateFileLock{file: f}, nil
}

func (l *stateFileLock) release() {
	if l == nil || l.file == nil {
		return
	}
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	_ = l.file.Close()
	l.file = nil
}
