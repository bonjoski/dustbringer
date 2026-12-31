//go:build linux

package sandbox

import (
	"os"
	"syscall"
)

const ioctlFICLONE = 0x40049409

func tryCloneRegularFile(dst, src *os.File) (bool, error) {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, dst.Fd(), uintptr(ioctlFICLONE), src.Fd())
	if errno == 0 {
		return true, nil
	}
	return false, nil
}
