//go:build unix

package explain

import "syscall"

const noFollowFlag = syscall.O_NOFOLLOW
