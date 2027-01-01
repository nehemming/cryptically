package coredump

import "golang.org/x/sys/unix"

// hide also stops the kernel from giving the memory to a program that collects crashes, for which the
// limit has no effect. Other programs of the same user can no longer attach to this one.
func hide() { _ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) }
