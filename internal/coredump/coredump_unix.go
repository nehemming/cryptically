//go:build unix

// Package coredump keeps secrets out of the files that a crash can leave behind.
package coredump

import "syscall"

// Forbid stops a crash of this process from writing its memory, with any secrets, to
// a file. The program that replaces it would inherit the limit, so call allow just before.
func Forbid() (allow func()) {
	var before syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_CORE, &before) != nil {
		return func() {}
	}

	_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Max: before.Max})

	hide()

	return func() { _ = syscall.Setrlimit(syscall.RLIMIT_CORE, &before) }
}
