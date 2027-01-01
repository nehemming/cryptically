//go:build unix

package coredump_test

import (
	"syscall"
	"testing"

	"github.com/nehemming/cryptically/internal/coredump"
)

func TestForbid(t *testing.T) {
	limit := func() (now syscall.Rlimit) {
		if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &now); err != nil {
			t.Fatal(err)
		}

		return now
	}

	before := limit()
	t.Cleanup(func() { _ = syscall.Setrlimit(syscall.RLIMIT_CORE, &before) })

	raised := syscall.Rlimit{Cur: min(1024, before.Max), Max: before.Max}
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &raised); err != nil {
		t.Fatal(err)
	}

	allow := coredump.Forbid()
	if now := limit(); now.Cur != 0 || now.Max != before.Max {
		t.Errorf("got %+v", now)
	}

	allow()

	if now := limit(); now != raised {
		t.Errorf("got %+v, want %+v", now, raised)
	}
}
