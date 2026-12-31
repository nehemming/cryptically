package coredump_test

import (
	"testing"

	"github.com/nehemming/cryptically/internal/coredump"
	"golang.org/x/sys/unix"
)

func TestHidden(t *testing.T) {
	coredump.Forbid()

	if now, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); now != 0 || err != nil {
		t.Errorf("got %d, %v", now, err)
	}
}
