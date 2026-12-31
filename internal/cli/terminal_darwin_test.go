package cli_test

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

const getTermios = unix.TIOCGETA

// unlockTerminal returns the name of the other side of a new terminal.
func unlockTerminal(user int) (string, error) {
	var info unix.Stat_t

	err := errors.Join(unix.IoctlSetInt(user, unix.TIOCPTYGRANT, 0), unix.IoctlSetInt(user, unix.TIOCPTYUNLK, 0), unix.Fstat(user, &info))

	return fmt.Sprintf("/dev/ttys%03d", unix.Minor(uint64(info.Rdev))), err
}
