package cli_test

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

const getTermios = unix.TCGETS

// unlockTerminal returns the name of the other side of a new terminal.
func unlockTerminal(user int) (string, error) {
	unlock := unix.IoctlSetPointerInt(user, unix.TIOCSPTLCK, 0)
	number, err := unix.IoctlGetUint32(user, unix.TIOCGPTN)

	return fmt.Sprintf("/dev/pts/%d", number), errors.Join(unlock, err)
}
