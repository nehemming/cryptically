package atomicfile

import (
	"io/fs"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// openHidden makes a file that has no name, so that the system deletes it if this process ends.
func openHidden(_ *os.Root, directory *os.File, mode fs.FileMode) (*os.File, error) {
	file, err := unix.Openat(int(directory.Fd()), ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, uint32(mode.Perm()))
	if err != nil {
		return nil, err //nolint:wrapcheck // the caller only needs to know that it failed
	}

	return os.NewFile(uintptr(file), directory.Name()), nil
}

// nameHidden gives such a file a name, which must not be taken.
func nameHidden(directory, file *os.File, name string) error {
	return unix.Linkat(unix.AT_FDCWD, "/proc/self/fd/"+strconv.Itoa(int(file.Fd())), int(directory.Fd()), name, unix.AT_SYMLINK_FOLLOW) //nolint:wrapcheck // the caller adds to it
}
