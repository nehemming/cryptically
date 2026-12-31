package atomicfile

import (
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

// openHidden makes a file that has no name, so that the system deletes it if this process ends.
func openHidden(root *os.Root, _ *os.File, mode fs.FileMode) (*os.File, error) {
	name := temporaryName()

	file, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return nil, err //nolint:wrapcheck // the caller only needs to know that it failed
	}

	if err := root.Remove(name); err != nil {
		_ = file.Close()

		return nil, err //nolint:wrapcheck // as above
	}

	return file, nil
}

// nameHidden gives such a file a name, which must not be taken. It makes a clone, which shares the
// content on the disk.
func nameHidden(directory, file *os.File, name string) error {
	return unix.Fclonefileat(int(file.Fd()), int(directory.Fd()), name, unix.CLONE_NOOWNERCOPY) //nolint:wrapcheck // the caller adds to it
}
