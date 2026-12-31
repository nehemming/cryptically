//go:build unix

package privatefile

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

const advice = "it must be yours; then use chmod go-w"

// changeable reports whether users other than this one and root can change an open file or
// directory. It does not look at access control lists.
func changeable(file *os.File) (bool, error) {
	info, err := file.Stat()
	if err != nil {
		return false, fmt.Errorf("stat: %w", err)
	}

	owner, known := info.Sys().(*syscall.Stat_t)
	if !known || (owner.Uid != 0 && int(owner.Uid) != os.Getuid()) {
		return true, nil
	}

	// In a sticky directory, such as /tmp, users cannot replace each other's files.
	return info.Mode().Perm()&0o022 != 0 && info.Mode()&fs.ModeSticky == 0, nil
}
