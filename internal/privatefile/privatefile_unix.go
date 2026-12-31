//go:build unix

package privatefile

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const advice = "it must be yours; then use chmod go-w"

// foreign reports whether another user than this one and root owns a file.
func foreign(info fs.FileInfo) bool {
	owner, known := info.Sys().(*syscall.Stat_t)

	return !known || (owner.Uid != 0 && int(owner.Uid) != os.Getuid())
}

// changeable reports whether users other than this one and root can change an open file or
// directory. It does not look at access control lists.
func changeable(file *os.File) (bool, error) {
	info, err := file.Stat()
	if err != nil {
		return false, fmt.Errorf("stat: %w", err)
	}

	return isShared(info), nil
}

func isShared(info fs.FileInfo) bool {
	// In a sticky directory, such as /tmp, users cannot replace each other's files.
	return foreign(info) || info.Mode().Perm()&0o022 != 0 && info.Mode()&fs.ModeSticky == 0
}

// isPrivateGroup reports a directory that only this user and their own group can change. Many Linux systems
// give every user a group with the same number, and let that change new directories.
func isPrivateGroup(info fs.FileInfo) bool {
	owner, known := info.Sys().(*syscall.Stat_t)

	return known && !foreign(info) && info.Mode().Perm()&0o002 == 0 &&
		int(owner.Gid) == os.Getgid() && os.Getgid() == os.Getuid()
}

// checkWay follows a path from the root, through every link. Whoever can change one of the directories,
// or owns one of the links, can choose what the path leads to.
func checkWay(path string) error {
	const (
		separator = string(filepath.Separator)
		maxLinks  = 40 // as systems have
	)

	path, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("check permissions: %w", err)
	}

	current, links := separator, 0

	for rest := strings.Split(path, separator); len(rest) > 0; {
		// A link can have ".." in it. What is before that is resolved already, so Join is right.
		next := filepath.Join(current, rest[0])
		rest = rest[1:]

		info, err := os.Lstat(next)
		if err != nil {
			return fmt.Errorf("check permissions: %w", err)
		}

		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			links++
			if foreign(info) || links > maxLinks {
				return errDirectory(next)
			}

			target, err := os.Readlink(next)
			if err != nil {
				return fmt.Errorf("check permissions: %w", err)
			}

			if filepath.IsAbs(target) {
				current = separator
			}

			rest = append(strings.Split(target, separator), rest...)
		case info.IsDir() && isShared(info) && !isPrivateGroup(info):
			return errDirectory(next)
		default:
			current = next
		}
	}

	return nil
}
