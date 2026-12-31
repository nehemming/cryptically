// Package privatefile reads files that only their owner should be able to change.
package privatefile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// ErrPermissions reports a file that other users can change.
var ErrPermissions = errors.New("other users can change this file")

// Read returns the content of a file. It is an error if the permissions of the file, or of
// its directory, let another user change it.
func Read(path string) ([]byte, error) {
	file, err := os.Open(path) //nolint:gosec // the caller chooses the path
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}

	defer func() { _ = file.Close() }()

	// Look at the open file, so that it cannot be swapped after the check.
	shared, err := changeable(file)
	if err != nil {
		return nil, fmt.Errorf("check permissions: %w", err)
	}

	if shared {
		return nil, fmt.Errorf("%w: %s (%s)", ErrPermissions, path, advice)
	}

	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("check permissions: %w", err)
	}

	// If this is a link, whoever can replace the link or make one can choose another file.
	link, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("check permissions: %w", err)
	}

	if foreign(link) {
		return nil, fmt.Errorf("%w: %s (%s)", ErrPermissions, path, advice)
	}

	for _, directory := range []string{filepath.Dir(path), filepath.Dir(real)} {
		if err = CheckDirectory(directory); err != nil {
			return nil, err
		}
	}

	data, err := io.ReadAll(file)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}

	return data, nil
}

// CheckDirectory reports a directory in which other users can replace files. In a sticky
// directory, such as /tmp, they cannot replace each other's.
func CheckDirectory(path string) error {
	directory, err := os.Open(path) //nolint:gosec // the caller chooses the path
	if err != nil {
		return fmt.Errorf("check permissions: %w", err)
	}

	defer func() { _ = directory.Close() }()

	shared, err := changeable(directory)
	if err != nil {
		return fmt.Errorf("check permissions: %w", err)
	}

	if shared {
		return fmt.Errorf("%w, because they can change its directory: %s", ErrPermissions, path)
	}

	return nil
}
