//go:build !darwin && !linux

package atomicfile

import (
	"errors"
	"io/fs"
	"os"
)

func openHidden(*os.Root, *os.File, fs.FileMode) (*os.File, error) { return nil, errors.ErrUnsupported }

func nameHidden(_, _ *os.File, _ string) error { return errors.ErrUnsupported }
