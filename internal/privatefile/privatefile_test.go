//go:build unix

package privatefile_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/nehemming/cryptically/internal/privatefile"
)

func TestRead(t *testing.T) {
	for name, test := range map[string]struct {
		file, dir os.FileMode
		want      error
	}{
		"private":          {0o600, 0o700, nil},
		"readable":         {0o644, 0o755, nil},
		"sticky directory": {0o600, 0o777 | os.ModeSticky, nil},
		"group can write":  {0o620, 0o700, privatefile.ErrPermissions},
		"others can write": {0o602, 0o700, privatefile.ErrPermissions},
		"open directory":   {0o600, 0o777, privatefile.ErrPermissions},
		"unreadable":       {0, 0o700, os.ErrPermission},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "d")
			path, link := filepath.Join(dir, "f"), filepath.Join(t.TempDir(), "link")

			err := errors.Join(
				os.Mkdir(dir, 0o700), os.WriteFile(path, []byte("x"), 0o600), os.Symlink(path, link),
				os.Chmod(path, test.file), os.Chmod(dir, test.dir),
			)
			if err != nil {
				t.Fatal(err)
			}

			// A link in a private directory must not hide an open one.
			for _, name := range []string{path, link} {
				data, err := privatefile.Read(name)
				if !errors.Is(err, test.want) || test.want == nil && (err != nil || string(data) != "x") {
					t.Errorf("got %q, %v", data, err)
				}
			}
		})
	}

	if _, err := privatefile.Read(t.TempDir()); err == nil {
		t.Error("a directory is not a file")
	}

	// This belongs to root, which is trusted.
	if _, err := privatefile.Read("/etc/hosts"); err != nil {
		t.Error(err)
	}
}
