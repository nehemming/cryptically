//go:build unix

package atomicfile_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/nehemming/cryptically/internal/atomicfile"
)

func TestLockedDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write everywhere")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "a")

	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	group, err := atomicfile.Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}

	defer group.Close()

	file, err := group.Create("a", atomicfile.Private)
	if err != nil || file.Close() != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}

	defer func() { _ = os.Chmod(dir, 0o700) }()

	if err := group.Commit(); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("commit: got %v", err)
	}

	if err := atomicfile.Create(path, nil, atomicfile.Private, true); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("create: got %v", err)
	}

	if got, err := os.ReadFile(path); err != nil || string(got) != "old" {
		t.Errorf("got %q, %v", got, err)
	}
}
