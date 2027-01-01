package privatefile_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/nehemming/cryptically/internal/privatefile"
)

func TestRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")

	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	if data, err := privatefile.Read(path); err != nil || string(data) != "x" {
		t.Errorf("private: got %q, %v", data, err)
	}

	// S-1-1-0 is everyone. They may read the file, but not change it, or its directory.
	for _, step := range []struct {
		target, right string
		want          error
	}{
		{path, "R", nil}, {path, "M", privatefile.ErrPermissions}, {path, "", nil}, {dir, "M", privatefile.ErrPermissions},
	} {
		args := []string{step.target, "/grant:r", "*S-1-1-0:" + step.right}
		if step.right == "" {
			args = []string{step.target, "/remove", "*S-1-1-0"}
		}

		if out, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}

		if _, err := privatefile.Read(path); !errors.Is(err, step.want) {
			t.Errorf("%q: got %v, want %v", args, err, step.want)
		}
	}
}
