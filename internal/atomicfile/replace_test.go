package atomicfile_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/nehemming/cryptically/internal/atomicfile"
)

var errKeep = errors.New("keep this")

// replace starts to replace the file "a" of a directory.
func replace(t *testing.T, directory, content string, hidden bool) (*atomicfile.Group, *atomicfile.File) {
	t.Helper()

	group, err := atomicfile.Open(directory, true)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(group.Close)

	create := group.Create
	if hidden {
		create = group.CreateHidden
	}

	file, err := create("a", atomicfile.Private)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := file.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}

	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	return group, file
}

func wantContent(t *testing.T, path, want string) {
	t.Helper()

	if got, err := os.ReadFile(path); err != nil || string(got) != want {
		t.Errorf("%s: got %q, %v, want %q", path, got, err, want)
	}
}

// TestCheckOld refuses the file that is being replaced, at the last moment.
func TestCheckOld(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		dir := t.TempDir()
		path := filepath.Join(dir, "a")

		if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}

		group, _ := replace(t, dir, "new", hidden)
		group.CheckOld = func(path string) error {
			wantContent(t, path, "old")

			return errKeep
		}

		if err := group.Commit(); !errors.Is(err, errKeep) {
			t.Errorf("got %v", err)
		}

		group.Close()
		wantContent(t, path, "old")

		if got := count(t, dir); got != 1 {
			t.Errorf("%d files are left", got)
		}
	}
}

// TestNameIsTaken has another program that takes the name while the old file is away.
func TestNameIsTaken(t *testing.T) {
	for _, refuse := range []bool{false, true} {
		dir := t.TempDir()
		path := filepath.Join(dir, "a")

		if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}

		group, file := replace(t, dir, "new", true)
		if !file.IsHidden() {
			t.Skip("the name is never free here")
		}

		checked := 0
		group.CheckOld = func(string) error {
			if checked++; checked == 1 {
				return os.WriteFile(path, []byte("other"), 0o600)
			} else if refuse {
				return errKeep
			}

			return nil
		}

		err := group.Commit()
		group.Close()

		if checked != 2 {
			t.Errorf("%d files were checked", checked)
		}

		if !refuse {
			// That file is replaced too.
			if err != nil || count(t, dir) != 1 {
				t.Errorf("got %v, and %d files", err, count(t, dir))
			}

			wantContent(t, path, "new")

			continue
		}

		// Neither of the two is lost.
		wantContent(t, path, "other")

		kept, globErr := filepath.Glob(filepath.Join(dir, ".cryptically-old-*"))
		if globErr != nil || len(kept) != 1 {
			t.Fatal(kept, globErr)
		}

		wantContent(t, kept[0], "old")

		if !errors.Is(err, errKeep) || !errors.Is(err, atomicfile.ErrKept) || !strings.HasSuffix(err.Error(), kept[0]) {
			t.Errorf("got %v", err)
		}
	}
}

// TestNameIsAlwaysTaken has a program that never stops taking the name.
func TestNameIsAlwaysTaken(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a")

	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	group, file := replace(t, dir, "new", true)
	if !file.IsHidden() {
		t.Skip("the name is never free here")
	}

	group.CheckOld = func(string) error { return os.WriteFile(path, []byte("other"), 0o600) }

	if err := group.Commit(); !errors.Is(err, atomicfile.ErrExists) || !errors.Is(err, atomicfile.ErrKept) {
		t.Errorf("got %v", err)
	}
}

// TestReplaceTogether replaces one file from two places. Whatever succeeded must not be undone.
func TestReplaceTogether(t *testing.T) {
	for range 50 {
		var (
			dir    = t.TempDir()
			path   = filepath.Join(dir, "a")
			errs   [2]error
			groups [2]*atomicfile.Group
			work   sync.WaitGroup
		)

		if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}

		for i := range groups {
			groups[i], _ = replace(t, dir, fmt.Sprint("new", i), true)
		}

		for i, group := range groups {
			work.Go(func() {
				errs[i] = group.Commit()
				group.Close()
			})
		}

		work.Wait()

		got, err := os.ReadFile(path)
		if err != nil || errors.Join(errs[:]...) != nil || string(got) == "old" || count(t, dir) != 1 {
			t.Fatalf("got %q, %v, after %v", got, err, errs)
		}
	}
}
