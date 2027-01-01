package atomicfile_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/nehemming/cryptically/internal/atomicfile"
)

func count(t *testing.T, dir string) int {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	return len(entries)
}

func TestWrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "b")
	path := filepath.Join(dir, "f")

	for _, want := range []string{"one", "two"} {
		if err := atomicfile.Write(path, []byte(want)); err != nil {
			t.Fatal(err)
		}

		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Errorf("got %q, %v", got, err)
		}
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	if runtime.GOOS != "windows" && info.Mode().Perm() != atomicfile.Private || count(t, dir) != 1 {
		t.Errorf("got mode %s, and %d files", info.Mode(), count(t, dir))
	}

	if err := atomicfile.Write(filepath.Join(path, "x"), nil); err == nil {
		t.Error("it wrote below a file")
	}
}

func TestCreateKeepsFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")

	if err := atomicfile.Create(path, []byte("one"), atomicfile.Public, false); err != nil {
		t.Fatal(err)
	}

	if err := atomicfile.Create(path, []byte("two"), atomicfile.Public, false); !errors.Is(err, atomicfile.ErrExists) {
		t.Errorf("got %v", err)
	}

	if got, _ := os.ReadFile(path); string(got) != "one" {
		t.Errorf("got %q", got)
	}
}

// TestLateConflict has another program take a name while the group is being written.
func TestLateConflict(t *testing.T) {
	dir := t.TempDir()

	group, err := atomicfile.Open(dir, false)
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"a", "b"} {
		file, err := group.Create(name, atomicfile.Private)
		if err != nil {
			t.Fatal(err)
		}

		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(dir, "b"), []byte("theirs"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := group.Commit(); !errors.Is(err, atomicfile.ErrExists) {
		t.Errorf("got %v", err)
	}

	group.Close()

	// Neither half of the group is left, and the other program's file is.
	if got, _ := os.ReadFile(filepath.Join(dir, "b")); string(got) != "theirs" || count(t, dir) != 1 {
		t.Errorf("got %q, and %d files", got, count(t, dir))
	}
}

// TestFailedReplacement checks that old files come back if one of a group cannot be replaced.
func TestFailedReplacement(t *testing.T) {
	dir := t.TempDir()
	if err := errors.Join(os.WriteFile(filepath.Join(dir, "a"), []byte("old"), 0o600), os.Mkdir(filepath.Join(dir, "b"), 0o700)); err != nil {
		t.Fatal(err)
	}

	group, err := atomicfile.Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"a", "b"} {
		file, err := group.Create(name, atomicfile.Private)
		if err != nil {
			t.Fatal(err)
		}

		if _, err := file.Write([]byte("new")); err != nil || file.Close() != nil {
			t.Fatal(err)
		}
	}

	if err := group.Commit(); !errors.Is(err, atomicfile.ErrExists) {
		t.Errorf("got %v", err)
	}

	group.Close()

	if got, _ := os.ReadFile(filepath.Join(dir, "a")); string(got) != "old" || count(t, dir) != 2 {
		t.Errorf("got %q, and %d files", got, count(t, dir))
	}
}

func TestAbandon(t *testing.T) {
	dir := t.TempDir()

	group, err := atomicfile.Open(dir, false)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := group.Create("a", atomicfile.Private); err != nil {
		t.Fatal(err)
	}

	if _, err := group.Create("../b", atomicfile.Private); err != nil {
		t.Fatal(err) // it has a temporary name in the directory until Commit
	}

	group.Close()

	if count(t, dir) != 0 {
		t.Errorf("left %d files", count(t, dir))
	}
}

// TestHidden checks that there is nothing to find before a file is complete.
func TestHidden(t *testing.T) {
	for _, overwrite := range []bool{false, true} {
		dir := t.TempDir()

		group, err := atomicfile.Open(dir, overwrite)
		if err != nil {
			t.Fatal(err)
		}

		file, err := group.CreateHidden("a", atomicfile.Private)
		if err != nil {
			t.Fatal(err)
		}

		if !file.IsHidden() {
			group.Close()
			t.Skip("this file system cannot do it")
		}

		if _, err = file.Write([]byte("content")); err != nil || file.Close() != nil || count(t, dir) != 0 {
			t.Errorf("got %v, and %d files", err, count(t, dir))
		}

		// Another program takes the name.
		if err = os.WriteFile(filepath.Join(dir, "a"), []byte("other"), 0o600); err != nil {
			t.Fatal(err)
		}

		err, want := group.Commit(), "content"
		if !overwrite {
			want = "other"
		}

		if errors.Is(err, atomicfile.ErrExists) == overwrite {
			t.Errorf("overwrite %t: got %v", overwrite, err)
		}

		group.Close()

		got, _ := os.ReadFile(filepath.Join(dir, "a"))
		info, err := os.Stat(filepath.Join(dir, "a"))

		if string(got) != want || err != nil || info.Mode().Perm() != atomicfile.Private || count(t, dir) != 1 {
			t.Errorf("overwrite %t: got %q, %v, and %d files", overwrite, got, info.Mode(), count(t, dir))
		}
	}
}

func TestHiddenCannotEscape(t *testing.T) {
	group, err := atomicfile.Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}

	defer group.Close()

	for _, name := range []string{"../b", "a/b", "/b", "..", ".", ""} {
		if _, err := group.CreateHidden(name, atomicfile.Private); err == nil {
			t.Errorf("%q was accepted", name)
		}
	}
}

func TestCannotEscape(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "in")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	for _, overwrite := range []bool{false, true} {
		group, err := atomicfile.Open(dir, overwrite)
		if err != nil {
			t.Fatal(err)
		}

		file, err := group.Create("../out", atomicfile.Private)
		if err == nil {
			err = errors.Join(file.Close(), group.Commit())
		}

		group.Close()

		if err == nil || count(t, filepath.Dir(dir)) != 1 || count(t, dir) != 0 {
			t.Errorf("overwrite %t: got %v", overwrite, err)
		}
	}
}

func TestOpenMissing(t *testing.T) {
	if _, err := atomicfile.Open(filepath.Join(t.TempDir(), "none"), false); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("got %v", err)
	}
}

// TestLostTemporary has another program remove the new file before it gets its name.
func TestLostTemporary(t *testing.T) {
	for _, overwrite := range []bool{false, true} {
		dir := t.TempDir()

		group, err := atomicfile.Open(dir, overwrite)
		if err != nil {
			t.Fatal(err)
		}

		file, err := group.Create("a", atomicfile.Private)
		if err != nil || file.Close() != nil {
			t.Fatal(err)
		}

		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 || os.Remove(filepath.Join(dir, entries[0].Name())) != nil {
			t.Fatal(entries, err)
		}

		if err := group.Commit(); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("overwrite %t: got %v", overwrite, err)
		}

		group.Close()

		if count(t, dir) != 0 {
			t.Errorf("overwrite %t: left %d files", overwrite, count(t, dir))
		}
	}
}

func TestCloseTwice(t *testing.T) {
	group, err := atomicfile.Open(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}

	defer group.Close()

	file, err := group.Create("a", atomicfile.Private)
	if err != nil || file.Close() != nil {
		t.Fatal(err)
	}

	if err := file.Close(); !errors.Is(err, fs.ErrClosed) {
		t.Errorf("got %v", err)
	}
}

// TestHiddenReplaces checks that a file which is replaced is gone after that, and is back if that fails.
func TestHiddenReplaces(t *testing.T) {
	for _, fail := range []bool{false, true} {
		dir := t.TempDir()
		path := filepath.Join(dir, "a")

		if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}

		group, err := atomicfile.Open(dir, true)
		if err != nil {
			t.Fatal(err)
		}

		file, err := group.CreateHidden("a", atomicfile.Private)
		if err != nil {
			t.Fatal(err)
		}

		want := "new"
		if _, err = file.Write([]byte(want)); err != nil {
			t.Fatal(err)
		}

		if fail {
			want = "old"

			// The second file cannot replace a directory, so the first has to give its name back.
			if _, err = group.Create("d", atomicfile.Private); err != nil {
				t.Fatal(err)
			}

			if err = os.Mkdir(filepath.Join(dir, "d"), 0o700); err != nil {
				t.Fatal(err)
			}
		}

		if err = group.Commit(); (err != nil) != fail {
			t.Errorf("got %v", err)
		}

		group.Close()

		got, err := os.ReadFile(path)
		if err != nil || string(got) != want || !fail && count(t, dir) != 1 {
			t.Errorf("got %q, %v, and %d files", got, err, count(t, dir))
		}
	}
}
