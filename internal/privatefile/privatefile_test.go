//go:build unix

package privatefile_test

import (
	"errors"
	"io/fs"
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

	// A link in a directory that others can change is no better than a file there.
	{
		target, open := filepath.Join(t.TempDir(), "target"), t.TempDir()
		if err := errors.Join(os.WriteFile(target, []byte("x"), 0o600), os.Symlink(target, filepath.Join(open, "link")), os.Chmod(open, 0o777)); err != nil {
			t.Fatal(err)
		}

		if _, err := privatefile.Read(filepath.Join(open, "link")); !errors.Is(err, privatefile.ErrPermissions) {
			t.Errorf("link: got %v", err)
		}
	}

	if _, err := privatefile.Read(t.TempDir()); err == nil {
		t.Error("a directory is not a file")
	}

	// This belongs to root, which is trusted.
	if _, err := privatefile.Read("/etc/hosts"); err != nil {
		t.Error(err)
	}
}

// TestWay has a private file that is reached through a place which others can change.
func TestWay(t *testing.T) {
	base := t.TempDir()
	at := func(name string) string { return filepath.Join(base, name) }

	err := errors.Join(
		os.MkdirAll(at("safe/keys"), 0o700), os.Mkdir(at("shared"), 0o700), os.Mkdir(at("shared/inside"), 0o700),
		os.WriteFile(at("safe/key"), []byte("x"), 0o600), os.WriteFile(at("shared/inside/key"), []byte("x"), 0o600),
		os.Symlink("../key", at("safe/keys/relative")),
		os.Symlink(at("safe/key"), at("shared/middle")), os.Symlink(at("shared/middle"), at("safe/keys/chain")),
		os.Symlink(at("safe"), at("shared/folder")), os.Symlink("loop", at("safe/loop")),
		os.Chmod(at("shared"), 0o777),
	)
	if err != nil {
		t.Fatal(err)
	}

	for name, want := range map[string]error{
		"safe/key": nil, "safe/keys/relative": nil, "safe/keys/../key": nil,
		"safe/keys/chain": privatefile.ErrPermissions, "shared/folder/key": privatefile.ErrPermissions,
		"shared/inside/key": privatefile.ErrPermissions,
	} {
		if _, err := privatefile.Read(at(name)); !errors.Is(err, want) {
			t.Errorf("%s: got %v, want %v", name, err, want)
		}
	}

	if privatefile.CheckDirectory(at("safe")) != nil || privatefile.CheckDirectory(at("shared/inside")) == nil {
		t.Error("the wrong directory was refused")
	}

	if privatefile.CheckDirectory(at("safe/loop")) == nil || privatefile.CheckDirectory(at("none")) == nil {
		t.Error("a path that leads nowhere was accepted")
	}
}

// TestGroupCanChange has a directory that the group of the user can change. Even a group with the name of the
// user can have other members.
func TestGroupCanChange(t *testing.T) {
	outer := filepath.Join(t.TempDir(), "config")
	inner := filepath.Join(outer, "inner")
	path := filepath.Join(inner, "f")

	if err := errors.Join(os.MkdirAll(inner, 0o700), os.WriteFile(path, []byte("x"), 0o600), os.Chmod(outer, 0o775)); err != nil {
		t.Fatal(err)
	}

	if _, err := privatefile.Read(path); !errors.Is(err, privatefile.ErrPermissions) {
		t.Errorf("got %v", err)
	}

	// The sticky bit means nothing for a file.
	if err := errors.Join(os.Chmod(outer, 0o755), os.Chmod(path, 0o666|fs.ModeSticky)); err != nil {
		t.Skip(err) // some systems do not let users set it
	}

	if _, err := privatefile.Read(path); !errors.Is(err, privatefile.ErrPermissions) {
		t.Errorf("sticky file: got %v", err)
	}
}
