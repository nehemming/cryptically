//go:build unix

package cryptically

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// TestNoPermission is for users other than root, who can do anything.
func TestNoPermission(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read and write everything")
	}

	key := newReceiver(t, PostQuantum)
	directory, locked := t.TempDir(), t.TempDir()
	source := filepath.Join(directory, "a")
	write(t, source, bytes.Repeat([]byte("x"), 9000))

	made, err := EncryptFile(t.Context(), source, key.Public(), EncryptOptions{Directory: directory, PartSize: 4096})
	if err != nil {
		t.Fatal(err)
	}

	if err := errors.Join(os.Chmod(locked, 0o500), os.Chmod(source, 0)); err != nil {
		t.Fatal(err)
	}

	defer func() { _ = os.Chmod(locked, 0o700) }()

	_, unreadable := EncryptFile(t.Context(), source, key.Public(), EncryptOptions{Directory: directory})
	_, encrypt := Encrypt(t.Context(), bytes.NewReader(nil), "b", key.Public(), EncryptOptions{Directory: locked})
	_, decrypt := DecryptFile(t.Context(), made.Files[0], key, DecryptOptions{Directory: locked})

	if err := os.Chmod(made.Files[1], 0); err != nil {
		t.Fatal(err)
	}

	_, part := DecryptFile(t.Context(), made.Files[0], key, DecryptOptions{Output: io.Discard})

	for name, err := range map[string]error{"unreadable": unreadable, "encrypt": encrypt, "decrypt": decrypt, "part": part} {
		if !errors.Is(err, os.ErrPermission) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
