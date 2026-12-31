package cryptically_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/nehemming/cryptically"
)

// emailed are changes that email programs and editors make to text.
var emailed = map[string]func(text string) string{
	"nothing":            func(text string) string { return text },
	"Windows lines":      func(text string) string { return strings.ReplaceAll(text, "\n", "\r\n") },
	"old Mac lines":      func(text string) string { return strings.ReplaceAll(text, "\n", "\r") },
	"no last line end":   strings.TrimSpace,
	"blank lines around": func(text string) string { return "\n\n" + text + "\n\n" },
	"spaces at the ends": func(text string) string { return strings.ReplaceAll(text, "\n", " \n") },
	"fixed spaces":       func(text string) string { return strings.ReplaceAll(text, "\n", "\u00a0\n") },
	"byte order mark":    func(text string) string { return "\ufeff" + text },
	"one line":           func(text string) string { return strings.ReplaceAll(text, "\n", "") },
	"quoted":             func(text string) string { return "> " + strings.ReplaceAll(strings.TrimSpace(text), "\n", "\n> ") },
	"other lines": func(text string) string {
		return regexp.MustCompile(".{1,49}").ReplaceAllString(strings.ReplaceAll(text, "\n", ""), "$0\n")
	},
}

// TestEmailedText changes the lines of text files, as if they had been pasted into messages.
func TestEmailedText(t *testing.T) {
	key := newKey(t)

	content := make([]byte, 20000)
	for i := range content {
		content[i] = byte(rand.Uint32())
	}

	for name, options := range map[string]cryptically.EncryptOptions{
		"one file":       {Text: true},
		"numbered parts": {Text: true, PartSize: 5000},
		"random parts":   {Text: true, PartSize: 5000, Random: true},
	} {
		for change, edit := range emailed {
			t.Run(name+", "+change, func(t *testing.T) {
				options.Directory = t.TempDir()

				made, err := cryptically.Encrypt(t.Context(), bytes.NewReader(content), "a", key.Public(), options)
				if err != nil {
					t.Fatal(err)
				}

				first := mailAll(t, options.Directory, made, edit)

				var out bytes.Buffer
				if _, err := cryptically.DecryptFile(t.Context(), first, key, cryptically.DecryptOptions{Output: &out}); err != nil || !bytes.Equal(out.Bytes(), content) {
					t.Errorf("got %d bytes, %v", out.Len(), err)
				}
			})
		}
	}
}

// mailAll changes every file, and returns the one to decrypt.
func mailAll(t *testing.T, directory string, made cryptically.Encrypted, edit func(string) string) string {
	t.Helper()

	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}

	for _, entry := range entries {
		path := filepath.Join(directory, entry.Name())

		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(path, []byte(edit(string(data))), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if made.Manifest != "" {
		return made.Manifest
	}

	return made.Files[0]
}

// TestEmailedDamage checks that only the layout of text can change.
func TestEmailedDamage(t *testing.T) {
	key := newKey(t)

	for change, edit := range map[string]func(string) string{
		"a letter":   func(text string) string { return text[:200] + string(text[200]^1) + text[201:] },
		"a sign":     func(text string) string { return text[:200] + "*" + text[200:] },
		"cut":        func(text string) string { return text[:len(text)-70] },
		"more":       func(text string) string { return strings.TrimRight(text, "=\n") + strings.Repeat("A", 400) },
		"long noise": func(text string) string { return text[:200] + strings.Repeat(" ", 3<<20) + text[200:] },
		"only noise": func(string) string { return strings.Repeat("> \n", 3000) },
	} {
		for _, random := range []bool{false, true} {
			options := cryptically.EncryptOptions{Directory: t.TempDir(), Text: true, PartSize: 5000, Random: random}

			made, err := cryptically.Encrypt(t.Context(), bytes.NewReader(make([]byte, 9000)), "a", key.Public(), options)
			if err != nil {
				t.Fatal(err)
			}

			first := made.Files[0]
			if made.Manifest != "" {
				first = made.Manifest
			}

			data, err := os.ReadFile(made.Files[1])
			if err != nil {
				t.Fatal(err)
			}

			if err := os.WriteFile(made.Files[1], []byte(edit(string(data))), 0o600); err != nil {
				t.Fatal(err)
			}

			var out bytes.Buffer
			if _, err := cryptically.DecryptFile(t.Context(), first, key, cryptically.DecryptOptions{Output: &out}); !errors.Is(err, cryptically.ErrDamaged) {
				t.Errorf("%s, random %t: got %v", change, random, err)
			}
		}
	}
}

// TestEmailedOldFile does the same to a file from gocrypt, which was always text.
func TestEmailedOldFile(t *testing.T) {
	data, err := os.ReadFile("testdata/legacy/sample.encoded")
	if err != nil {
		t.Fatal(err)
	}

	keyData, err := os.ReadFile("testdata/legacy/open_private.key")
	if err != nil {
		t.Fatal(err)
	}

	key, err := cryptically.ParsePrivateKey(keyData, nil)
	if err != nil {
		t.Fatal(err)
	}

	var want string

	// The first is without a change. A PEM block needs its lines, so not every change is possible.
	for _, change := range []string{"nothing", "Windows lines", "no last line end", "blank lines around", "spaces at the ends", "byte order mark"} {
		path := filepath.Join(t.TempDir(), "sample.encoded")
		if err := os.WriteFile(path, []byte(emailed[change](string(data))), 0o600); err != nil {
			t.Fatal(err)
		}

		var out bytes.Buffer
		if _, err := cryptically.DecryptFile(t.Context(), path, key, cryptically.DecryptOptions{Output: &out}); err != nil {
			t.Errorf("%s: %v", change, err)
		}

		if want == "" {
			want = out.String()
		}

		if out.String() != want || want == "" {
			t.Errorf("%s: got %q", change, out.String())
		}
	}
}

// TestTextAfterPadding joins two texts. Decoders can accept that, depending on where the first one ends.
func TestTextAfterPadding(t *testing.T) {
	key := newKey(t)
	directory := t.TempDir()

	made, err := cryptically.Encrypt(t.Context(), bytes.NewReader(make([]byte, 20000)), "a", key.Public(), cryptically.EncryptOptions{Directory: directory})
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(made.Files[0])
	if err != nil {
		t.Fatal(err)
	}

	encode := base64.StdEncoding.EncodeToString

	for _, end := range []int{766, 1534, 3070, 3071, 6142} {
		if err := os.WriteFile(made.Files[0], []byte(encode(data[:end])+encode(data[end:])), 0o600); err != nil {
			t.Fatal(err)
		}

		if _, err := cryptically.DecryptFile(t.Context(), made.Files[0], key, cryptically.DecryptOptions{Output: io.Discard}); !errors.Is(err, cryptically.ErrDamaged) {
			t.Errorf("%d: got %v", end, err)
		}
	}
}
