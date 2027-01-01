package cryptically_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/nehemming/cryptically"
)

func write(t *testing.T, path string, data []byte) string {
	t.Helper()

	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func list(t *testing.T, dir string) (names []string) {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	for _, entry := range entries {
		names = append(names, entry.Name())
	}

	return names
}

func TestFiles(t *testing.T) {
	content := make([]byte, 10000)
	_, _ = rand.Read(content)

	source := write(t, filepath.Join(t.TempDir(), "my notes.tar.gz"), content)

	for name, test := range map[string]struct {
		options cryptically.EncryptOptions
		files   int
		pattern string
	}{
		"plain":          {cryptically.EncryptOptions{}, 1, `^my notes\.tar\.gz\.encoded$`},
		"compressed":     {cryptically.EncryptOptions{Compress: true, Extension: "dat"}, 1, `^my notes\.tar\.gz\.dat$`},
		"random":         {cryptically.EncryptOptions{Random: true, Prefix: "H"}, 1, `^H[0-9a-f]{32}\.encoded$`},
		"text":           {cryptically.EncryptOptions{Text: true, Random: true}, 1, `^[0-9a-f]{32}\.encoded$`},
		"parts":          {cryptically.EncryptOptions{PartSize: 4096}, 3, `^my notes\.tar\.gz-00\d\.encoded$`},
		"text parts":     {cryptically.EncryptOptions{PartSize: 4096, Text: true}, 4, `^my notes\.tar\.gz-00\d\.encoded$`},
		"random parts":   {cryptically.EncryptOptions{PartSize: 4096, Random: true}, 3, `^[0-9a-f]{32}\.encoded$`},
		"random as text": {cryptically.EncryptOptions{PartSize: 4096, Random: true, Text: true, Prefix: "p-"}, 4, `^p-[0-9a-f]{32}\.encoded$`},
	} {
		for kind, key := range keys() {
			t.Run(name+"/"+kind.String(), func(t *testing.T) {
				dir, out := t.TempDir(), t.TempDir()
				test.options.Directory = dir

				made, err := cryptically.EncryptFile(t.Context(), source, key.Public(), test.options)
				if err != nil {
					t.Fatal(err)
				}

				all := made.Files
				first := made.Files[0]

				if hasManifest := test.options.Random && test.options.PartSize != 0; hasManifest != (made.Manifest != "") {
					t.Fatalf("got manifest %q", made.Manifest)
				} else if hasManifest {
					all, first = append(slices.Clone(all), made.Manifest), made.Manifest
				}

				if len(made.Files) != test.files || len(list(t, dir)) != len(all) {
					t.Errorf("made %v, and there are %v", made.Files, list(t, dir))
				}

				for _, path := range all {
					info, failed := os.Stat(path)
					if failed != nil {
						t.Fatal(failed)
					}

					if !regexp.MustCompile(test.pattern).MatchString(info.Name()) {
						t.Errorf("got name %s", info.Name())
					}

					if test.options.PartSize != 0 && info.Size() > test.options.PartSize {
						t.Errorf("%s has %d bytes", info.Name(), info.Size())
					}

					if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
						t.Errorf("%s has mode %s", info.Name(), info.Mode())
					}

					if data, _ := os.ReadFile(path); test.options.Text && !regexp.MustCompile(`^([A-Za-z0-9+/=]{1,64}\n)+$`).Match(data) {
						t.Errorf("%s is not text", info.Name())
					}
				}

				got, err := cryptically.DecryptFile(t.Context(), first, key, cryptically.DecryptOptions{Directory: out})
				if err != nil {
					t.Fatal(err)
				}

				if data, err := os.ReadFile(got.Path); err != nil || !bytes.Equal(data, content) || got.SHA256 != made.SHA256 || got.FileName != "my notes.tar.gz" {
					t.Errorf("got %+v, %v", got, err)
				}

				slices.Sort(all)
				slices.Sort(got.Files)

				if !slices.Equal(got.Files, all) {
					t.Errorf("read %v, want %v", got.Files, all)
				}

				// It does not replace a file until told to.
				if _, err := cryptically.DecryptFile(t.Context(), first, key, cryptically.DecryptOptions{Directory: out}); err == nil {
					t.Error("it replaced a file")
				}

				if _, err := cryptically.DecryptFile(t.Context(), first, key, cryptically.DecryptOptions{Directory: out, Overwrite: true}); err != nil {
					t.Error(err)
				}

				if left := list(t, out); len(left) != 1 {
					t.Errorf("left %v", left)
				}
			})
		}
	}
}

func TestRenamed(t *testing.T) {
	key, dir := keys()[cryptically.PostQuantum], t.TempDir()
	source := write(t, filepath.Join(dir, "a.txt"), []byte("content"))

	made, err := cryptically.EncryptFile(t.Context(), source, key.Public(), cryptically.EncryptOptions{Directory: dir, Random: true})
	if err != nil {
		t.Fatal(err)
	}

	renamed := filepath.Join(dir, "holiday.jpg")
	if err := os.Rename(made.Files[0], renamed); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if _, err := cryptically.DecryptFile(t.Context(), renamed, key, cryptically.DecryptOptions{Output: &out}); !errors.Is(err, cryptically.ErrKey) || out.Len() > 0 {
		t.Errorf("got %q, %v", out.String(), err)
	}

	name := strings.TrimSuffix(filepath.Base(made.Files[0]), ".encoded")
	if _, err := cryptically.DecryptFile(t.Context(), renamed, key, cryptically.DecryptOptions{Output: &out, BoundName: name}); err != nil || out.String() != "content" {
		t.Errorf("got %q, %v", out.String(), err)
	}
}

func TestDamagedParts(t *testing.T) {
	content := make([]byte, 10000)
	_, _ = rand.Read(content)

	key := keys()[cryptically.PostQuantum]

	change := func(path string) error {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}

		data[len(data)/2] ^= 1

		return os.WriteFile(path, data, 0o600)
	}

	swap := func(a, b string) error {
		return errors.Join(os.Rename(a, a+"x"), os.Rename(b, a), os.Rename(a+"x", b))
	}

	for name, test := range map[string]struct {
		damage             func(files []string) error
		random, sequential error
	}{
		"changed":      {func(files []string) error { return change(files[1]) }, cryptically.ErrDamaged, cryptically.ErrDamaged},
		"swapped":      {func(files []string) error { return swap(files[1], files[2]) }, cryptically.ErrDamaged, cryptically.ErrDamaged},
		"first is out": {func(files []string) error { return os.Remove(files[0]) }, cryptically.ErrMissingPart, cryptically.ErrMissingPart},
		"last is out":  {func(files []string) error { return os.Remove(files[3]) }, cryptically.ErrMissingPart, cryptically.ErrDamaged},
		"one is empty": {func(files []string) error { return os.WriteFile(files[2], nil, 0o600) }, cryptically.ErrDamaged, cryptically.ErrDamaged},
	} {
		for _, random := range []bool{true, false} {
			dir, out := t.TempDir(), t.TempDir()

			made, err := cryptically.Encrypt(t.Context(), bytes.NewReader(content), "a", key.Public(),
				cryptically.EncryptOptions{Directory: dir, PartSize: 3000, Random: random})
			if err != nil || len(made.Files) != 4 {
				t.Fatal(made, err)
			}

			start, want := made.Manifest, test.random
			if !random {
				start, want = made.Files[1], test.sequential
			}

			if err := test.damage(made.Files); err != nil {
				t.Fatal(err)
			}

			if _, err := cryptically.DecryptFile(t.Context(), start, key, cryptically.DecryptOptions{Directory: out}); !errors.Is(err, want) {
				t.Errorf("%s, random %t: got %v", name, random, err)
			}

			if left := list(t, out); len(left) != 0 {
				t.Errorf("%s: left %v", name, left)
			}
		}
	}
}

// TestPartsNeedManifest checks that the parts in the right order are still not enough.
func TestPartsNeedManifest(t *testing.T) {
	key, dir := keys()[cryptically.PostQuantum], t.TempDir()

	made, err := cryptically.Encrypt(t.Context(), bytes.NewReader(make([]byte, 5000)), "a", key.Public(),
		cryptically.EncryptOptions{Directory: dir, PartSize: 3000, Random: true})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := cryptically.DecryptFile(t.Context(), made.Files[0], key, cryptically.DecryptOptions{Directory: dir}); !errors.Is(err, cryptically.ErrPart) {
		t.Errorf("got %v", err)
	}

	for i, path := range made.Files {
		if err := os.Rename(path, filepath.Join(dir, fmt.Sprintf("a-%03d.encoded", i+1))); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := cryptically.DecryptFile(t.Context(), filepath.Join(dir, "a-001.encoded"), key, cryptically.DecryptOptions{Directory: dir}); !errors.Is(err, cryptically.ErrKey) {
		t.Errorf("in order: got %v", err)
	}
}

// TestReplacesNothingInUse is for a sender who names a file after the private key of the receiver.
func TestReplacesNothingInUse(t *testing.T) {
	key, dir := keys()[cryptically.PostQuantum], t.TempDir()
	keyFile := write(t, filepath.Join(dir, "me_private.pem"), []byte("the key"))

	for _, name := range []string{"me_private.pem", "in.encoded"} {
		sealed := write(t, filepath.Join(dir, "in.encoded"), seal(t, key.Public(), []byte("x"), cryptically.WriterOptions{BoundName: "in", FileName: name}))
		options := cryptically.DecryptOptions{Directory: dir, Overwrite: true, Keep: []string{keyFile}}

		if _, err := cryptically.DecryptFile(t.Context(), sealed, key, options); !errors.Is(err, cryptically.ErrInUse) {
			t.Errorf("%s: got %v", name, err)
		}

		options.FileName = ".other"
		if got, err := cryptically.DecryptFile(t.Context(), sealed, key, options); err != nil || filepath.Base(got.Path) != ".other" {
			t.Errorf("%s with another name: got %+v, %v", name, got, err)
		}
	}

	if got, _ := os.ReadFile(keyFile); string(got) != "the key" {
		t.Errorf("the key is now %q", got)
	}
}

func TestOlderParts(t *testing.T) {
	key, dir := keys()[cryptically.PostQuantum], t.TempDir()
	options := cryptically.EncryptOptions{Directory: dir, PartSize: 2048, Overwrite: true}

	if _, err := cryptically.Encrypt(t.Context(), bytes.NewReader(make([]byte, 9000)), "a", key.Public(), options); err != nil {
		t.Fatal(err)
	}

	if _, err := cryptically.Encrypt(t.Context(), strings.NewReader("short"), "a", key.Public(), options); !errors.Is(err, cryptically.ErrOlderPart) {
		t.Errorf("got %v", err)
	}

	// The older file still works.
	if _, err := cryptically.DecryptFile(t.Context(), filepath.Join(dir, "a-001.encoded"), key, cryptically.DecryptOptions{Output: io.Discard}); err != nil {
		t.Error(err)
	}
}

func TestOldFiles(t *testing.T) {
	const want = "A sample made by gocrypt 1.0.\n"

	pq := keys()[cryptically.PostQuantum]
	openKey, safeKey := oldKey(t, "open", ""), oldKey(t, "safe", "safe")

	random, err := filepath.Glob("testdata/legacy/H*.encoded")
	if err != nil || len(random) != 1 {
		t.Fatal(random, err)
	}

	for name, test := range map[string]struct {
		path  string
		key   *cryptically.PrivateKey
		bound string
		want  error
	}{
		"named":               {"testdata/legacy/sample.encoded", openKey, "", nil},
		"random":              {random[0], safeKey, "", nil},
		"not encrypted":       {"testdata/legacy/sample.plain", nil, "", nil},
		"wrong key":           {random[0], openKey, "", cryptically.ErrKey},
		"wrong name":          {random[0], safeKey, "sample", cryptically.ErrKey},
		"no key":              {random[0], nil, "", cryptically.ErrKey},
		"new key":             {random[0], pq, "", cryptically.ErrKey},
		"unexpectedly public": {"testdata/legacy/sample.plain", safeKey, "", cryptically.ErrFormat},
	} {
		var out bytes.Buffer

		got, err := cryptically.DecryptFile(t.Context(), test.path, test.key, cryptically.DecryptOptions{Output: &out, BoundName: test.bound})
		if !errors.Is(err, test.want) || test.want != nil && out.Len() > 0 {
			t.Errorf("%s: got %v", name, err)
		}

		if test.want == nil && (out.String() != want || got.FileName != "sample.txt" || !got.Old || got.Unencrypted != (test.key == nil)) {
			t.Errorf("%s: got %q, %+v", name, out.String(), got)
		}
	}
}

func TestDamagedOldFiles(t *testing.T) {
	data, err := os.ReadFile("testdata/legacy/sample.encoded")
	if err != nil {
		t.Fatal(err)
	}

	text := string(data)
	body := strings.Index(text, "-----BEGIN BODY")
	name := strings.Index(text, "-----BEGIN FILE")

	changed := []byte(text)
	changed[body+25] ^= 1

	for name, content := range map[string]string{
		"no body":  text[:body],
		"no name":  text[:name] + text[body:],
		"two":      text + text[body:],
		"changed":  string(changed),
		"bad name": text[:name] + "-----BEGIN FILE-----\neHg=\n-----END FILE-----\n" + text[body:],
	} {
		path := write(t, filepath.Join(t.TempDir(), "sample.encoded"), []byte(content))
		if _, err := cryptically.DecryptFile(t.Context(), path, oldKey(t, "open", ""), cryptically.DecryptOptions{Output: io.Discard}); !errors.Is(err, cryptically.ErrDamaged) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestNotEncrypted(t *testing.T) {
	key, dir := keys()[cryptically.PostQuantum], t.TempDir()

	for name, content := range map[string]string{"empty": "", "short": "x", "text": strings.Repeat("hello ", 100), "base64": strings.Repeat("aGVs", 100)} {
		path := write(t, filepath.Join(dir, name), []byte(content))
		if _, err := cryptically.DecryptFile(t.Context(), path, key, cryptically.DecryptOptions{Directory: dir}); !errors.Is(err, cryptically.ErrFormat) {
			t.Errorf("%s: got %v", name, err)
		}
	}

	if _, err := cryptically.DecryptFile(t.Context(), dir, key, cryptically.DecryptOptions{}); !errors.Is(err, cryptically.ErrOptions) {
		t.Errorf("directory: got %v", err)
	}

	if _, err := cryptically.DecryptFile(t.Context(), filepath.Join(dir, "none"), key, cryptically.DecryptOptions{}); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing: got %v", err)
	}
}

func TestDamagedText(t *testing.T) {
	key, dir := keys()[cryptically.PostQuantum], t.TempDir()

	made, err := cryptically.Encrypt(t.Context(), strings.NewReader("content"), "a", key.Public(), cryptically.EncryptOptions{Directory: dir, Text: true})
	if err != nil {
		t.Fatal(err)
	}

	if _, err = cryptically.DecryptFile(t.Context(), made.Files[0], nil, cryptically.DecryptOptions{}); !errors.Is(err, cryptically.ErrKey) {
		t.Errorf("no key: got %v", err)
	}

	data, err := os.ReadFile(made.Files[0])
	if err != nil {
		t.Fatal(err)
	}

	// Mail programs change line breaks.
	write(t, made.Files[0], bytes.ReplaceAll(data, []byte("\n"), []byte("\r\n")))

	if _, err := cryptically.DecryptFile(t.Context(), made.Files[0], key, cryptically.DecryptOptions{Output: io.Discard}); err != nil {
		t.Error(err)
	}

	write(t, made.Files[0], append(data[:len(data)-10], "!!!!"...))

	if _, err := cryptically.DecryptFile(t.Context(), made.Files[0], key, cryptically.DecryptOptions{Output: io.Discard}); !errors.Is(err, cryptically.ErrDamaged) {
		t.Errorf("got %v", err)
	}
}

func TestCancel(t *testing.T) {
	key, dir := keys()[cryptically.PostQuantum], t.TempDir()
	cause := errors.New("the user pressed Ctrl-C")
	ctx, cancel := context.WithCancelCause(t.Context())

	// This cancels after some parts have been written.
	from := io.MultiReader(bytes.NewReader(make([]byte, 200<<10)), readerFunc(func(data []byte) (int, error) {
		cancel(cause)

		return len(data), nil
	}))

	if _, err := cryptically.Encrypt(ctx, from, "a", key.Public(), cryptically.EncryptOptions{Directory: dir, PartSize: 50 << 10}); !errors.Is(err, cause) {
		t.Errorf("encrypt: got %v", err)
	}

	if left := list(t, dir); len(left) != 0 {
		t.Errorf("left %v", left)
	}

	made, err := cryptically.Encrypt(t.Context(), strings.NewReader("x"), "a", key.Public(), cryptically.EncryptOptions{Directory: dir})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := cryptically.DecryptFile(ctx, made.Files[0], key, cryptically.DecryptOptions{Directory: dir}); !errors.Is(err, cause) || len(list(t, dir)) != 1 {
		t.Errorf("decrypt: got %v, %v", err, list(t, dir))
	}
}

type readerFunc func(data []byte) (int, error)

func (f readerFunc) Read(data []byte) (int, error) { return f(data) }

func TestEncryptOptions(t *testing.T) {
	key, dir := keys()[cryptically.PostQuantum], t.TempDir()

	for name, test := range map[string]struct {
		options cryptically.EncryptOptions
		want    error
	}{
		"small parts":      {cryptically.EncryptOptions{PartSize: 10}, cryptically.ErrOptions},
		"negative parts":   {cryptically.EncryptOptions{PartSize: -1}, cryptically.ErrOptions},
		"prefix alone":     {cryptically.EncryptOptions{Prefix: "a"}, cryptically.ErrOptions},
		"prefix with path": {cryptically.EncryptOptions{Prefix: "../a", Random: true}, cryptically.ErrFileName},
		"two extensions":   {cryptically.EncryptOptions{Extension: ".a.b"}, cryptically.ErrOptions},
		"path extension":   {cryptically.EncryptOptions{Extension: "/a"}, cryptically.ErrOptions},
		"dot":              {cryptically.EncryptOptions{Extension: "."}, cryptically.ErrOptions},
		"no directory":     {cryptically.EncryptOptions{Directory: filepath.Join(dir, "none")}, os.ErrNotExist},
	} {
		if _, err := cryptically.Encrypt(t.Context(), strings.NewReader("x"), "a", key.Public(), test.options); !errors.Is(err, test.want) {
			t.Errorf("%s: got %v", name, err)
		}
	}

	if left := list(t, dir); len(left) != 0 {
		t.Errorf("left %d files", len(left))
	}

	if _, err := cryptically.EncryptFile(t.Context(), dir, key.Public(), cryptically.EncryptOptions{}); !errors.Is(err, cryptically.ErrOptions) {
		t.Errorf("directory: got %v", err)
	}
}
