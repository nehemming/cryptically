package cryptically

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nehemming/cryptically/internal/atomicfile"
)

var errFault = errors.New("a fault for a test")

// countdown is a context that is canceled when it was looked at a number of times.
type countdown struct {
	context.Context

	left int
}

func (c *countdown) Err() error {
	if c.left == 0 {
		return errFault
	}

	c.left--

	return nil
}

func cancelAfter(t *testing.T, looks int) context.Context {
	t.Helper()

	return &countdown{context.WithoutCancel(t.Context()), looks}
}

// everyOutput is each way to write a file.
func everyOutput() map[string]EncryptOptions {
	return map[string]EncryptOptions{
		"plain":           {},
		"text":            {Text: true, Compress: true},
		"numbered":        {PartSize: 4096},
		"manifest":        {PartSize: 4096, Random: true},
		"manifest, text":  {PartSize: 4096, Random: true, Text: true},
		"random and text": {Random: true, Text: true},
	}
}

func names(t *testing.T, directory string) (names []string) {
	t.Helper()

	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}

	for _, entry := range entries {
		names = append(names, entry.Name())
	}

	return names
}

// TestCancelAnywhere cancels at every moment at which the code looks, until one is late enough.
func TestCancelAnywhere(t *testing.T) {
	key, signer := newReceiver(t, PostQuantum), newSigner(t)
	source := filepath.Join(t.TempDir(), "source")
	content := []byte(strings.Repeat("0123456789", 20000))
	write(t, source, content)

	for name, options := range everyOutput() {
		options.Signer = signer

		var made Encrypted

		for looks := 0; ; looks++ {
			options.Directory = t.TempDir()

			var err error
			if made, err = EncryptFile(cancelAfter(t, looks), source, key.Public(), options); err == nil {
				if looks == 0 {
					t.Errorf("%s: encrypting never looks", name)
				}

				break
			}

			if left := names(t, options.Directory); !errors.Is(err, errFault) || len(left) > 0 {
				t.Fatalf("%s, encrypt after %d: got %v, and it left %v", name, looks, err, left)
			}
		}

		path := made.Files[0]
		if made.Manifest != "" {
			path = made.Manifest
		}

		for looks := 0; ; looks++ {
			out := t.TempDir()

			_, err := DecryptFile(cancelAfter(t, looks), path, key, DecryptOptions{Directory: out})
			if err == nil {
				if got, failed := os.ReadFile(filepath.Join(out, "source")); failed != nil || !bytes.Equal(got, content) || looks == 0 {
					t.Errorf("%s: got %d bytes after %d looks, %v", name, len(got), looks, failed)
				}

				break
			}

			if left := names(t, out); !errors.Is(err, errFault) || len(left) > 0 {
				t.Fatalf("%s, decrypt after %d: got %v, and it left %v", name, looks, err, left)
			}
		}

		// Standard output, with a signature to check.
		for looks := 0; ; looks++ {
			var out bytes.Buffer

			_, err := DecryptFile(cancelAfter(t, looks), path, key, DecryptOptions{Output: &out, Signer: signer.Public()})
			if err == nil {
				if !bytes.Equal(out.Bytes(), content) {
					t.Errorf("%s: got %d bytes", name, out.Len())
				}

				break
			}

			if !errors.Is(err, errFault) {
				t.Fatalf("%s, check after %d: got %v", name, looks, err)
			}
		}
	}

	if _, err := DecryptFile(cancelAfter(t, 0), "testdata/legacy/sample.plain", nil, DecryptOptions{Output: io.Discard}); !errors.Is(err, errFault) {
		t.Errorf("old file: got %v", err)
	}
}

// failAfter is a writer that fails once it has some bytes.
type failAfter struct{ left int }

func (w *failAfter) Write(data []byte) (int, error) {
	if len(data) > w.left {
		return w.left, errFault
	}

	w.left -= len(data)

	return len(data), nil
}

// TestOutputFailsAnywhere stops the output after every chunk and in the middle of each.
func TestOutputFailsAnywhere(t *testing.T) {
	key, signer := newReceiver(t, PostQuantum), newSigner(t)
	content := bytes.Repeat([]byte("0123456789abcdef"), 3*chunkSize/16+1)

	for _, options := range []WriterOptions{{FileName: "f"}, {FileName: "f", Compress: true}, {FileName: "f", Signer: signer}} {
		size := len(sealSigned(t, key.Public(), content, options))

		for limit := 0; limit < size; limit += min(chunkSize/2, max(1, size/10)) {
			writer, err := NewWriter(&failAfter{limit}, key.Public(), options)
			if err == nil {
				_, err = writer.Write(content)
				err = errors.Join(err, writer.Close())
			}

			if !errors.Is(err, errFault) {
				t.Errorf("%+v, %d of %d bytes: got %v", options, limit, size, err)
			}
		}

		writer, err := NewWriter(&failAfter{size}, key.Public(), options)
		if err != nil {
			t.Fatal(err)
		}

		if _, err = writer.Write(content); err != nil || writer.Close() != nil {
			t.Errorf("enough room: got %v", err)
		}
	}
}

// TestPartsCannotBeWritten closes the file that a part goes to, so that it fails as on a full disk.
func TestPartsCannotBeWritten(t *testing.T) {
	key := newReceiver(t, PostQuantum)

	for name, options := range everyOutput() {
		options.Extension = DefaultExtension

		for _, before := range []int{1, 47, 48, 49, 100, 1000} {
			directory := t.TempDir()

			group, err := atomicfile.Open(directory, false)
			if err != nil {
				t.Fatal(err)
			}

			out := &partWriter{group: group, options: options, stem: "a"}
			if _, err = out.Write(make([]byte, before)); err != nil || out.file.Close() != nil {
				t.Fatal(err)
			}

			// More for this part, or the end of it.
			_, more := out.Write(make([]byte, 10000))
			end := out.finish()

			if !errors.Is(more, os.ErrClosed) || !errors.Is(end, os.ErrClosed) && out.file != nil {
				t.Errorf("%s after %d bytes: got %v, and %v at the end", name, before, more, end)
			}

			group.Close()

			if left := names(t, directory); len(left) > 0 {
				t.Errorf("%s after %d bytes: it left %v", name, before, left)
			}

			if _, err := writeManifest(group, key.Public(), options, manifest{}); !errors.Is(err, os.ErrClosed) {
				t.Errorf("%s: manifest: got %v", name, err)
			}
		}
	}
}

// TestSpoolFaults takes the temporary file away.
func TestSpoolFaults(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "none")
	t.Setenv("TMPDIR", missing)
	t.Setenv("TMP", missing)

	key, signer := newReceiver(t, PostQuantum), newSigner(t)
	path := filepath.Join(t.TempDir(), "a.encoded")
	write(t, path, sealSigned(t, key.Public(), []byte("x"), WriterOptions{FileName: "a", BoundName: "a", Signer: signer}))

	var out bytes.Buffer
	if _, err := DecryptFile(t.Context(), path, key, DecryptOptions{Output: &out, Signer: signer.Public()}); !errors.Is(err, os.ErrNotExist) || out.Len() > 0 {
		t.Errorf("no temporary directory: got %q, %v", out.String(), err)
	}

	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("TMP", os.Getenv("TMPDIR"))

	closed, err := newSpool(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	closed.close()

	if err = closed.copyTo(t.Context(), io.Discard); !errors.Is(err, os.ErrClosed) {
		t.Errorf("closed: got %v", err)
	}

	// Another program changes the temporary file.
	changed, err := newSpool(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	defer changed.close()

	if _, err := changed.Write(make([]byte, 2*chunkSize)); err != nil {
		t.Fatal(err)
	}

	if _, err := changed.file.WriteAt([]byte("changed"), 100); err != nil {
		t.Fatal(err)
	}

	if err := changed.copyTo(t.Context(), &out); !errors.Is(err, ErrDamaged) || out.Len() > 0 {
		t.Errorf("changed: got %d bytes, %v", out.Len(), err)
	}
}

// TestCraftedEnds has valid encryption around content that stops too early.
func TestCraftedEnds(t *testing.T) {
	key := newReceiver(t, PostQuantum)

	for name, plain := range map[string][]byte{
		"no description": {kindFile},
		"no name":        binary.BigEndian.AppendUint16([]byte{kindFile, compressionNone}, 100),
		"no checksum":    append(binary.BigEndian.AppendUint16([]byte{kindFile, compressionNone}, 1), "a too short"...),
	} {
		var out bytes.Buffer

		writer, err := NewWriter(&out, key.Public(), WriterOptions{FileName: "x"})
		if err != nil {
			t.Fatal(err)
		}

		writer.chunks.buffer = append(writer.chunks.buffer[:0], plain...)
		if err = writer.chunks.seal(true); err != nil {
			t.Fatal(err)
		}

		reader, err := NewReader(&out, key, ReaderOptions{})
		if err == nil {
			_, err = io.ReadAll(reader)
		}

		if !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: got %v", name, err)
		}
	}

	reader, err := NewReader(bytes.NewReader(sealSigned(t, key.Public(), []byte("x"), WriterOptions{FileName: "x"})), key, ReaderOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if count, err := reader.Read(nil); count != 0 || err != nil {
		t.Errorf("reading nothing: got %d, %v", count, err)
	}
}

type fakeKey struct {
	text string
	err  error
}

func (k fakeKey) MarshalPEM() ([]byte, error) { return []byte(k.text), k.err }

func TestInsideProtection(t *testing.T) {
	passphrase := []byte("a passphrase for tests")

	if _, err := protect(fakeKey{err: errFault}, passphrase); !errors.Is(err, errFault) {
		t.Errorf("got %v", err)
	}

	data, err := protect(fakeKey{text: "not a key"}, passphrase)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := ParsePrivateKey(data, passphrase); !errors.Is(err, ErrKeyFormat) {
		t.Errorf("got %v", err)
	}
}

func TestWrongEncapsulation(t *testing.T) {
	for _, kind := range []KeyType{PostQuantum, RSA} {
		key := newReceiver(t, kind)
		for _, size := range []int{0, 10, key.public.encapsulationSize()} {
			if secret, err := key.decapsulate(make([]byte, size), nil); !errors.Is(err, ErrKey) && kind == RSA || err == nil && size != pqEncapsulationSize {
				t.Errorf("%s, %d bytes: got %x, %v", kind, size, secret, err)
			}
		}
	}

	if label := formUnknown.label(); label != "" {
		t.Errorf("got %q", label)
	}
}

func TestPartIsNotAFile(t *testing.T) {
	key := newReceiver(t, PostQuantum)
	if _, err := NewReader(bytes.NewReader(newPreamble(formPart)), key, ReaderOptions{}); !errors.Is(err, ErrPart) {
		t.Errorf("got %v", err)
	}

	if _, err := Encrypt(t.Context(), strings.NewReader("x"), "a/b", key.Public(), EncryptOptions{Directory: t.TempDir()}); !errors.Is(err, ErrFileName) {
		t.Errorf("got %v", err)
	}

	// The manifest describes a file, and this is a directory.
	directory := t.TempDir()

	source := filepath.Join(directory, "a")
	write(t, source, []byte("x"))

	made, err := EncryptFile(t.Context(), source, key.Public(), EncryptOptions{Directory: directory, Random: true, PartSize: 4096})
	if err != nil {
		t.Fatal(err)
	}

	if err := errors.Join(os.Remove(made.Files[0]), os.Mkdir(made.Files[0], 0o700)); err != nil {
		t.Fatal(err)
	}

	if _, err := DecryptFile(t.Context(), made.Manifest, key, DecryptOptions{Output: io.Discard}); !errors.Is(err, ErrOptions) {
		t.Errorf("got %v", err)
	}
}
