package cryptically_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/nehemming/cryptically"
)

func seal(t testing.TB, key *cryptically.PublicKey, content []byte, options cryptically.WriterOptions) []byte {
	t.Helper()

	var sealed bytes.Buffer

	writer, err := cryptically.NewWriter(&sealed, key, options)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := writer.Write(content); err != nil {
		t.Fatal(err)
	}

	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	return sealed.Bytes()
}

func open(sealed []byte, key *cryptically.PrivateKey, options cryptically.ReaderOptions) ([]byte, error) {
	reader, err := cryptically.NewReader(bytes.NewReader(sealed), key, options)
	if err != nil {
		return nil, err
	}

	return io.ReadAll(reader)
}

func TestRoundTrip(t *testing.T) {
	const chunk = 64 << 10

	random := make([]byte, 3*chunk)
	_, _ = rand.Read(random)

	for kind, key := range keys() {
		for _, size := range []int{0, 1, 31, 32, 33, chunk - 37, chunk - 36, chunk - 35, chunk - 5, chunk - 4, chunk - 3, chunk, 2 * chunk, 3 * chunk} {
			for _, compress := range []bool{false, true} {
				sealed := seal(t, key.Public(), random[:size], cryptically.WriterOptions{BoundName: "n", FileName: "f", Compress: compress})

				reader, err := cryptically.NewReader(iotest.HalfReader(bytes.NewReader(sealed)), key, cryptically.ReaderOptions{BoundName: "n"})
				if err != nil {
					t.Fatal(err)
				}

				got, err := io.ReadAll(iotest.OneByteReader(reader))
				if err != nil || !bytes.Equal(got, random[:size]) || reader.FileName() != "f" {
					t.Errorf("%s, %d bytes, compress %t: got %d bytes, %v", kind, size, compress, len(got), err)
				}

				if sum := sha256.Sum256(random[:size]); reader.SHA256() != hex.EncodeToString(sum[:]) {
					t.Errorf("%s, %d bytes: wrong checksum", kind, size)
				}

				// The end is reported again.
				if _, err := reader.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Errorf("after the end: got %v", err)
				}
			}
		}
	}
}

func TestWrongKeyOrName(t *testing.T) {
	for kind, key := range keys() {
		sealed := seal(t, key.Public(), []byte("content"), cryptically.WriterOptions{BoundName: "name", FileName: "f"})

		for _, name := range []string{"", "Name", "name ", "name\x00"} {
			if _, err := open(sealed, key, cryptically.ReaderOptions{BoundName: name}); !errors.Is(err, cryptically.ErrKey) {
				t.Errorf("%s, name %q: got %v", kind, name, err)
			}
		}

		for _, other := range []*cryptically.PrivateKey{newKey(t), oldKey(t, "open", "")} {
			if _, err := open(sealed, other, cryptically.ReaderOptions{BoundName: "name"}); !errors.Is(err, cryptically.ErrKey) {
				t.Errorf("%s, other key: got %v", kind, err)
			}
		}
	}
}

// TestEveryChangeIsNoticed changes and cuts an encrypted file in every place.
func TestEveryChangeIsNoticed(t *testing.T) {
	key := keys()[cryptically.PostQuantum]

	signer, err := cryptically.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}

	for _, options := range []cryptically.WriterOptions{
		{FileName: "f"}, {FileName: "f", Compress: true}, {FileName: "f", Signer: signer},
	} {
		sealed := seal(t, key.Public(), []byte("content"), options)

		for at := range sealed {
			changed := bytes.Clone(sealed)
			changed[at] ^= 1

			if _, err := open(changed, key, cryptically.ReaderOptions{}); err == nil {
				t.Fatalf("a change of byte %d was not noticed", at)
			}

			if _, err := open(sealed[:at], key, cryptically.ReaderOptions{}); err == nil {
				t.Fatalf("a cut after %d bytes was not noticed", at)
			}
		}

		if _, err := open(append(bytes.Clone(sealed), 0), key, cryptically.ReaderOptions{}); !errors.Is(err, cryptically.ErrDamaged) {
			t.Errorf("one byte more: got %v", err)
		}
	}
}

func TestChunksCannotMove(t *testing.T) {
	const (
		chunk  = 64<<10 + 16
		header = 32 + 1120 + 32
	)

	key := keys()[cryptically.PostQuantum]
	sealed := seal(t, key.Public(), make([]byte, 200<<10), cryptically.WriterOptions{FileName: "f"})
	start, first, second, rest := sealed[:header], sealed[header:header+chunk], sealed[header+chunk:header+2*chunk], sealed[header+2*chunk:]

	for name, parts := range map[string][][]byte{
		"swapped":        {start, second, first, rest},
		"repeated":       {start, first, first, second, rest},
		"left out":       {start, first, rest},
		"cut at a chunk": {start, first, second},
		"no chunks":      {start},
		"two ends":       {sealed, rest[chunk:]},
	} {
		if _, err := open(bytes.Join(parts, nil), key, cryptically.ReaderOptions{}); !errors.Is(err, cryptically.ErrDamaged) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

// TestChunksOfOtherFile puts a chunk from another file in the same place. The key, the name and the
// content of the files are the same.
func TestChunksOfOtherFile(t *testing.T) {
	const chunk = 64<<10 + 16

	key := keys()[cryptically.PostQuantum]
	options := cryptically.WriterOptions{FileName: "f"}
	first, second := seal(t, key.Public(), make([]byte, 200<<10), options), seal(t, key.Public(), make([]byte, 200<<10), options)

	for number := range 4 {
		from := 32 + 1120 + 32 + number*chunk
		to := min(from+chunk, len(first))
		mixed := slices.Concat(first[:from], second[from:to], first[to:])

		if _, err := open(mixed, key, cryptically.ReaderOptions{}); !errors.Is(err, cryptically.ErrDamaged) {
			t.Errorf("chunk %d: got %v", number, err)
		}
	}
}

// TestFilesLookDifferent encrypts the same content twice, with the same key and name.
func TestFilesLookDifferent(t *testing.T) {
	options := cryptically.WriterOptions{BoundName: "n", FileName: "secret.txt"}

	for kind, key := range keys() {
		for _, content := range [][]byte{nil, []byte("content"), make([]byte, 200<<10)} {
			first, second := seal(t, key.Public(), content, options), seal(t, key.Public(), content, options)

			same := 0

			for i := range first {
				if first[i] == second[i] {
					same++
				}
			}

			// By chance, one byte in 256 is the same.
			if same > len(first)/32 {
				t.Errorf("%s, %d bytes: %d of %d are the same", kind, len(content), same, len(first))
			}

			if bytes.Contains(first, []byte("secret")) || bytes.Contains(bytes.ToLower(first), []byte("cryptically")) {
				t.Errorf("%s, %d bytes: the file has readable text in it", kind, len(content))
			}
		}
	}
}

func TestExpansionLimit(t *testing.T) {
	key := keys()[cryptically.PostQuantum]
	sealed := seal(t, key.Public(), make([]byte, 10<<20), cryptically.WriterOptions{FileName: "f", Compress: true})

	if got, err := open(sealed, key, cryptically.ReaderOptions{MaxExpanded: 1 << 20}); !errors.Is(err, cryptically.ErrTooLarge) || len(got) > 1<<20 {
		t.Errorf("got %d bytes, %v", len(got), err)
	}

	if got, err := open(sealed, key, cryptically.ReaderOptions{MaxExpanded: 10 << 20}); err != nil || len(got) != 10<<20 {
		t.Errorf("exactly the limit: got %d bytes, %v", len(got), err)
	}
}

func TestStreamErrors(t *testing.T) {
	key := keys()[cryptically.PostQuantum]
	failure := errors.New("no disk")

	if _, err := cryptically.NewWriter(failingWriter{failure}, key.Public(), cryptically.WriterOptions{FileName: "f"}); !errors.Is(err, failure) {
		t.Errorf("header: got %v", err)
	}

	for _, compress := range []bool{false, true} {
		var out bytes.Buffer

		limited := &limitedWriter{to: &out, left: 2000, err: failure}

		writer, err := cryptically.NewWriter(limited, key.Public(), cryptically.WriterOptions{FileName: "f", Compress: compress})
		if err != nil {
			t.Fatal(err)
		}

		random := make([]byte, 300<<10)
		_, _ = rand.Read(random)

		_, err = writer.Write(random)
		if err = errors.Join(err, writer.Close()); !errors.Is(err, failure) {
			t.Errorf("content: got %v", err)
		}

		if _, err := writer.Write(random); err == nil {
			t.Error("a write after a failure worked")
		}
	}

	sealed := seal(t, key.Public(), make([]byte, 100<<10), cryptically.WriterOptions{FileName: "f"})
	reader, err := cryptically.NewReader(io.MultiReader(bytes.NewReader(sealed[:80<<10]), iotest.ErrReader(failure)), key, cryptically.ReaderOptions{})

	if err == nil {
		_, err = io.ReadAll(reader)
	}

	if !errors.Is(err, failure) {
		t.Errorf("read: got %v", err)
	}

	if _, err := cryptically.NewReader(iotest.ErrReader(failure), key, cryptically.ReaderOptions{}); !errors.Is(err, failure) {
		t.Errorf("read header: got %v", err)
	}
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

type limitedWriter struct {
	to   io.Writer
	left int
	err  error
}

func (w *limitedWriter) Write(data []byte) (int, error) {
	if w.left -= len(data); w.left < 0 {
		return 0, w.err
	}

	return w.to.Write(data)
}

func TestUnsafeFileNames(t *testing.T) {
	key := keys()[cryptically.PostQuantum]

	for _, name := range []string{
		"", ".", "..", "../x", "a/b", `a\b`, "/etc/passwd", "a\x00b", "a\nb", "\x1b[2J", "a\u202etxt.exe", "a\xff", strings.Repeat("a", 256),
	} {
		if _, err := cryptically.NewWriter(io.Discard, key.Public(), cryptically.WriterOptions{FileName: name}); !errors.Is(err, cryptically.ErrFileName) {
			t.Errorf("%q: got %v", name, err)
		}
	}
}

func FuzzReader(f *testing.F) {
	key := keys()[cryptically.PostQuantum]
	f.Add(seal(f, key.Public(), []byte("content"), cryptically.WriterOptions{FileName: "f"}))
	f.Add([]byte("nothing"))

	valid := map[string]bool{}
	for _, compress := range []bool{false, true} {
		sealed := seal(f, key.Public(), []byte("content"), cryptically.WriterOptions{FileName: "f", Compress: compress})
		valid[string(sealed)] = true
		f.Add(sealed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := open(data, key, cryptically.ReaderOptions{MaxExpanded: 1 << 20})
		if err == nil && string(got) != "content" {
			t.Errorf("got %q from a file that nobody made", got)
		}
	})
}

func FuzzKeys(f *testing.F) {
	for _, key := range keys() {
		public, _ := key.Public().MarshalText()
		private, _ := key.MarshalPEM()

		f.Add(public)
		f.Add(private)
	}

	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = cryptically.ParsePublicKey(data)
		_, _ = cryptically.ParsePrivateKey(data, nil)
	})
}
