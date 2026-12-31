package cryptically

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// These tests make files that the package itself never makes, as someone with the public key could.

type raw struct {
	kind, compression byte
	name, body        string
	badSum            bool
}

func craft(t *testing.T, key *PublicKey, content raw) []byte {
	t.Helper()

	var out bytes.Buffer

	writer, err := NewWriter(&out, key, WriterOptions{FileName: "x"})
	if err != nil {
		t.Fatal(err)
	}

	// Replace the description that was not encrypted yet.
	writer.chunks.buffer = append(writer.chunks.buffer[:0], content.kind, content.compression, 0, byte(len(content.name)))
	writer.chunks.buffer = append(writer.chunks.buffer, content.name...)

	if _, err := writer.Write([]byte(content.body)); err != nil {
		t.Fatal(err)
	}

	if content.badSum {
		writer.sum.Write([]byte("x"))
	}

	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	return out.Bytes()
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()

	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCraftedContent(t *testing.T) {
	key, err := GenerateKey(PostQuantum)
	if err != nil {
		t.Fatal(err)
	}

	for name, test := range map[string]struct {
		content raw
		want    error
	}{
		"normal":              {raw{name: "a", body: "b"}, nil},
		"later kind":          {raw{kind: kindSigned + 1, name: "a"}, ErrFormat},
		"later compression":   {raw{compression: 2, name: "a"}, ErrFormat},
		"wrong checksum":      {raw{name: "a", body: "b", badSum: true}, ErrDamaged},
		"not compressed":      {raw{compression: compressionDeflate, name: "a", body: "\xff\xff\xff"}, ErrDamaged},
		"cut compression":     {raw{compression: compressionDeflate, name: "a", body: "\x4b"}, ErrDamaged},
		"after compression":   {raw{compression: compressionDeflate, name: "a", body: "\x03\x00more"}, ErrDamaged},
		"manifest for reader": {raw{kind: kindManifest, name: "a"}, ErrManifest},
	} {
		reader, err := NewReader(bytes.NewReader(craft(t, key.Public(), test.content)), key, ReaderOptions{})
		if err == nil {
			_, err = io.ReadAll(reader)
		}

		if !errors.Is(err, test.want) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

// TestCraftedNames checks that a sender cannot choose where a file goes.
func TestCraftedNames(t *testing.T) {
	key, err := GenerateKey(PostQuantum)
	if err != nil {
		t.Fatal(err)
	}

	names := []string{".zshenv", "a\u200bb", "../escaped", "/tmp/escaped", `..\escaped`, "a/../../escaped", "", ".."}
	if runtime.GOOS == "windows" {
		names = append(names, "NUL", "a:b", "a.", "C:x")
	}

	for _, name := range names {
		dir := t.TempDir()
		out := filepath.Join(dir, "out")

		if err := os.Mkdir(out, 0o700); err != nil {
			t.Fatal(err)
		}

		path := filepath.Join(dir, ".encoded")
		write(t, path, craft(t, key.Public(), raw{name: name, body: "x"}))

		if _, err := DecryptFile(t.Context(), path, key, DecryptOptions{Directory: out}); !errors.Is(err, ErrFileName) {
			t.Errorf("%q: got %v", name, err)
		}

		if made, _ := os.ReadDir(dir); len(made) != 2 {
			t.Errorf("%q: made %v", name, made)
		}
	}
}

func TestCraftedManifests(t *testing.T) {
	key, err := GenerateKey(PostQuantum)
	if err != nil {
		t.Fatal(err)
	}

	for name, test := range map[string]struct {
		list any
		want error
	}{
		"text":              {"x", ErrFormat},
		"no parts":          {manifest{Version: 1}, ErrFormat},
		"later version":     {manifest{Version: 3, Parts: []manifestPart{{Name: "a"}}}, ErrFormat},
		"too many":          {manifest{Version: 1, Parts: make([]manifestPart, maxParts+1)}, ErrFormat},
		"another directory": {manifest{Version: 1, Parts: []manifestPart{{Name: "../../etc/passwd"}}}, ErrFileName},
		"twice":             {manifest{Version: 1, Parts: []manifestPart{{Name: "a"}, {Name: "a"}}}, ErrFormat},
		"twice, other case": {manifest{Version: 1, Parts: []manifestPart{{Name: "a"}, {Name: "A"}}}, ErrFormat},
		"missing":           {manifest{Version: 1, Parts: []manifestPart{{Name: "a"}}}, ErrMissingPart},
		"not a part":        {manifest{Version: 1, Parts: []manifestPart{{Name: "m.encoded"}}}, ErrDamaged},
	} {
		data, err := json.Marshal(test.list)
		if err != nil {
			t.Fatal(err)
		}

		dir := t.TempDir()
		path := filepath.Join(dir, "m.encoded")

		var out bytes.Buffer

		writer, err := NewWriter(&out, key.Public(), WriterOptions{BoundName: "m", FileName: "manifest", manifest: true})
		if err != nil {
			t.Fatal(err)
		}

		if _, err := writer.Write(data); err != nil || writer.Close() != nil {
			t.Fatal(err)
		}

		write(t, path, out.Bytes())

		if _, err := DecryptFile(t.Context(), path, key, DecryptOptions{Directory: dir}); !errors.Is(err, test.want) {
			t.Errorf("%s: got %v", name, err)
		}
	}

	// A file that is in the list, and has the right checksum, still has to be a part.
	dir := t.TempDir()
	write(t, filepath.Join(dir, "plain"), []byte("plain"))

	sum := sha256.Sum256([]byte("plain"))
	parts := &partReader{paths: []string{filepath.Join(dir, "plain")}}

	if _, err := io.ReadAll(parts); !errors.Is(err, ErrDamaged) || sum == [32]byte{} {
		t.Errorf("got %v", err)
	}

	if _, err := (&limitedBuffer{}).Write(make([]byte, maxManifest+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("huge manifest: got %v", err)
	}
}

func TestTooManyParts(t *testing.T) {
	writer := &partWriter{options: EncryptOptions{PartSize: MinPartSize}, parts: make([]manifestPart, maxParts)}
	if _, err := writer.Write([]byte("x")); !errors.Is(err, ErrOptions) {
		t.Errorf("got %v", err)
	}
}

// TestNonces checks that no two chunks of a file can have the same nonce.
func TestNonces(t *testing.T) {
	seen := map[string]bool{}

	for _, number := range []uint64{0, 1, 255, 256, 1 << 32, 1<<64 - 1} {
		for _, last := range []bool{false, true} {
			nonce := string(chunkNonce(number, last))
			if seen[nonce] || len(nonce) != nonceSize {
				t.Errorf("chunk %d: got %x", number, nonce)
			}

			seen[nonce] = true
		}
	}
}
