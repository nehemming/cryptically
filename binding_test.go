package cryptically

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestManifestOfSignedFile has a manifest that somebody else made, for an ordinary signed file. Without
// a separate binding for parts, this gives the file another name, and the signature still looks right.
func TestManifestOfSignedFile(t *testing.T) {
	key, err := GenerateKey(PostQuantum)
	if err != nil {
		t.Fatal(err)
	}

	signer := newSigner(t)
	signed := sealSigned(t, key.Public(), []byte("pay 100"), WriterOptions{BoundName: "pay.txt", FileName: "pay.txt", Signer: signer})
	part := append(newPreamble(formPart), signed...)
	sum := sha256.Sum256(part)

	for version, want := range map[int]error{1: ErrFormat, 2: ErrKey} {
		list, err := json.Marshal(manifest{Version: version, BoundName: "pay.txt", Parts: []manifestPart{
			{Name: "part.encoded", Size: int64(len(part)), SHA256: hex.EncodeToString(sum[:])},
		}})
		if err != nil {
			t.Fatal(err)
		}

		var sealed bytes.Buffer

		writer, err := NewWriter(&sealed, key.Public(), WriterOptions{BoundName: "approved", FileName: "manifest", manifest: true})
		if err != nil {
			t.Fatal(err)
		}

		_, err = writer.Write(list)
		if err = errors.Join(err, writer.Close()); err != nil {
			t.Fatal(err)
		}

		dir := t.TempDir()
		write(t, filepath.Join(dir, "part.encoded"), part)
		write(t, filepath.Join(dir, "approved.encoded"), sealed.Bytes())

		for name, options := range map[string]DecryptOptions{"signer": {Signer: signer.Public()}, "known": {Known: []*VerifyingKey{signer.Public()}}, "neither": {}} {
			options.Directory = t.TempDir()
			if got, err := DecryptFile(t.Context(), filepath.Join(dir, "approved.encoded"), key, options); !errors.Is(err, want) {
				t.Errorf("version %d, %s: got %+v, %v", version, name, got, err)
			}
		}
	}
}

// TestOutputIsHeld has a signature that is wrong. The content must not reach the output first.
func TestOutputIsHeld(t *testing.T) {
	key, err := GenerateKey(PostQuantum)
	if err != nil {
		t.Fatal(err)
	}

	real, other := newSigner(t), newSigner(t)
	forged := &SigningKey{classic: other.classic, pq: other.pq, public: real.Public()}
	path := filepath.Join(t.TempDir(), "x.encoded")

	for _, test := range []struct {
		signer *SigningKey
		want   error
		text   string
	}{{forged, ErrSignature, ""}, {real, nil, "content"}} {
		if err := os.WriteFile(path, sealSigned(t, key.Public(), []byte("content"), WriterOptions{BoundName: "x", FileName: "x", Signer: test.signer}), 0o600); err != nil {
			t.Fatal(err)
		}

		for name, options := range map[string]DecryptOptions{"signer": {Signer: real.Public()}, "known": {Known: []*VerifyingKey{real.Public()}}} {
			var out bytes.Buffer

			options.Output = &out
			if _, err := DecryptFile(t.Context(), path, key, options); !errors.Is(err, test.want) || out.String() != test.text {
				t.Errorf("%s: got %q, %v", name, out.String(), err)
			}
		}
	}
}
