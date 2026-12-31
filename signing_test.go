package cryptically

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func newSigner(t *testing.T) *SigningKey {
	t.Helper()

	key, err := GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func newReceiver(t *testing.T, kind KeyType) *PrivateKey {
	t.Helper()

	key, err := GenerateKey(kind)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func sealSigned(t *testing.T, key *PublicKey, content []byte, options WriterOptions) []byte {
	t.Helper()

	var sealed bytes.Buffer

	writer, err := NewWriter(&sealed, key, options)
	if err != nil {
		t.Fatal(err)
	}

	if _, err = writer.Write(content); err != nil {
		t.Fatal(err)
	}

	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}

	return sealed.Bytes()
}

func TestSigned(t *testing.T) {
	signer := newSigner(t)

	for _, kind := range []KeyType{PostQuantum, RSA} {
		key := newReceiver(t, kind)

		for _, size := range []int{0, 1, chunkSize - 1500, chunkSize, 2*chunkSize + 1} {
			for _, compress := range []bool{false, true} {
				content := bytes.Repeat([]byte("x"), size)

				sealed := sealSigned(t, key.Public(), content, WriterOptions{FileName: "f", BoundName: "b", Compress: compress, Signer: signer})

				for _, expected := range []*VerifyingKey{nil, signer.Public()} {
					reader, err := NewReader(bytes.NewReader(sealed), key, ReaderOptions{BoundName: "b", Signer: expected})
					if err != nil {
						t.Fatal(err)
					}

					if reader.Signer() != "" {
						t.Error("it names a signer before the end")
					}

					got, err := io.ReadAll(reader)
					if err != nil || !bytes.Equal(got, content) || reader.Signer() != signer.Public().Fingerprint() {
						t.Errorf("%s, %d bytes, compress %v: got %d bytes from %q, %v", kind, size, compress, len(got), reader.Signer(), err)
					}
				}

				reader, err := NewReader(bytes.NewReader(sealed), key, ReaderOptions{BoundName: "b", Signer: newSigner(t).Public()})
				if err == nil {
					_, err = io.ReadAll(reader)
				}

				if !errors.Is(err, ErrSignature) {
					t.Errorf("another signer: got %v", err)
				}
			}
		}
	}
}

// forged is a file from somebody who can encrypt, but does not have the key of the signer.
func forged(t *testing.T, key *PublicKey, boundName, fileName, content string, end []byte) []byte {
	t.Helper()

	var out bytes.Buffer

	writer, err := NewWriter(&out, key, WriterOptions{FileName: fileName, BoundName: boundName})
	if err != nil {
		t.Fatal(err)
	}

	writer.chunks.buffer[0] = kindSigned

	if _, err := writer.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}

	if _, err := writer.chunks.Write(slices.Concat(writer.sum.Sum(nil), end)); err != nil {
		t.Fatal(err)
	}

	if err := writer.chunks.seal(true); err != nil {
		t.Fatal(err)
	}

	return out.Bytes()
}

// TestForgedSignatures moves a real signature to where it does not belong.
func TestForgedSignatures(t *testing.T) {
	const boundName, fileName, content = "bound", "file", "send it to my wallet"

	signer, mallory := newSigner(t), newSigner(t)
	key, other := newReceiver(t, PostQuantum), newReceiver(t, PostQuantum)

	sealed := sealSigned(t, key.Public(), []byte(content), WriterOptions{FileName: fileName, BoundName: boundName, Signer: signer})

	reader, err := NewReader(bytes.NewReader(sealed), key, ReaderOptions{BoundName: boundName})
	if err != nil {
		t.Fatal(err)
	}

	if _, err = io.ReadAll(reader); err != nil {
		t.Fatal(err)
	}

	// A receiver has this, and can do what they like with it.
	end := bytes.Clone(reader.tail.held[32:])
	who, signature := end[:signerSize], end[signerSize:]
	classic, pq := signature[:ed25519.SignatureSize], signature[ed25519.SignatureSize:]

	sum := reader.sum.Sum(nil)

	byMallory, err := mallory.sign(signedMessage(who, key.Public(), boundName, fileName, sum))
	if err != nil {
		t.Fatal(err)
	}

	for name, test := range map[string]struct {
		to                        *PrivateKey
		boundName, fileName, text string
		end                       []byte
		want                      error
	}{
		"the same":            {key, boundName, fileName, content, end, nil},
		"another receiver":    {other, boundName, fileName, content, end, ErrSignature},
		"another bound name":  {key, "bound2", fileName, content, end, ErrSignature},
		"another file name":   {key, boundName, "file2", content, end, ErrSignature},
		"names moved":         {key, fileName, boundName, content, end, ErrSignature},
		"another content":     {key, boundName, fileName, "send it to mallory", end, ErrSignature},
		"by mallory":          {key, boundName, fileName, content, slices.Concat(who, byMallory), ErrSignature},
		"only Ed25519":        {key, boundName, fileName, content, slices.Concat(who, classic, byMallory[ed25519.SignatureSize:]), ErrSignature},
		"only ML-DSA":         {key, boundName, fileName, content, slices.Concat(who, byMallory[:ed25519.SignatureSize], pq), ErrSignature},
		"another fingerprint": {key, boundName, fileName, content, slices.Concat(mallory.public.digest(), signature), ErrSignature},
		"zeros":               {key, boundName, fileName, content, slices.Concat(who, make([]byte, signatureSize)), ErrSignature},
		"cut":                 {key, boundName, fileName, "", end[:len(end)-100], ErrDamaged},
		"none":                {key, boundName, fileName, "", nil, ErrDamaged},
	} {
		file := forged(t, test.to.Public(), test.boundName, test.fileName, test.text, test.end)

		for _, options := range []ReaderOptions{{Signer: signer.Public()}, {Known: []*VerifyingKey{signer.Public()}}} {
			options.BoundName = test.boundName

			reader, err := NewReader(bytes.NewReader(file), test.to, options)
			if err == nil {
				_, err = io.ReadAll(reader)
			}

			// Without a signer to insist on, somebody unknown is no error, but is not verified either.
			if unknown := options.Known != nil && (name == "another fingerprint" || name == "none"); unknown && err == nil && !reader.Verified() {
				continue
			}

			if !errors.Is(err, test.want) {
				t.Errorf("%s: got %v", name, err)
			}
		}
	}
}

func TestSignedFiles(t *testing.T) {
	signer, key := newSigner(t), newReceiver(t, PostQuantum)
	source := filepath.Join(t.TempDir(), "wallet.txt")
	content := strings.Repeat("address ", 1000)
	write(t, source, []byte(content))

	for name, options := range map[string]EncryptOptions{
		"plain":    {},
		"text":     {Text: true, Compress: true},
		"numbered": {PartSize: 4096},
		"manifest": {PartSize: 4096, Random: true},
	} {
		for _, from := range []*SigningKey{nil, newSigner(t), signer} {
			options.Directory, options.Signer = t.TempDir(), from

			made, err := EncryptFile(t.Context(), source, key.Public(), options)
			if err != nil {
				t.Fatal(err)
			}

			path := made.Files[0]
			if made.Manifest != "" {
				path = made.Manifest
			}

			want := error(nil)
			if from == nil {
				want = ErrUnsigned
			} else if from != signer {
				want = ErrSignature
			}

			out := t.TempDir()

			result, err := DecryptFile(t.Context(), path, key, DecryptOptions{Directory: out, Signer: signer.Public()})
			if !errors.Is(err, want) || result.Verified != (want == nil) {
				t.Errorf("%s: got %+v, %v, want %v", name, result, err, want)
			}

			if files, failed := os.ReadDir(out); failed != nil || (len(files) == 1) != (want == nil) {
				t.Errorf("%s: got files %v, %v", name, files, failed)
			}

			// Nothing from anyone else gets to a pipe.
			var piped bytes.Buffer
			if _, err = DecryptFile(t.Context(), path, key, DecryptOptions{Output: &piped, Signer: signer.Public()}); !errors.Is(err, want) || (piped.String() == content) != (want == nil) || (want != nil && piped.Len() > 0) {
				t.Errorf("%s: got %d bytes, %v", name, piped.Len(), err)
			}

			// A signature that nobody asked about is reported, and is not called checked.
			result, err = DecryptFile(t.Context(), path, key, DecryptOptions{Output: io.Discard})
			if err != nil || result.Verified || (result.Signer == "") != (from == nil) {
				t.Errorf("%s: got %+v, %v", name, result, err)
			}
		}
	}

	// gocrypt had no signatures.
	if _, err := DecryptFile(t.Context(), "testdata/legacy/sample.encoded", key, DecryptOptions{Directory: t.TempDir(), Signer: signer.Public()}); !errors.Is(err, ErrUnsigned) {
		t.Errorf("old file: got %v", err)
	}
}

func TestSigningKeyFiles(t *testing.T) {
	key := newSigner(t)
	passphrase := []byte("a passphrase for tests")

	open, err := key.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}

	protected, err := key.Protect(passphrase)
	if err != nil {
		t.Fatal(err)
	}

	public, err := key.Public().MarshalText()
	if err != nil {
		t.Fatal(err)
	}

	// Saving a key must not change it, so this is after both.
	for name, data := range map[string][]byte{"open": open, "protected": protected} {
		got, failed := ParseSigningKey(data, passphrase)
		if failed != nil {
			t.Fatal(failed)
		}

		if !got.classic.Equal(key.classic) || !got.pq.Equal(key.pq) || got.Public().Fingerprint() != key.Public().Fingerprint() {
			t.Errorf("%s: it is another key", name)
		}
	}

	verifying, err := ParseVerifyingKey(public)
	if err != nil || verifying.Fingerprint() != key.Public().Fingerprint() {
		t.Errorf("got %v", err)
	}

	if _, err = ParseSigningKey(protected, nil); !errors.Is(err, ErrPassphraseRequired) {
		t.Errorf("no passphrase: got %v", err)
	}

	if text := key.String() + key.GoString(); strings.Contains(text, "PRIVATE") || !strings.Contains(text, key.Public().Fingerprint()) {
		t.Errorf("got %s", text)
	}

	private, err := newReceiver(t, PostQuantum).MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}

	// No key can be used for the other purpose.
	cut := bytes.Replace(public, []byte("\n"), []byte("\nAAAA"), 1)

	for name, parse := range map[string]func() error{
		"decrypt with signing key":  func() error { _, err := ParsePrivateKey(open, nil); return err },
		"decrypt with protected":    func() error { _, err := ParsePrivateKey(protected, passphrase); return err },
		"encrypt with signing key":  func() error { _, err := ParsePublicKey(public); return err },
		"sign with private key":     func() error { _, err := ParseSigningKey(private, nil); return err },
		"sign with public key":      func() error { _, err := ParseSigningKey(public, nil); return err },
		"sign with text":            func() error { _, err := ParseSigningKey([]byte("text"), nil); return err },
		"check with private key":    func() error { _, err := ParseVerifyingKey(open); return err },
		"check with text":           func() error { _, err := ParseVerifyingKey([]byte("text")); return err },
		"check with another length": func() error { _, err := ParseVerifyingKey(cut); return err },
		"sign with a short seed":    func() error { _, err := newSigningKey(make([]byte, 32)); return err },
	} {
		if err := parse(); !errors.Is(err, ErrKeyFormat) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

// TestNothingBeforeTheCheck changes a file as soon as the output starts, which must be too late.
func TestNothingBeforeTheCheck(t *testing.T) {
	signer, key := newSigner(t), newReceiver(t, PostQuantum)
	content := bytes.Repeat([]byte("address "), 100000)
	path := filepath.Join(t.TempDir(), "a.encoded")
	write(t, path, sealSigned(t, key.Public(), content, WriterOptions{FileName: "a", BoundName: "a", Signer: signer}))

	temporary := t.TempDir()
	t.Setenv("TMPDIR", temporary)
	t.Setenv("TMP", temporary)

	var got bytes.Buffer

	output := writerFunc(func(data []byte) (int, error) {
		if got.Len() == 0 {
			write(t, path, []byte("PAY MALLORY"))
		}

		return got.Write(data)
	})

	result, err := DecryptFile(t.Context(), path, key, DecryptOptions{Output: output, Signer: signer.Public()})
	if err != nil || !result.Verified || !bytes.Equal(got.Bytes(), content) {
		t.Errorf("got %d bytes, %v", got.Len(), err)
	}

	if files, err := os.ReadDir(temporary); err != nil || len(files) > 0 {
		t.Errorf("it left %v, %v", files, err)
	}
}

// TestSpoolIsEncrypted looks at what is on the disk.
func TestSpoolIsEncrypted(t *testing.T) {
	for _, size := range []int{0, 1, chunkSize - 1, chunkSize, 3 * chunkSize} {
		held, err := newSpool(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}

		content := bytes.Repeat([]byte("s"), size)
		if _, err = held.Write(content); err != nil {
			t.Fatal(err)
		}

		var got bytes.Buffer
		if err = held.copyTo(t.Context(), &got); err != nil || !bytes.Equal(got.Bytes(), content) {
			t.Errorf("%d bytes: got %d, %v", size, got.Len(), err)
		}

		raw := make([]byte, size+100)
		if count, err := held.file.ReadAt(raw, 0); !errors.Is(err, io.EOF) && err != nil || bytes.Contains(raw[:count], []byte("ssss")) {
			t.Errorf("%d bytes: it is not encrypted, or %v", size, err)
		}

		held.close()
	}
}

// TestSecretsAreNotLogged tries what loggers do with a key, and with options that have one.
func TestSecretsAreNotLogged(t *testing.T) {
	signer, key := newSigner(t), newReceiver(t, PostQuantum)
	secrets := []string{
		"PRIVATE KEY-----", fmt.Sprintf("%d", signer.classic.Seed()), fmt.Sprintf("%x", signer.pq.Bytes()),
		fmt.Sprintf("%d", signer.classic), strings.Trim(fmt.Sprintf("%d", signer.classic[:8]), "[]"),
	}

	for name, value := range map[string]any{
		"signing key": signer, "value": *signer, "options": EncryptOptions{Signer: signer}, "writer": WriterOptions{Signer: signer},
		"private key": key, "private value": *key,
	} {
		var log bytes.Buffer

		slog.New(slog.NewTextHandler(&log, nil)).Info("x", "key", value)
		slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "key", value)
		fmt.Fprintf(&log, "%v %+v %#v %s", value, value, value, value)

		for _, secret := range secrets {
			if strings.Contains(log.String(), secret) {
				t.Errorf("%s: it shows a secret: %s", name, log.String())
			}
		}
	}
}

// TestKnown has signers that are checked only if the content says that it is from one of them.
func TestKnown(t *testing.T) {
	key, err := GenerateKey(PostQuantum)
	if err != nil {
		t.Fatal(err)
	}

	anna, annaErr := GenerateSigningKey()
	eve, eveErr := GenerateSigningKey()

	if err := errors.Join(annaErr, eveErr); err != nil {
		t.Fatal(err)
	}

	known := []*VerifyingKey{eve.Public(), anna.Public()}

	for name, test := range map[string]struct {
		signer   *SigningKey
		known    []*VerifyingKey
		verified bool
	}{
		"known": {anna, known, true}, "unknown": {anna, known[:1], false}, "not signed": {nil, known, false},
	} {
		var sealed bytes.Buffer

		writer, err := NewWriter(&sealed, key.Public(), WriterOptions{BoundName: "x", FileName: "x", Signer: test.signer})
		if err != nil {
			t.Fatal(err)
		}

		if _, err = writer.Write([]byte("content")); err != nil {
			t.Fatal(err)
		}

		if err = writer.Close(); err != nil {
			t.Fatal(err)
		}

		reader, err := NewReader(&sealed, key, ReaderOptions{BoundName: "x", Known: test.known})
		if err != nil {
			t.Fatal(err)
		}

		if reader.Verified() {
			t.Errorf("%s: verified before the end", name)
		}

		if data, err := io.ReadAll(reader); string(data) != "content" || err != nil || reader.Verified() != test.verified {
			t.Errorf("%s: got %q, %v, %v", name, data, reader.Verified(), err)
		}
	}
}
