package cryptically_test

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/nehemming/cryptically"
)

// TestFormat1 reads files that the first version made. If it fails, people cannot read their files any
// more, so do not make these files again: change the code, or add another version of the format.
func TestFormat1(t *testing.T) {
	const dir = "testdata/v1/"

	manifest, err := os.ReadFile(dir + "manifest-name.txt")
	if err != nil {
		t.Fatal(err)
	}

	for file, keyFile := range map[string]string{
		"sample.txt.encoded":                "pq_private.key",
		"sample.txt.rsa":                    "rsa_private.key",
		strings.TrimSpace(string(manifest)): "pq_private.key",
	} {
		data, err := os.ReadFile(dir + keyFile)
		if err != nil {
			t.Fatal(err)
		}

		key, err := cryptically.ParsePrivateKey(data, []byte("a passphrase for tests"))
		if err != nil {
			t.Fatal(err)
		}

		var out bytes.Buffer
		if _, err := cryptically.DecryptFile(t.Context(), dir+file, key, cryptically.DecryptOptions{Output: &out}); err != nil || out.String() != "A sample of format 1.\n" {
			t.Errorf("%s: got %q, %v", file, out.String(), err)
		}
	}
}

// TestSignedFormat1 is the same for a signed file.
func TestSignedFormat1(t *testing.T) {
	const dir = "testdata/v1/"

	files := map[string][]byte{}

	for _, name := range []string{"pq_private.key", "signing_private.key", "signing_public.key"} {
		data, err := os.ReadFile(dir + name)
		if err != nil {
			t.Fatal(err)
		}

		files[name] = data
	}

	key, err := cryptically.ParsePrivateKey(files["pq_private.key"], []byte("a passphrase for tests"))
	if err != nil {
		t.Fatal(err)
	}

	signing, err := cryptically.ParseSigningKey(files["signing_private.key"], []byte("a passphrase for tests"))
	if err != nil {
		t.Fatal(err)
	}

	signer, err := cryptically.ParseVerifyingKey(files["signing_public.key"])
	if err != nil || signer.Fingerprint() != signing.Public().Fingerprint() {
		t.Fatalf("the signing keys do not belong together: %v", err)
	}

	var out bytes.Buffer

	result, err := cryptically.DecryptFile(t.Context(), dir+"signed.txt.encoded", key, cryptically.DecryptOptions{Output: &out, Signer: signer})
	if err != nil || !result.Verified || out.String() != "A sample of format 1.\n" {
		t.Errorf("got %q, %+v, %v", out.String(), result, err)
	}
}
