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
