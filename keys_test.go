package cryptically_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/nehemming/cryptically"
)

const passphrase = "four quiet green lamps"

// keys returns a key of each type. RSA keys are slow to make, so all tests share them.
var keys = sync.OnceValue(func() map[cryptically.KeyType]*cryptically.PrivateKey {
	made := map[cryptically.KeyType]*cryptically.PrivateKey{}

	for _, kind := range []cryptically.KeyType{cryptically.PostQuantum, cryptically.RSA} {
		key, err := cryptically.GenerateKey(kind)
		if err != nil {
			panic(err)
		}

		made[kind] = key
	}

	return made
})

func newKey(t *testing.T) *cryptically.PrivateKey {
	t.Helper()

	key, err := cryptically.GenerateKey(cryptically.PostQuantum)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func TestKeyFiles(t *testing.T) {
	for kind, key := range keys() {
		t.Run(kind.String(), func(t *testing.T) {
			public, err := key.Public().MarshalText()
			if err != nil {
				t.Fatal(err)
			}

			if got, failed := cryptically.ParsePublicKey(public); failed != nil || got.Fingerprint() != key.Public().Fingerprint() || got.Type() != kind {
				t.Errorf("public key: got %v, %v", got, failed)
			}

			open, err := key.MarshalText()
			if err != nil {
				t.Fatal(err)
			}

			protected, err := key.Protect([]byte(passphrase))
			if err != nil {
				t.Fatal(err)
			}

			for name, test := range map[string]struct {
				data       []byte
				passphrase string
				want       error
			}{
				"open":             {open, "", nil},
				"open, passphrase": {open, passphrase, nil},
				"protected":        {protected, passphrase, nil},
				"none":             {protected, "", cryptically.ErrPassphraseRequired},
				"wrong":            {protected, passphrase + "x", cryptically.ErrPassphrase},
				"public":           {public, "", cryptically.ErrKeyFormat},
			} {
				got, err := cryptically.ParsePrivateKey(test.data, []byte(test.passphrase))
				if !errors.Is(err, test.want) || test.want == nil && (err != nil || got.Public().Fingerprint() != key.Public().Fingerprint()) {
					t.Errorf("%s: got %v, %v", name, got, err)
				}
			}

			if _, err := cryptically.ParsePublicKey(open); !errors.Is(err, cryptically.ErrKeyFormat) {
				t.Errorf("private for public: got %v", err)
			}
		})
	}
}

// TestSavingLeavesKeyAlone is for a mistake that cleared the key after it was saved once, so that the
// second file had a key of zeros.
func TestSavingLeavesKeyAlone(t *testing.T) {
	for kind, key := range keys() {
		first, err := key.MarshalText()
		if err != nil {
			t.Fatal(err)
		}

		if _, err = key.Protect([]byte(passphrase)); err != nil {
			t.Fatal(err)
		}

		second, err := key.MarshalText()
		if err != nil || !bytes.Equal(first, second) {
			t.Errorf("%s: the second file has another key: %v", kind, err)
		}

		sealed := seal(t, key.Public(), []byte("content"), cryptically.WriterOptions{FileName: "f"})
		if got, err := open(sealed, key, cryptically.ReaderOptions{}); err != nil || string(got) != "content" {
			t.Errorf("%s: got %q, %v", kind, got, err)
		}
	}
}

func TestProtectionIsAuthenticated(t *testing.T) {
	protected, err := newKey(t).Protect([]byte(passphrase))
	if err != nil {
		t.Fatal(err)
	}

	block, _ := pem.Decode(protected)

	for at, want := range map[int]error{
		0:                    cryptically.ErrKeyFormat, // version
		1:                    cryptically.ErrKeyFormat, // too many passes
		5:                    cryptically.ErrKeyFormat, // too much memory
		9:                    cryptically.ErrKeyFormat, // too many threads
		10:                   cryptically.ErrPassphrase,
		30:                   cryptically.ErrPassphrase,
		len(block.Bytes) - 1: cryptically.ErrPassphrase,
	} {
		changed := bytes.Clone(block.Bytes)
		changed[at] ^= 0xff

		data := pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: changed})
		if _, err := cryptically.ParsePrivateKey(data, []byte(passphrase)); !errors.Is(err, want) {
			t.Errorf("byte %d: got %v", at, err)
		}
	}

	short := pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes[:20]})
	if _, err := cryptically.ParsePrivateKey(short, []byte(passphrase)); !errors.Is(err, cryptically.ErrKeyFormat) {
		t.Errorf("short: got %v", err)
	}
}

func TestWeakPassphrase(t *testing.T) {
	if _, err := newKey(t).Protect([]byte("elevenchars")); !errors.Is(err, cryptically.ErrWeakPassphrase) {
		t.Errorf("got %v", err)
	}
}

func TestKeyIsNotShown(t *testing.T) {
	key := newKey(t)

	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(format, key); got != "private key of "+key.Public().Fingerprint() {
			t.Errorf("%s shows %s", format, got)
		}
	}
}

func TestKeyTypes(t *testing.T) {
	for name, want := range map[string]cryptically.KeyType{"pq": cryptically.PostQuantum, "RSA": cryptically.RSA} {
		if got, err := cryptically.ParseKeyType(name); err != nil || got != want {
			t.Errorf("%s: got %v, %v", name, got, err)
		}
	}

	if _, err := cryptically.ParseKeyType("des"); !errors.Is(err, cryptically.ErrKeyType) {
		t.Errorf("got %v", err)
	}

	if _, err := cryptically.GenerateKey(0); !errors.Is(err, cryptically.ErrKeyType) {
		t.Errorf("got %v", err)
	}

	if got := cryptically.KeyType(0); got.String() != "unknown" || got.Algorithm() != "unknown" {
		t.Errorf("got %s, %s", got, got.Algorithm())
	}
}

func TestKeysThatAreNotUsable(t *testing.T) {
	curve, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}

	curvePublic, _ := x509.MarshalPKIXPublicKey(&curve.PublicKey)
	curvePrivate, _ := x509.MarshalPKCS8PrivateKey(curve)
	smallPublic, _ := x509.MarshalPKIXPublicKey(&small.PublicKey)

	for name, block := range map[string]*pem.Block{
		"curve":          {Type: "PUBLIC KEY", Bytes: curvePublic},
		"private curve":  {Type: "PRIVATE KEY", Bytes: curvePrivate},
		"1024 bits":      {Type: "PUBLIC KEY", Bytes: smallPublic},
		"private, 1024":  {Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(small)},
		"nonsense":       {Type: "PUBLIC KEY", Bytes: []byte("x")},
		"private, x":     {Type: "PRIVATE KEY", Bytes: []byte("x")},
		"pq":             {Type: "CRYPTICALLY PQ PUBLIC KEY", Bytes: []byte("x")},
		"private pq":     {Type: "CRYPTICALLY PQ PRIVATE KEY", Bytes: []byte("x")},
		"another format": {Type: "CERTIFICATE", Bytes: []byte("x")},
	} {
		data := pem.EncodeToMemory(block)
		if _, err := cryptically.ParsePublicKey(data); !errors.Is(err, cryptically.ErrKeyFormat) {
			t.Errorf("%s as public: got %v", name, err)
		}

		if _, err := cryptically.ParsePrivateKey(data, nil); !errors.Is(err, cryptically.ErrKeyFormat) {
			t.Errorf("%s as private: got %v", name, err)
		}
	}

	if _, err := cryptically.ParsePublicKey(nil); !errors.Is(err, cryptically.ErrKeyFormat) {
		t.Errorf("nothing: got %v", err)
	}

	if _, err := cryptically.ParsePrivateKey(nil, nil); !errors.Is(err, cryptically.ErrKeyFormat) {
		t.Errorf("nothing: got %v", err)
	}
}

// oldKey reads a key that gokeygen made.
func oldKey(t *testing.T, name, passphrase string) *cryptically.PrivateKey {
	t.Helper()

	data, err := os.ReadFile("testdata/legacy/" + name + "_private.key")
	if err != nil {
		t.Fatal(err)
	}

	key, err := cryptically.ParsePrivateKey(data, []byte(passphrase))
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func TestOldKeys(t *testing.T) {
	for name, passphrase := range map[string]string{"open": "", "safe": "safe"} {
		public, err := os.ReadFile("testdata/legacy/" + name + "_public.key")
		if err != nil {
			t.Fatal(err)
		}

		want, err := cryptically.ParsePublicKey(public)
		if err != nil {
			t.Fatal(err)
		}

		key := oldKey(t, name, passphrase)
		if key.Public().Fingerprint() != want.Fingerprint() {
			t.Errorf("%s: the keys do not match", name)
		}

		protected, err := key.Protect([]byte("a passphrase that is long"))
		if err != nil || strings.Contains(string(protected), "DEK-Info") {
			t.Errorf("%s: got %s, %v", name, protected, err)
		}
	}

	data, err := os.ReadFile("testdata/legacy/safe_private.key")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := cryptically.ParsePrivateKey(data, nil); !errors.Is(err, cryptically.ErrPassphraseRequired) {
		t.Errorf("no passphrase: got %v", err)
	}

	// The old protection misses about one wrong passphrase in 256, so try more than that.
	for i := range 600 {
		if _, err := cryptically.ParsePrivateKey(data, fmt.Appendf(nil, "wrong%d", i)); !errors.Is(err, cryptically.ErrPassphrase) {
			t.Fatalf("wrong passphrase %d: got %v", i, err)
		}
	}
}
