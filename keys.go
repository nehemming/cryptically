package cryptically

import (
	"crypto/hpke"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"
)

// KeyType is a type of key pair.
type KeyType int

const (
	// PostQuantum combines ML-KEM-768 and X25519, which is also called X-Wing.
	PostQuantum KeyType = iota + 1
	// RSA is RSA-OAEP with SHA-256. New keys have 4096 bits.
	RSA
)

const (
	newRSABits = 4096
	// minRSABits allows the keys that gokeygen made.
	minRSABits = 2048
	// maxRSABits stops a crafted key from taking minutes.
	maxRSABits = 8192

	secretSize = 32
	// pqEncapsulationSize is what ML-KEM-768 and X25519 add to a file: 1088 and 32 bytes.
	pqEncapsulationSize = 1120
)

// String returns the name that [ParseKeyType] reads.
func (t KeyType) String() string {
	switch t {
	case PostQuantum:
		return "pq"
	case RSA:
		return "rsa"
	default:
		return "unknown"
	}
}

// Algorithm returns the name of the algorithm. It is part of the file format.
func (t KeyType) Algorithm() string {
	switch t {
	case PostQuantum:
		return "mlkem768-x25519"
	case RSA:
		return "rsa-oaep-sha256"
	default:
		return "unknown"
	}
}

// ParseKeyType returns the type with a name: "pq" or "rsa".
func ParseKeyType(name string) (KeyType, error) {
	for _, next := range []KeyType{PostQuantum, RSA} {
		if strings.EqualFold(name, next.String()) {
			return next, nil
		}
	}

	return 0, fmt.Errorf("%w: %q (use pq or rsa)", ErrKeyType, name)
}

// PublicKey encrypts. It is not secret, but whoever uses it has to know that it is the right one, so
// compare its fingerprint with the owner.
type PublicKey struct {
	kind KeyType
	pq   hpke.PublicKey
	rsa  *rsa.PublicKey
}

// PrivateKey decrypts what its public key encrypted.
type PrivateKey struct {
	public *PublicKey
	pq     hpke.PrivateKey
	rsa    *rsa.PrivateKey
}

// GenerateKey makes a new private key.
func GenerateKey(kind KeyType) (*PrivateKey, error) {
	switch kind {
	case PostQuantum:
		key, err := hpke.MLKEM768X25519().GenerateKey()
		if err != nil {
			return nil, fmt.Errorf("generate key: %w", err)
		}

		return newPQKey(key), nil
	case RSA:
		key, err := rsa.GenerateKey(rand.Reader, newRSABits)
		if err != nil {
			return nil, fmt.Errorf("generate key: %w", err)
		}

		return newRSAKey(key)
	default:
		return nil, ErrKeyType
	}
}

func newPQKey(key hpke.PrivateKey) *PrivateKey {
	return &PrivateKey{public: &PublicKey{kind: PostQuantum, pq: key.PublicKey()}, pq: key}
}

func newRSAKey(key *rsa.PrivateKey) (*PrivateKey, error) {
	public, err := newRSAPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}

	return &PrivateKey{public: public, rsa: key}, nil
}

func newRSAPublicKey(key *rsa.PublicKey) (*PublicKey, error) {
	if bits := key.N.BitLen(); bits < minRSABits || bits > maxRSABits {
		return nil, fmt.Errorf("%w: RSA keys must have %d to %d bits, and this has %d", ErrKeyFormat, minRSABits, maxRSABits, bits)
	}

	return &PublicKey{kind: RSA, rsa: key}, nil
}

// Type returns the type of the key.
func (k *PublicKey) Type() KeyType { return k.kind }

// Fingerprint returns a short text that only this key has, to compare with its owner.
func (k *PublicKey) Fingerprint() string {
	sum := sha256.Sum256(append([]byte(k.kind.Algorithm()+"\x00"), k.bytes()...))

	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func (k *PublicKey) bytes() []byte {
	if k.kind == RSA {
		return x509.MarshalPKCS1PublicKey(k.rsa)
	}

	return k.pq.Bytes()
}

// Public returns the public key that belongs to this one.
func (k *PrivateKey) Public() *PublicKey { return k.public }

// String describes the key without its secret part, so that it is safe to log.
func (k *PrivateKey) String() string { return "private key of " + k.public.Fingerprint() }

// GoString is the same as String.
func (k *PrivateKey) GoString() string { return k.String() }

// encapsulate makes a new secret for one file, and the form of it that only the private key can read.
func (k *PublicKey) encapsulate(info []byte) (encapsulated, secret []byte, err error) {
	if k.kind == RSA {
		secret = make([]byte, secretSize)
		_, _ = rand.Read(secret) // never fails

		encapsulated, err = rsa.EncryptOAEP(sha256.New(), rand.Reader, k.rsa, secret, []byte(formatLabel))
		if err != nil {
			return nil, nil, fmt.Errorf("encrypt with RSA: %w", err)
		}

		return encapsulated, secret, nil
	}

	encapsulated, sender, err := hpke.NewSender(k.pq, hpke.HKDFSHA256(), hpke.ExportOnly(), info)
	if err != nil {
		return nil, nil, fmt.Errorf("encapsulate: %w", err)
	}

	secret, err = sender.Export(formatLabel, secretSize)
	if err != nil {
		return nil, nil, fmt.Errorf("encapsulate: %w", err)
	}

	return encapsulated, secret, nil
}

// decapsulate returns the secret of a file. All failures look alike, so that they say nothing about
// the key.
func (k *PrivateKey) decapsulate(encapsulated, info []byte) ([]byte, error) {
	if k.public.kind == RSA {
		secret, err := rsa.DecryptOAEP(sha256.New(), nil, k.rsa, encapsulated, []byte(formatLabel))
		if err != nil || len(secret) != secretSize {
			return nil, ErrKey
		}

		return secret, nil
	}

	recipient, err := hpke.NewRecipient(encapsulated, k.pq, hpke.HKDFSHA256(), hpke.ExportOnly(), info)
	if err != nil {
		return nil, ErrKey
	}

	secret, err := recipient.Export(formatLabel, secretSize)
	if err != nil {
		return nil, ErrKey
	}

	return secret, nil
}

func (k *PublicKey) encapsulationSize() int {
	if k.kind == RSA {
		return k.rsa.Size()
	}

	return pqEncapsulationSize
}
