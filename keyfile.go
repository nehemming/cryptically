package cryptically

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// The types of PEM block in key files. RSA keys that are not protected are in the usual formats, so
// that other programs can use them.
const (
	pemPublic    = "PUBLIC KEY"
	pemPrivate   = "PRIVATE KEY"
	pemRSA       = "RSA PRIVATE KEY"
	pemPQPublic  = "CRYPTICALLY PQ PUBLIC KEY"
	pemPQPrivate = "CRYPTICALLY PQ PRIVATE KEY"
	pemProtected = "CRYPTICALLY PROTECTED PRIVATE KEY"
)

// MinPassphrase is the fewest characters that a new passphrase can have.
const MinPassphrase = 12

// A protected key is this header, and then the PEM block of the key, encrypted with AES-256-GCM. The
// key for that comes from the passphrase through Argon2id, which makes each guess slow and costly.
//
//	version 1 | time 4 | memory in KiB 4 | threads 1 | salt 16 | nonce 12
const (
	protectVersion    = 1
	protectSaltSize   = 16
	protectNonceSize  = 12
	protectHeaderSize = 1 + 4 + 4 + 1 + protectSaltSize + protectNonceSize

	argonTime    = 3
	argonMemory  = 256 << 10
	argonThreads = 4

	// A crafted key file must not be able to use all of the memory, or never end.
	maxArgonTime    = 16
	maxArgonMemory  = 1 << 20
	maxArgonThreads = 16
)

// MarshalText returns the content of a public key file.
func (k *PublicKey) MarshalText() ([]byte, error) {
	if k.kind == PostQuantum {
		return pem.EncodeToMemory(&pem.Block{Type: pemPQPublic, Bytes: k.pq.Bytes()}), nil
	}

	der, err := x509.MarshalPKIXPublicKey(k.rsa)
	if err != nil {
		return nil, fmt.Errorf("encode public key: %w", err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: pemPublic, Bytes: der}), nil
}

// ParsePublicKey reads the content of a public key file.
func ParsePublicKey(data []byte) (*PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%w: it has no PEM block", ErrKeyFormat)
	}

	switch block.Type {
	case pemPQPublic:
		key, err := hpke.MLKEM768X25519().NewPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrKeyFormat, err)
		}

		return &PublicKey{kind: PostQuantum, pq: key}, nil
	case pemPublic:
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrKeyFormat, err)
		}

		key, ok := parsed.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("%w: only RSA keys can be in this format", ErrKeyFormat)
		}

		return newRSAPublicKey(key)
	case pemPQPrivate, pemPrivate, pemRSA, pemProtected:
		return nil, fmt.Errorf("%w: this is a private key, and a public key is needed", ErrKeyFormat)
	case pemSigningPrivate, pemSigningPublic:
		return nil, fmt.Errorf("%w: this key is for signatures, and cannot encrypt", ErrKeyFormat)
	default:
		return nil, fmt.Errorf("%w: it has a PEM block of another type", ErrKeyFormat)
	}
}

// MarshalPEM returns the content of a private key file that has no protection. Whoever can read
// that can use the key. [PrivateKey.Protect] is safer.
//
// It is not called MarshalText, because loggers and package json would then write out the secret.
func (k *PrivateKey) MarshalPEM() ([]byte, error) {
	if k.public.kind == PostQuantum {
		// This is the seed in the key itself and not a copy, so it must not be cleared.
		seed, err := k.pq.Bytes()
		if err != nil {
			return nil, fmt.Errorf("encode private key: %w", err)
		}

		return pem.EncodeToMemory(&pem.Block{Type: pemPQPrivate, Bytes: seed}), nil
	}

	der, err := x509.MarshalPKCS8PrivateKey(k.rsa)
	if err != nil {
		return nil, fmt.Errorf("encode private key: %w", err)
	}

	defer clear(der)

	return pem.EncodeToMemory(&pem.Block{Type: pemPrivate, Bytes: der}), nil
}

// CheckPassphrase says whether a passphrase is long enough for a new key file.
func CheckPassphrase(passphrase []byte) error {
	if utf8.RuneCount(passphrase) < MinPassphrase {
		return fmt.Errorf("%w: use at least %d characters, such as a few unrelated words", ErrWeakPassphrase, MinPassphrase)
	}

	return nil
}

// Protect returns the content of a private key file that needs a passphrase.
func (k *PrivateKey) Protect(passphrase []byte) ([]byte, error) { return protect(k, passphrase) }

func protect(key interface{ MarshalPEM() ([]byte, error) }, passphrase []byte) ([]byte, error) {
	if err := CheckPassphrase(passphrase); err != nil {
		return nil, err
	}

	plain, err := key.MarshalPEM()
	if err != nil {
		return nil, fmt.Errorf("protect key: %w", err)
	}

	defer clear(plain)

	header := make([]byte, 0, protectHeaderSize)
	header = append(header, protectVersion)
	header = binary.BigEndian.AppendUint32(header, argonTime)
	header = binary.BigEndian.AppendUint32(header, argonMemory)
	header = append(header, argonThreads)

	random := make([]byte, protectSaltSize+protectNonceSize)
	_, _ = rand.Read(random) // never fails
	header = append(header, random...)

	sealer, nonce, err := protection(header, passphrase)
	if err != nil {
		return nil, err
	}

	return pem.EncodeToMemory(&pem.Block{
		Type: pemProtected, Bytes: append(header, sealer.Seal(nil, nonce, plain, header)...),
	}), nil
}

// protection returns the cipher that the header of a protected key describes.
func protection(header, passphrase []byte) (aead cipher.AEAD, nonce []byte, err error) {
	passes, memory := binary.BigEndian.Uint32(header[1:]), binary.BigEndian.Uint32(header[5:])
	threads, salt := header[9], header[10:10+protectSaltSize]

	if header[0] != protectVersion {
		return nil, nil, fmt.Errorf("%w: it is protected in a way that this version does not know", ErrKeyFormat)
	}

	if passes < 1 || passes > maxArgonTime || memory > maxArgonMemory || threads < 1 || threads > maxArgonThreads {
		return nil, nil, fmt.Errorf("%w: its protection has settings out of range", ErrKeyFormat)
	}

	key := argon2.IDKey(passphrase, salt, passes, memory, threads, keySize)
	defer clear(key)

	aead, err = newGCM(key)

	return aead, header[10+protectSaltSize : protectHeaderSize], err
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("start AES: %w", err)
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("start GCM: %w", err)
	}

	return aead, nil
}

// ParsePrivateKey reads the content of a private key file, including one that gokeygen made. If the
// key is protected and there is no passphrase, the error is [ErrPassphraseRequired]. A passphrase for
// a key that is not protected is ignored.
func ParsePrivateKey(data, passphrase []byte) (*PrivateKey, error) {
	block, err := privateBlock(data, passphrase)
	if err != nil {
		return nil, err
	}

	defer clear(block.Bytes)

	return parsePrivateBlock(block, passphrase)
}

// privateBlock returns the PEM block of a key, without the protection if it has one of ours.
func privateBlock(data, passphrase []byte) (*pem.Block, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%w: it has no PEM block", ErrKeyFormat)
	}

	if block.Type == pemProtected {
		return openProtected(block.Bytes, passphrase)
	}

	return block, nil
}

func openProtected(data, passphrase []byte) (*pem.Block, error) {
	if len(data) < protectHeaderSize {
		return nil, fmt.Errorf("%w: it is cut short", ErrKeyFormat)
	}

	if len(passphrase) == 0 {
		return nil, ErrPassphraseRequired
	}

	header := data[:protectHeaderSize]

	opener, nonce, err := protection(header, passphrase)
	if err != nil {
		return nil, err
	}

	plain, err := opener.Open(nil, nonce, data[protectHeaderSize:], header)
	if err != nil {
		return nil, ErrPassphrase
	}

	defer clear(plain)

	inner, _ := pem.Decode(plain)
	if inner == nil {
		return nil, fmt.Errorf("%w: there is no key in it", ErrKeyFormat)
	}

	return inner, nil
}

func parsePrivateBlock(block *pem.Block, passphrase []byte) (*PrivateKey, error) {
	switch block.Type {
	case pemPQPrivate:
		key, err := hpke.MLKEM768X25519().NewPrivateKey(bytes.Clone(block.Bytes))
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrKeyFormat, err)
		}

		return newPQKey(key), nil
	case pemPrivate, pemRSA:
		return parseRSAPrivate(block, passphrase)
	case pemPublic, pemPQPublic:
		return nil, fmt.Errorf("%w: this is a public key, and a private key is needed", ErrKeyFormat)
	case pemSigningPrivate, pemSigningPublic:
		return nil, fmt.Errorf("%w: this key is for signatures, and cannot decrypt", ErrKeyFormat)
	default:
		return nil, fmt.Errorf("%w: it has a PEM block of another type", ErrKeyFormat)
	}
}

// parseRSAPrivate reads a standard key, or one that gokeygen made. That called PKCS #1 keys "PRIVATE
// KEY", and protected them with 3DES. "cryptically key passphrase" replaces that weak protection.
func parseRSAPrivate(block *pem.Block, passphrase []byte) (*PrivateKey, error) {
	der, failure := block.Bytes, ErrKeyFormat

	//nolint:staticcheck // old keys have this protection, and no new ones get it
	if x509.IsEncryptedPEMBlock(block) {
		if len(passphrase) == 0 {
			return nil, ErrPassphraseRequired
		}

		var err error
		if der, err = x509.DecryptPEMBlock(block, passphrase); err != nil {
			return nil, ErrPassphrase
		}

		defer clear(der)

		// This protection does not always notice a wrong passphrase, and then returns nonsense.
		failure = ErrPassphrase
	}

	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return newRSAKey(key)
	}

	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, failure
	}

	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: only RSA keys can be in this format", ErrKeyFormat)
	}

	return newRSAKey(key)
}
