package cryptically

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"slices"
)

// SigningAlgorithm is the name of the algorithm for signatures. It is part of the file format.
const SigningAlgorithm = "mldsa65-ed25519"

const (
	pemSigningPublic  = "CRYPTICALLY SIGNING PUBLIC KEY"
	pemSigningPrivate = "CRYPTICALLY SIGNING PRIVATE KEY"

	signatureLabel   = formatLabel + " signature"
	signerSize       = sha256.Size
	signatureSize    = ed25519.SignatureSize + mldsa.MLDSA65SignatureSize
	signingSeedSize  = ed25519.SeedSize + mldsa.PrivateKeySize
	verifyingKeySize = ed25519.PublicKeySize + mldsa.MLDSA65PublicKeySize
)

// SigningKey proves who encrypted a file. It combines Ed25519 with ML-DSA-65, so that a signature
// cannot be forged unless both are broken. It is not the key that decrypts.
type SigningKey struct {
	classic ed25519.PrivateKey
	pq      *mldsa.PrivateKey
	public  *VerifyingKey
}

// VerifyingKey checks the signatures of one [SigningKey]. It is not secret, but whoever uses it has to
// know whose it is, so compare its fingerprint with the owner.
type VerifyingKey struct {
	classic ed25519.PublicKey
	pq      *mldsa.PublicKey
}

// GenerateSigningKey makes a new key for signatures.
func GenerateSigningKey() (*SigningKey, error) {
	seeds := make([]byte, signingSeedSize)
	_, _ = rand.Read(seeds) // never fails

	defer clear(seeds)

	return newSigningKey(seeds)
}

func newSigningKey(seeds []byte) (*SigningKey, error) {
	if len(seeds) != signingSeedSize {
		return nil, fmt.Errorf("%w: the signing key has the wrong length", ErrKeyFormat)
	}

	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Clone(seeds[ed25519.SeedSize:]))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyFormat, err)
	}

	classic := ed25519.NewKeyFromSeed(seeds[:ed25519.SeedSize])

	return &SigningKey{
		classic: classic, pq: pq,
		public: &VerifyingKey{classic: ed25519.PublicKey(bytes.Clone(classic[ed25519.SeedSize:])), pq: pq.PublicKey()},
	}, nil
}

// Public returns the key that checks the signatures of this one.
func (k *SigningKey) Public() *VerifyingKey { return k.public }

// String describes the key without its secret part, so that it is safe to log.
func (k SigningKey) String() string { return "signing key of " + k.public.Fingerprint() }

// GoString is the same as String.
func (k SigningKey) GoString() string { return k.String() }

// MarshalPEM returns the content of a signing key file that has no protection. [SigningKey.Protect]
// is safer.
//
// It is not called MarshalText, because loggers and package json would then write out the secret.
func (k *SigningKey) MarshalPEM() ([]byte, error) {
	// Concat makes a copy, so clearing it leaves the key alone.
	seeds := slices.Concat(k.classic.Seed(), k.pq.Bytes())
	defer clear(seeds)

	return pem.EncodeToMemory(&pem.Block{Type: pemSigningPrivate, Bytes: seeds}), nil
}

// Protect returns the content of a signing key file that needs a passphrase.
func (k *SigningKey) Protect(passphrase []byte) ([]byte, error) { return protect(k, passphrase) }

// ParseSigningKey reads the content of a signing key file, in the same way as [ParsePrivateKey].
func ParseSigningKey(data, passphrase []byte) (*SigningKey, error) {
	block, err := privateBlock(data, passphrase)
	if err != nil {
		return nil, err
	}

	defer clear(block.Bytes)

	switch block.Type {
	case pemSigningPrivate:
		return newSigningKey(block.Bytes)
	case pemSigningPublic:
		return nil, fmt.Errorf("%w: this is a public key, and a private key for signing is needed", ErrKeyFormat)
	default:
		return nil, fmt.Errorf("%w: this is not a key for signing", ErrKeyFormat)
	}
}

func (k *VerifyingKey) bytes() []byte { return slices.Concat(k.classic, k.pq.Bytes()) }

// Fingerprint returns a short text that only this key has, to compare with its owner.
func (k *VerifyingKey) Fingerprint() string { return showFingerprint(k.digest()) }

func (k *VerifyingKey) digest() []byte { return keyDigest(SigningAlgorithm, k.bytes()) }

// MarshalText returns the content of a public key file for signatures.
func (k *VerifyingKey) MarshalText() ([]byte, error) {
	return pem.EncodeToMemory(&pem.Block{Type: pemSigningPublic, Bytes: k.bytes()}), nil
}

// ParseVerifyingKey reads the content of a public key file for signatures.
func ParseVerifyingKey(data []byte) (*VerifyingKey, error) {
	block, _ := pem.Decode(data)

	switch {
	case block == nil:
		return nil, fmt.Errorf("%w: it has no PEM block", ErrKeyFormat)
	case block.Type != pemSigningPublic:
		return nil, fmt.Errorf("%w: this is not a public key for signatures", ErrKeyFormat)
	case len(block.Bytes) != verifyingKeySize:
		return nil, fmt.Errorf("%w: it has the wrong length", ErrKeyFormat)
	}

	pq, err := mldsa.NewPublicKey(mldsa.MLDSA65(), block.Bytes[ed25519.PublicKeySize:])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyFormat, err)
	}

	return &VerifyingKey{classic: ed25519.PublicKey(block.Bytes[:ed25519.PublicKeySize]), pq: pq}, nil
}

// signedMessage is what a signature is of. Every item has a fixed length, so that no two files have the
// same. The receiver's key is in it, or the receiver could encrypt the signed content for somebody
// else, who would then believe that the signer sent it to them.
func signedMessage(signer []byte, receiver *PublicKey, boundName, fileName string, content []byte) []byte {
	bound, name := sha256.Sum256([]byte(boundName)), sha256.Sum256([]byte(fileName))

	return slices.Concat([]byte(signatureLabel+"\x00"), signer, receiver.digest(), bound[:], name[:], content)
}

func (k *SigningKey) sign(message []byte) ([]byte, error) {
	pq, err := k.pq.Sign(nil, message, &mldsa.Options{Context: signatureLabel})
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}

	return append(ed25519.Sign(k.classic, message), pq...), nil
}

// verify needs both signatures to be right.
func (k *VerifyingKey) verify(message, signature []byte) bool {
	return len(signature) == signatureSize &&
		ed25519.Verify(k.classic, message, signature[:ed25519.SignatureSize]) &&
		mldsa.Verify(k.pq, message, signature[ed25519.SignatureSize:], &mldsa.Options{Context: signatureLabel}) == nil
}

func keyDigest(algorithm string, key []byte) []byte {
	sum := sha256.Sum256(slices.Concat([]byte(algorithm+"\x00"), key))

	return sum[:]
}

func showFingerprint(digest []byte) string {
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(digest)
}
