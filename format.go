package cryptically

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// An encrypted file is a header, and then the content in chunks:
//
//	salt 16 | mark 16 | encapsulated secret | MAC 32 | chunk | chunk | ...
//
// The mark says what the file is. It depends on the random salt, so no two files start alike, and
// there is no text in them for a scanner to find. The MAC proves that the key and the name are right.
//
// The header of a part of a split file is only a salt and a mark. A slice of an encrypted file follows.
//
// docs/format.md describes all of this for other programs.
const (
	formatLabel = "cryptically/v1"

	keySize      = 32
	saltSize     = 16
	markSize     = 16
	macSize      = sha256.Size
	preambleSize = saltSize + markSize

	chunkSize = 64 << 10
	tagSize   = 16
	nonceSize = 12
)

// form is what the start of a file says that it is.
type form int

const (
	formUnknown form = iota
	formPQ
	formRSA
	formPart
)

func (f form) label() string {
	switch f {
	case formPQ:
		return PostQuantum.Algorithm()
	case formRSA:
		return RSA.Algorithm()
	case formPart:
		return "part"
	default:
		return ""
	}
}

func formOf(kind KeyType) form {
	if kind == RSA {
		return formRSA
	}

	return formPQ
}

// newPreamble returns a new salt and the mark for it.
func newPreamble(what form) []byte {
	salt := make([]byte, saltSize, preambleSize)
	_, _ = rand.Read(salt) // never fails

	return append(salt, mark(salt, what)...)
}

func mark(salt []byte, what form) []byte {
	sum := sha256.Sum256([]byte(formatLabel + " mark\x00" + what.label() + "\x00" + string(salt)))

	return sum[:markSize]
}

// identify says what a file is from its first bytes.
func identify(start []byte) form {
	if len(start) < preambleSize {
		return formUnknown
	}

	for _, what := range []form{formPQ, formRSA, formPart} {
		if bytes.Equal(start[saltSize:preambleSize], mark(start[:saltSize], what)) {
			return what
		}
	}

	return formUnknown
}

// binding is what ties a file to its format, its type of key and its name. The name is last, so no
// name can look like another combination.
func binding(what form, boundName string) []byte {
	return []byte(formatLabel + "\x00" + what.label() + "\x00" + boundName)
}

// deriveKeys returns the key for the MAC of a header, and the key for the content.
func deriveKeys(secret, salt, info []byte) (macKey, contentKey []byte, err error) {
	keys, err := hkdf.Key(sha256.New, secret, salt, string(info), 2*keySize)
	if err != nil {
		return nil, nil, fmt.Errorf("derive keys: %w", err)
	}

	return keys[:keySize], keys[keySize:], nil
}

func headerMAC(key, header []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(header) // never fails

	return mac.Sum(nil)
}

// chunkNonce numbers the chunks, and marks the last one, so that none can be moved, repeated or left
// out. Each file has its own key, so a nonce is never used twice with one.
func chunkNonce(number uint64, last bool) []byte {
	nonce := make([]byte, nonceSize)
	binary.BigEndian.PutUint64(nonce[nonceSize-9:], number)

	if last {
		nonce[nonceSize-1] = 1
	}

	return nonce
}

// Inside the encryption, the content follows a description of it, and its SHA-256 checksum ends it:
//
//	kind 1 | compression 1 | length of the file name 2 | file name | content | checksum 32
//
// In a signed file, the fingerprint of the signer (32) and the signature follow the checksum.
const (
	kindFile     = 0
	kindManifest = 1
	kindSigned   = 2

	compressionNone    = 0
	compressionDeflate = 1

	descriptionSize = 4
)
