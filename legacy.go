package cryptically

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
)

// Files that gocrypt made are PEM text, with these blocks. Nothing writes them any more.
//
//	META  60 random bytes, encrypted with RSA-OAEP: an AES key of 32, 16 that are not used, a nonce of 12
//	FILE  the original name, encrypted with RSA-OAEP, and then in base64
//	BODY  the content, encrypted with AES-256-GCM
//
// The label for RSA-OAEP is the name of the file without its extension. A file that was made without
// a key has no META, and the rest is not encrypted.
const (
	oldMeta = "META"
	oldName = "FILE"
	oldBody = "BODY"

	oldSecretSize  = 60
	oldNonceOffset = 48

	pemStart = "-----BEGIN "

	// blank is what an editor or email program can put before the first block.
	blank = " \t\r\n\ufeff"

	// maxOld is a limit because these files have to be in memory, as they were for gocrypt.
	maxOld = 2 << 30
)

func isOld(from *source) bool {
	start, _ := from.Peek(4096) // a short file is not an error
	start = bytes.TrimLeft(start, blank)

	for _, block := range []string{oldMeta, oldName} {
		if bytes.HasPrefix(start, []byte(pemStart+block+"-----")) {
			return true
		}
	}

	return false
}

func decryptOld(ctx context.Context, path string, from io.Reader, key *PrivateKey, boundName string, options DecryptOptions) (Decrypted, error) {
	if options.Signer != nil {
		return Decrypted{}, ErrUnsigned
	}

	var file bytes.Buffer
	if err := copyAll(ctx, &file, io.LimitReader(from, maxOld+1)); err != nil {
		return Decrypted{}, err
	}

	if int64(file.Len()) > maxOld {
		return Decrypted{}, ErrTooLarge
	}

	name, content, encrypted, err := openOld(file.Bytes(), key, boundName)
	if err != nil {
		return Decrypted{}, err
	}

	defer clear(content)

	return save(ctx, &oldReader{Reader: bytes.NewReader(content), sum: sha256.Sum256(content)},
		Decrypted{FileName: name, Files: []string{path}, Old: true, Unencrypted: !encrypted}, options)
}

type oldReader struct {
	*bytes.Reader

	sum [sha256.Size]byte
}

// SHA256 returns the checksum of the content.
func (r *oldReader) SHA256() string { return hex.EncodeToString(r.sum[:]) }

// Signed returns false, because gocrypt had no signatures.
func (r *oldReader) Signed() bool { return false }

// Signer returns nothing for the same reason.
func (r *oldReader) Signer() string { return "" }

// Verified returns false for the same reason.
func (r *oldReader) Verified() bool { return false }

func openOld(data []byte, key *PrivateKey, boundName string) (name string, content []byte, encrypted bool, err error) {
	blocks := map[string][]byte{}
	data = bytes.TrimLeft(data, blank)

	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}

		if _, found := blocks[block.Type]; found {
			return "", nil, false, ErrDamaged
		}

		blocks[block.Type], data = block.Bytes, rest
	}

	meta, encrypted := blocks[oldMeta]
	body, hasBody := blocks[oldBody]

	switch {
	case !hasBody || blocks[oldName] == nil:
		return "", nil, false, ErrDamaged
	case !encrypted && key != nil:
		// It could have been put in the place of an encrypted file.
		return "", nil, false, fmt.Errorf("%w: %w", ErrFormat, ErrNotEncrypted)
	case !encrypted:
		return string(blocks[oldName]), body, false, nil
	case key == nil:
		return "", nil, false, fmt.Errorf("%w: a private key is needed", ErrKey)
	case key.rsa == nil:
		return "", nil, false, fmt.Errorf("%w: gocrypt made it, so it needs an RSA key", ErrKey)
	}

	secret, err := rsa.DecryptOAEP(sha256.New(), nil, key.rsa, meta, []byte(boundName))
	if err != nil || len(secret) != oldSecretSize {
		return "", nil, false, ErrKey
	}

	defer clear(secret)

	sealedName, err := base64.StdEncoding.DecodeString(string(blocks[oldName]))
	if err != nil {
		return "", nil, false, ErrDamaged
	}

	plainName, err := rsa.DecryptOAEP(sha256.New(), nil, key.rsa, sealedName, []byte(boundName))
	if err != nil {
		return "", nil, false, ErrDamaged
	}

	opener, err := newGCM(secret[:keySize])
	if err != nil {
		return "", nil, false, err
	}

	if content, err = opener.Open(nil, secret[oldNonceOffset:], body, nil); err != nil {
		return "", nil, false, ErrDamaged
	}

	return string(plainName), content, true, nil
}
