package cryptically

import (
	"bufio"
	"bytes"
	"compress/flate"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
)

// ReaderOptions are the settings of a [Reader].
type ReaderOptions struct {
	// BoundName is the name that the content was encrypted with.
	BoundName string
	// MaxExpanded limits what compressed content can expand to, in bytes. Zero means no limit. A small
	// file can expand to a thousand times its size.
	MaxExpanded int64
	// Signer is who has to have signed the content. If it is nil, a signature is not checked. As with
	// everything else about the content, this is known only once Read returns [io.EOF].
	Signer *VerifyingKey
	// Known are signers that are checked if there is no Signer. If the content says that it is from one
	// of them, their signature has to be right. It can be from somebody else, or not signed.
	Known []*VerifyingKey
}

// Reader decrypts a stream.
type Reader struct {
	fileName string
	manifest bool
	signed   bool
	body     io.Reader // without the checksum, and expanded
	tail     *tailReader
	rest     *bufio.Reader // what follows compressed content, which has to be nothing
	sum      hash.Hash
	limit    int64 // what can still be read, or below zero for no limit
	err      error

	key      *PrivateKey
	options  ReaderOptions
	verified bool
}

// NewReader returns a reader that decrypts another. It reads the start of that, and returns [ErrKey]
// if the key or the name is wrong. For a file that is split into parts, use [DecryptFile].
func NewReader(from io.Reader, key *PrivateKey, options ReaderOptions) (*Reader, error) {
	r, err := newReader(from, key, options)
	if err == nil && r.manifest {
		return nil, ErrManifest
	}

	return r, err
}

func newReader(from io.Reader, key *PrivateKey, options ReaderOptions) (*Reader, error) {
	buffered := bufio.NewReaderSize(from, chunkSize+tagSize+1)

	contentKey, err := openHeader(buffered, key, options.BoundName)
	if err != nil {
		return nil, err
	}

	defer clear(contentKey)

	opener, err := newGCM(contentKey)
	if err != nil {
		return nil, err
	}

	r := &Reader{sum: sha256.New(), limit: -1, key: key, options: options}

	return r, r.describe(&chunkReader{from: buffered, opener: opener}, options)
}

// openHeader returns the key for the content.
func openHeader(from io.Reader, key *PrivateKey, boundName string) ([]byte, error) {
	header := make([]byte, preambleSize, preambleSize+key.public.encapsulationSize()+macSize)
	if err := readAll(from, header, ErrFormat); err != nil {
		return nil, err
	}

	what := identify(header)

	switch {
	case what == formUnknown:
		return nil, ErrFormat
	case what == formPart:
		return nil, ErrPart
	case what != formOf(key.public.kind):
		return nil, fmt.Errorf("%w: it was encrypted for a key of another type, and this one is %s", ErrKey, key.public.kind)
	}

	header = append(header, make([]byte, key.public.encapsulationSize()+macSize)...)
	if err := readAll(from, header[preambleSize:], ErrKey); err != nil {
		return nil, err
	}

	signed, mac := header[:len(header)-macSize], header[len(header)-macSize:]
	info := binding(what, boundName)

	secret, err := key.decapsulate(signed[preambleSize:], info)
	if err != nil {
		return nil, err
	}

	defer clear(secret)

	macKey, contentKey, err := deriveKeys(secret, header[:saltSize], info)
	if err != nil {
		return nil, err
	}

	if !hmac.Equal(mac, headerMAC(macKey, signed)) {
		return nil, ErrKey
	}

	return contentKey, nil
}

// readAll fills data, and returns the error "short" if there is not enough.
func readAll(from io.Reader, data []byte, short error) error {
	_, err := io.ReadFull(from, data)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return short
	}

	if err != nil {
		return fmt.Errorf("read: %w", err)
	}

	return nil
}

// describe reads what comes before the content, and gets ready for that.
func (r *Reader) describe(from io.Reader, options ReaderOptions) error {
	start := make([]byte, descriptionSize)
	if err := readAll(from, start, ErrDamaged); err != nil {
		return err
	}

	name := make([]byte, binary.BigEndian.Uint16(start[2:]))
	if err := readAll(from, name, ErrDamaged); err != nil {
		return err
	}

	r.fileName = string(name)
	r.tail = &tailReader{from: from, size: sha256.Size}
	r.body = r.tail

	if start[0] == kindSigned {
		r.signed = true
		r.tail.size += signerSize + signatureSize
	} else if options.Signer != nil && start[0] == kindFile {
		return ErrUnsigned
	}

	if start[0] > kindSigned || start[1] > compressionDeflate {
		return fmt.Errorf("%w: a later version of cryptically made it", ErrFormat)
	}

	r.manifest = start[0] == kindManifest

	if start[1] == compressionDeflate {
		r.rest = bufio.NewReader(r.tail)
		r.body = flate.NewReader(r.rest)

		if options.MaxExpanded > 0 {
			r.limit = options.MaxExpanded
		}
	}

	return nil
}

// FileName returns the original name of the file. The sender chose it, so check it before use.
func (r *Reader) FileName() string { return r.fileName }

// SHA256 returns the checksum of what was read, in hexadecimal.
func (r *Reader) SHA256() string { return hex.EncodeToString(r.sum.Sum(nil)) }

// Signed reports whether the content has a signature, which can still be wrong.
func (r *Reader) Signed() bool { return r.signed }

// Signer returns the fingerprint of whoever the content says has signed it, or "" if it is not signed.
// It is known only once Read has returned [io.EOF]. Unless [Reader.Verified] is true, nothing has checked
// this, and anyone could have written it.
func (r *Reader) Signer() string {
	if len(r.tail.held) <= sha256.Size {
		return ""
	}

	return showFingerprint(r.tail.held[sha256.Size:][:signerSize])
}

// Verified reports whether the signature was checked with a key from [ReaderOptions], and is right.
func (r *Reader) Verified() bool { return r.verified }

// Read returns decrypted content. The error is [io.EOF] only if all of it was there and unchanged.
func (r *Reader) Read(data []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}

	count, err := r.body.Read(data)
	_, _ = r.sum.Write(data[:count]) // never fails

	if r.limit >= 0 {
		if r.limit -= int64(count); r.limit < 0 {
			r.err = ErrTooLarge

			return 0, r.err
		}
	}

	var corrupt flate.CorruptInputError

	switch {
	case errors.Is(err, io.EOF):
		r.err = r.finish()
	case errors.As(err, &corrupt), errors.Is(err, io.ErrUnexpectedEOF):
		r.err = ErrDamaged
	default:
		r.err = err
	}

	return count, r.err
}

// finish checks the end of the content, and returns io.EOF if it is right.
func (r *Reader) finish() error {
	if r.rest != nil {
		if _, err := r.rest.ReadByte(); err == nil {
			return ErrDamaged // something follows the compressed content
		} else if !errors.Is(err, io.EOF) {
			return err //nolint:wrapcheck // from the chunk reader
		}
	}

	sum := r.sum.Sum(nil)
	if !bytes.Equal(r.tail.held[:sha256.Size], sum) {
		return ErrDamaged
	}

	if signer := r.signer(); signer != nil && !r.manifest {
		who, signature := r.tail.held[sha256.Size:][:signerSize], r.tail.held[sha256.Size+signerSize:]
		if !bytes.Equal(who, signer.digest()) {
			return fmt.Errorf("%w: it says that it is from %s", ErrSignature, showFingerprint(who))
		}

		if !signer.verify(signedMessage(who, r.key.public, r.options.BoundName, r.fileName, sum), signature) {
			return ErrSignature
		}

		r.verified = true
	}

	return io.EOF
}

// signer returns the key to check the signature with, or nil.
func (r *Reader) signer() *VerifyingKey {
	if r.options.Signer != nil || len(r.tail.held) <= sha256.Size {
		return r.options.Signer
	}

	for _, known := range r.options.Known {
		if bytes.Equal(r.tail.held[sha256.Size:][:signerSize], known.digest()) {
			return known
		}
	}

	return nil
}

// tailReader returns everything except the checksum and signature at the end, which it holds back.
type tailReader struct {
	from io.Reader
	size int // of the end
	held []byte
	// buffer has what was read and not returned yet. Its last bytes could be the end.
	buffer []byte
	ended  bool
}

func (r *tailReader) Read(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}

	for !r.ended && len(r.buffer) <= r.size {
		next := make([]byte, chunkSize)
		count, err := r.from.Read(next)
		r.buffer = append(r.buffer, next[:count]...)

		if errors.Is(err, io.EOF) {
			if len(r.buffer) < r.size {
				return 0, ErrDamaged
			}

			r.ended = true
			r.held = r.buffer[len(r.buffer)-r.size:]
		} else if err != nil {
			return 0, err //nolint:wrapcheck // from the chunk reader
		}
	}

	ready := r.buffer[:len(r.buffer)-r.size]
	if len(ready) == 0 {
		return 0, io.EOF
	}

	count := copy(data, ready)
	r.buffer = r.buffer[count:]

	return count, nil
}

// chunkReader decrypts chunks. It returns nothing from a chunk that is not authentic.
type chunkReader struct {
	from   *bufio.Reader
	opener cipher.AEAD
	buffer []byte
	number uint64
	ended  bool
}

func (r *chunkReader) Read(data []byte) (int, error) {
	if len(r.buffer) == 0 {
		if r.ended {
			return 0, io.EOF
		}

		if err := r.next(); err != nil {
			return 0, err
		}
	}

	count := copy(data, r.buffer)
	r.buffer = r.buffer[count:]

	return count, nil
}

func (r *chunkReader) next() error {
	// One byte more shows whether this is the last chunk.
	sealed, err := r.from.Peek(chunkSize + tagSize + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read: %w", err)
	}

	r.ended = len(sealed) <= chunkSize+tagSize
	sealed = sealed[:min(len(sealed), chunkSize+tagSize)]

	// No chunk is empty, so there is only one way to write any content.
	if len(sealed) <= tagSize {
		return ErrDamaged
	}

	r.buffer, err = r.opener.Open(nil, chunkNonce(r.number, r.ended), sealed, nil)
	if err != nil {
		return ErrDamaged
	}

	r.number++
	_, _ = r.from.Discard(len(sealed)) // it was peeked, so this cannot fail

	return nil
}
