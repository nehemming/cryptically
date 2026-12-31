package cryptically

import (
	"compress/flate"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
)

var errClosed = errors.New("write after close")

// WriterOptions are the settings of a [Writer].
type WriterOptions struct {
	// BoundName is needed to decrypt the content. For a file, it is the name without the extension.
	BoundName string
	// FileName is the original name, which is encrypted with the content.
	FileName string
	// Compress makes the content smaller first, with DEFLATE, the method of zip files. The size of the
	// result then depends on the content, so do not use this if an attacker can choose a part of it.
	Compress bool
	// Signer proves who encrypted the content, if it is not nil.
	Signer *SigningKey

	manifest bool
}

// Writer encrypts what is written to it.
type Writer struct {
	chunks   *chunkWriter
	compress *flate.Writer
	sum      hash.Hash
	err      error

	to      *PublicKey
	options WriterOptions
}

// NewWriter returns a writer that encrypts for the owner of a key, and writes the result to another.
// The result is complete only after Close, which does not close the other writer.
func NewWriter(to io.Writer, key *PublicKey, options WriterOptions) (*Writer, error) {
	if err := checkFileName(options.FileName); err != nil {
		return nil, err
	}

	what := formOf(key.kind)
	header := newPreamble(what)
	info := binding(what, options.BoundName)

	encapsulated, secret, err := key.encapsulate(info)
	if err != nil {
		return nil, err
	}

	defer clear(secret)

	macKey, contentKey, err := deriveKeys(secret, header[:saltSize], info)
	if err != nil {
		return nil, err
	}

	defer clear(contentKey)

	header = append(header, encapsulated...)
	if _, err = to.Write(append(header, headerMAC(macKey, header)...)); err != nil {
		return nil, fmt.Errorf("write: %w", err)
	}

	sealer, err := newGCM(contentKey)
	if err != nil {
		return nil, err
	}

	w := &Writer{chunks: &chunkWriter{to: to, sealer: sealer, buffer: make([]byte, 0, chunkSize+tagSize)}, sum: sha256.New(), to: key, options: options}
	description := []byte{kindFile, compressionNone}

	if options.manifest {
		description[0] = kindManifest
	} else if options.Signer != nil {
		description[0] = kindSigned
	}

	if options.Compress {
		description[1] = compressionDeflate

		if w.compress, err = flate.NewWriter(w.chunks, flate.BestCompression); err != nil {
			return nil, fmt.Errorf("start compression: %w", err)
		}
	}

	description = binary.BigEndian.AppendUint16(description, uint16(len(options.FileName))) //nolint:gosec // checkFileName limits it
	if _, err = w.chunks.Write(append(description, options.FileName...)); err != nil {
		return nil, err
	}

	return w, nil
}

// Write encrypts data.
func (w *Writer) Write(data []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}

	_, _ = w.sum.Write(data) // never fails

	var written int
	if w.compress != nil {
		written, w.err = w.compress.Write(data)
	} else {
		written, w.err = w.chunks.Write(data)
	}

	return written, w.err
}

// Close writes the end, without which the content cannot be decrypted.
func (w *Writer) Close() error {
	if w.err != nil {
		return w.err
	}

	w.err = errClosed

	if w.compress != nil {
		if err := w.compress.Close(); err != nil {
			return fmt.Errorf("compress: %w", err)
		}
	}

	end := w.sum.Sum(nil)

	if signer := w.options.Signer; signer != nil && !w.options.manifest {
		who := signer.public.digest()

		signature, err := signer.sign(signedMessage(who, w.to, w.options.BoundName, w.options.FileName, end))
		if err != nil {
			return err
		}

		end = slices.Concat(end, who, signature)
	}

	if _, err := w.chunks.Write(end); err != nil {
		return err
	}

	return w.chunks.seal(true)
}

// SHA256 returns the checksum of what was written, in hexadecimal.
func (w *Writer) SHA256() string { return hex.EncodeToString(w.sum.Sum(nil)) }

// chunkWriter encrypts in chunks. It holds back a full chunk until there is more, because the last
// one is marked.
type chunkWriter struct {
	to     io.Writer
	sealer cipher.AEAD
	buffer []byte
	number uint64
}

func (w *chunkWriter) Write(data []byte) (int, error) {
	written := 0

	for len(data) > 0 {
		if len(w.buffer) == chunkSize {
			if err := w.seal(false); err != nil {
				return written, err
			}
		}

		count := min(len(data), chunkSize-len(w.buffer))
		w.buffer = append(w.buffer, data[:count]...)
		data = data[count:]
		written += count
	}

	return written, nil
}

func (w *chunkWriter) seal(last bool) error {
	sealed := w.sealer.Seal(w.buffer[:0], chunkNonce(w.number, last), w.buffer, nil)
	w.number++
	w.buffer = w.buffer[:0]

	if _, err := w.to.Write(sealed); err != nil {
		return fmt.Errorf("write: %w", err)
	}

	return nil
}
