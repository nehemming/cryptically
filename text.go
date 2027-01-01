package cryptically

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
)

// noise is what email programs and editors add to text: line ends, spaces, the bytes of a non-breaking
// space and of a byte order mark, and the sign for a quotation. Base64 has none of these, and the
// encryption finds every real change, so leaving them out is safe.
const noise = " \t\r\n>\u00a0\ufeff"

func withoutNoise(data []byte) []byte {
	kept := data[:0]

	for _, one := range data {
		if !isNoise(one) {
			kept = append(kept, one)
		}
	}

	return kept
}

func isNoise(one byte) bool {
	for i := range len(noise) {
		if noise[i] == one {
			return true
		}
	}

	return false
}

// newTextReader decodes base64 text.
func newTextReader(from io.Reader) io.Reader {
	return &textReader{base64.NewDecoder(base64.StdEncoding.Strict(), &quietReader{from: from})}
}

// quietReader leaves out the noise. It does not accept much of it in one place, because reading that
// could not be canceled.
//
// It also refuses anything after the padding, which the decoder does not always do.
type quietReader struct {
	from     io.Reader
	noise    int
	isPadded bool
}

const maxNoise = 1 << 20

func (r *quietReader) Read(data []byte) (int, error) {
	for {
		count, err := r.from.Read(data)
		r.noise += count

		clean := withoutNoise(data[:count])
		if !r.isValid(clean) {
			return 0, ErrDamaged
		}

		if count = len(clean); count > 0 || err != nil || len(data) == 0 {
			r.noise = 0

			return count, err //nolint:wrapcheck // the decoder needs io.EOF as it is
		}

		if r.noise > maxNoise {
			return 0, ErrDamaged
		}
	}
}

// isValid reports whether only padding follows the first padding, if there was any.
func (r *quietReader) isValid(data []byte) bool {
	for _, one := range data {
		if one == '=' {
			r.isPadded = true
		} else if r.isPadded {
			return false
		}
	}

	return true
}

// textReader reports text that is not valid as damage.
type textReader struct{ from io.Reader }

func (r *textReader) Read(data []byte) (int, error) {
	count, err := r.from.Read(data)

	var corrupt base64.CorruptInputError
	if errors.As(err, &corrupt) || errors.Is(err, io.ErrUnexpectedEOF) {
		err = ErrDamaged
	}

	return count, err
}

// newTextWriter encodes base64 text in lines. Closing it does not end the last line.
func newTextWriter(to io.Writer) io.WriteCloser {
	return base64.NewEncoder(base64.StdEncoding, &lineWriter{to: to})
}

// isSameText reports whether a file is the text of a part, although its lines are not as they were made.
func isSameText(ctx context.Context, path string, part manifestPart) (bool, error) {
	file, err := openSource(path)
	if err != nil {
		return false, err
	}

	defer file.close()

	if !file.isText {
		return false, nil
	}

	sum := sha256.New()
	limited := &limitedWriter{to: sum, room: part.Size}
	text := newTextWriter(limited)

	err = copyAll(ctx, text, file)
	if err == nil {
		err = text.Close()
	}

	if err == nil {
		_, err = limited.Write([]byte("\n"))
	}

	if errors.Is(err, ErrDamaged) || errors.Is(err, ErrTooLarge) {
		return false, nil
	}

	return limited.room == 0 && hex.EncodeToString(sum.Sum(nil)) == part.SHA256, err
}

// limitedWriter refuses more than there is room for.
type limitedWriter struct {
	to   io.Writer
	room int64
}

func (w *limitedWriter) Write(data []byte) (int, error) {
	if int64(len(data)) > w.room {
		return 0, ErrTooLarge
	}

	w.room -= int64(len(data))

	return w.to.Write(data) //nolint:wrapcheck // from a checksum, which never fails
}

// textForm says what the start of a file is if it is text.
func textForm(start *bufio.Reader) (form, error) {
	const size = 4096 // all that a bufio.Reader holds

	peeked, err := start.Peek(size)
	if err != nil && !errors.Is(err, io.EOF) {
		return formUnknown, wrap("read", err)
	}

	clean := withoutNoise(append([]byte(nil), peeked...))

	length := base64.StdEncoding.EncodedLen(preambleSize)
	if len(clean) < length {
		return formUnknown, nil
	}

	decoded, err := base64.StdEncoding.Strict().DecodeString(string(clean[:length]))
	if err != nil {
		return formUnknown, nil //nolint:nilerr // then it is not text
	}

	return identify(decoded), nil
}
