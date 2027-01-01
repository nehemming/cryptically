package cryptically

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/nehemming/cryptically/internal/atomicfile"
)

const (
	// MinPartSize is the smallest size for the parts of a split file.
	MinPartSize = 1 << 10

	maxParts = 10000

	manifestVersion = 2

	// manifestBinding is before the name in a manifest, for what the parts are bound to. No file name can
	// have a zero byte. Without this, somebody could list an ordinary signed file as a part, in a manifest
	// of their own with another name.
	manifestBinding = "manifest\x00"

	// Text has lines of this many characters, which are this many bytes.
	lineLength = 64
	lineBytes  = 48
)

// EncryptOptions are the settings of [EncryptFile].
type EncryptOptions struct {
	// Directory is where to put the encrypted file. The default is the current directory.
	Directory string
	// Extension is what its name ends with. The default is [DefaultExtension].
	Extension string
	// Random gives the encrypted file a random name in place of its own. The name is needed to
	// decrypt it, so it is a second secret.
	Random bool
	// Prefix is the start of a random name.
	Prefix string
	// Compress makes the content smaller before it is encrypted.
	Compress bool
	// Text makes files of letters and digits, for example to paste into a message.
	Text bool
	// PartSize splits the result into files of at most this many bytes, or is 0 for one file. With
	// Random, a manifest has the order of the parts, and nothing can be decrypted without it.
	PartSize int64
	// Signer proves who encrypted the file, if it is not nil.
	Signer *SigningKey
	// Overwrite replaces files that are already there.
	Overwrite bool
	// Keep are files that must not be replaced, such as others that are still to be encrypted.
	Keep []string
}

func (o EncryptOptions) check() (EncryptOptions, error) {
	if o.Directory == "" {
		o.Directory = "."
	}

	if o.PartSize != 0 && o.PartSize < MinPartSize {
		return o, fmt.Errorf("%w: a part needs at least %d bytes", ErrOptions, MinPartSize)
	}

	if o.Prefix != "" {
		if !o.Random {
			return o, fmt.Errorf("%w: only a random name can have a prefix", ErrOptions)
		}

		if err := checkFileName(o.Prefix); err != nil {
			return o, err
		}
	}

	var err error
	o.Extension, err = checkExtension(o.Extension)

	return o, err
}

// Encrypted says what [EncryptFile] made.
type Encrypted struct {
	// Files are the paths of the encrypted file, or of its parts in order.
	Files []string
	// Manifest is the path of the manifest, or "" if there is none.
	Manifest string
	// SHA256 is the checksum of the original content. Decrypting shows it again.
	SHA256 string
}

// manifest is the content of a manifest file, which is encrypted like any other file.
type manifest struct {
	Version int `json:"version"`
	// BoundName is what the parts are bound to. It is random and is nowhere else.
	BoundName string         `json:"boundName"`
	Parts     []manifestPart `json:"parts"`
}

type manifestPart struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// EncryptFile encrypts a file with a public key. It leaves the original as it is.
func EncryptFile(ctx context.Context, path string, key *PublicKey, options EncryptOptions) (Encrypted, error) {
	file, err := openRegular(path)
	if err != nil {
		return Encrypted{}, err
	}

	defer func() { _ = file.Close() }()

	return Encrypt(ctx, file, filepath.Base(path), key, options)
}

// Encrypt is like [EncryptFile] for content that is not in a file. The file name is the one that
// decrypting gives it.
func Encrypt(ctx context.Context, from io.Reader, fileName string, key *PublicKey, options EncryptOptions) (Encrypted, error) {
	options, err := options.check()
	if err != nil {
		return Encrypted{}, err
	}

	group, err := atomicfile.Open(options.Directory, options.Overwrite)
	if err != nil {
		return Encrypted{}, fmt.Errorf("encrypt: %w", err)
	}

	defer group.Close()

	out := &partWriter{group: group, options: options, stem: fileName}
	boundName := fileName

	switch {
	case options.Random && options.PartSize != 0:
		boundName = randomName("")
	case options.Random:
		out.stem = randomName(options.Prefix)
		boundName = out.stem
	}

	bound := boundName
	if options.Random && options.PartSize != 0 {
		bound = manifestBinding + boundName
	}

	writer, err := NewWriter(out, key, WriterOptions{BoundName: bound, FileName: fileName, Compress: options.Compress, Signer: options.Signer})
	if err != nil {
		return Encrypted{}, err
	}

	if err := copyAll(ctx, writer, from); err != nil {
		return Encrypted{}, err
	}

	if err := errors.Join(writer.Close(), out.finish()); err != nil {
		return Encrypted{}, err
	}

	if err := out.checkOlderParts(); err != nil {
		return Encrypted{}, err
	}

	result := Encrypted{SHA256: writer.SHA256()}
	for _, part := range out.parts {
		result.Files = append(result.Files, group.Path(part.Name))
	}

	if options.Random && options.PartSize != 0 {
		name, err := writeManifest(group, key, options, manifest{Version: manifestVersion, BoundName: boundName, Parts: out.parts})
		if err != nil {
			return Encrypted{}, err
		}

		result.Manifest = group.Path(name)
	}

	if err := checkKept(slices.Concat(result.Files, []string{result.Manifest}), options.Keep); err != nil {
		return Encrypted{}, err
	}

	// Nothing has its name before this, so stopping now leaves nothing.
	if err := context.Cause(ctx); err != nil {
		return Encrypted{}, err //nolint:wrapcheck // the caller sees its own cause
	}

	return result, wrap("encrypt", group.Commit())
}

// checkKept reports a new file that would replace one of those to keep. It asks the system whether they
// are the same, because names that differ can be the same file.
func checkKept(made, keep []string) error {
	for _, path := range made {
		target, err := os.Stat(path)
		if err != nil {
			continue // there is nothing to replace
		}

		for _, kept := range keep {
			if used, err := os.Stat(kept); err == nil && os.SameFile(target, used) {
				return fmt.Errorf("%w: %s", ErrInUse, kept)
			}
		}
	}

	return nil
}

// writeManifest encrypts the list of parts. The manifest is an ordinary encrypted file with a random
// name, so it does not show that the parts belong together.
func writeManifest(group *atomicfile.Group, key *PublicKey, options EncryptOptions, list manifest) (string, error) {
	data, err := json.Marshal(list)
	if err != nil {
		return "", fmt.Errorf("write manifest: %w", err)
	}

	options.PartSize = 0
	out := &partWriter{group: group, options: options, stem: randomName(options.Prefix)}

	writer, err := NewWriter(out, key, WriterOptions{BoundName: out.stem, FileName: "manifest", Compress: true, manifest: true})
	if err != nil {
		return "", err
	}

	_, err = writer.Write(data)
	if err = errors.Join(err, writer.Close(), out.finish()); err != nil {
		return "", err
	}

	return out.parts[0].Name, nil
}

// partWriter writes files of a limited size.
type partWriter struct {
	group   *atomicfile.Group
	options EncryptOptions
	stem    string
	parts   []manifestPart

	file *atomicfile.File
	text io.WriteCloser // encodes for the file, or nil
	sum  hash.Hash
	size int64 // what was written to the file
	room int64 // what still fits, before it is encoded
}

func (w *partWriter) Write(data []byte) (int, error) {
	written := 0

	for len(data) > 0 {
		if w.file == nil || w.options.PartSize != 0 && w.room == 0 {
			if err := w.next(); err != nil {
				return written, err
			}
		}

		count := len(data)
		if w.options.PartSize != 0 {
			count = int(min(int64(count), w.room))
		}

		if err := w.write(data[:count]); err != nil {
			return written, err
		}

		data = data[count:]
		written += count
	}

	return written, nil
}

// next starts another file.
func (w *partWriter) next() error {
	if err := w.finish(); err != nil {
		return err
	}

	if len(w.parts) == maxParts {
		return fmt.Errorf("%w: this would make more than %d parts, so choose a larger size", ErrOptions, maxParts)
	}

	stem := w.stem

	switch {
	case w.options.PartSize != 0 && w.options.Random:
		stem = randomName(w.options.Prefix)
	case w.options.PartSize != 0:
		stem = numberedName(w.stem, len(w.parts)+1)
	}

	name := stem + w.options.Extension

	if err := checkFileName(name); err != nil {
		return err
	}

	file, err := w.group.Create(name, atomicfile.Private)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}

	w.file, w.sum, w.size, w.room = file, sha256.New(), 0, w.options.PartSize
	w.parts = append(w.parts, manifestPart{Name: name})

	if w.options.Text {
		w.text = newTextWriter(writerFunc(w.raw))
		w.room = w.options.PartSize / (lineLength + 1) * lineBytes
	}

	if w.options.PartSize != 0 {
		return w.write(newPreamble(formPart))
	}

	return nil
}

// checkOlderParts finds a numbered part from another time that would seem to belong to these.
func (w *partWriter) checkOlderParts() error {
	if w.options.PartSize == 0 || w.options.Random {
		return nil
	}

	path := w.group.Path(numberedName(w.stem, len(w.parts)+1) + w.options.Extension)
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%w: %s is from an earlier split into more parts, so remove those first", ErrOlderPart, path)
	}

	return nil
}

func (w *partWriter) write(data []byte) error {
	w.room -= int64(len(data))

	var err error
	if w.text != nil {
		_, err = w.text.Write(data)
	} else {
		_, err = w.raw(data)
	}

	return err
}

func (w *partWriter) raw(data []byte) (int, error) {
	_, _ = w.sum.Write(data) // never fails
	w.size += int64(len(data))

	count, err := w.file.Write(data)
	if err != nil {
		return count, fmt.Errorf("write: %w", err)
	}

	return count, nil
}

// finish ends the current file.
func (w *partWriter) finish() error {
	if w.file == nil {
		return nil
	}

	if w.text != nil {
		err := w.text.Close()
		if err == nil {
			_, err = w.raw([]byte("\n"))
		}

		if err != nil {
			return err
		}
	}

	part := &w.parts[len(w.parts)-1]
	part.Size, part.SHA256 = w.size, hex.EncodeToString(w.sum.Sum(nil))
	file := w.file
	w.file, w.text = nil, nil

	return wrap("encrypt", file.Close())
}

type writerFunc func(data []byte) (int, error)

func (f writerFunc) Write(data []byte) (int, error) { return f(data) }

// lineWriter breaks text into lines. The end of the last line is up to the caller.
type lineWriter struct {
	to     io.Writer
	column int
}

func (w *lineWriter) Write(data []byte) (int, error) {
	written := 0

	for len(data) > 0 {
		if w.column == lineLength {
			if _, err := w.to.Write([]byte("\n")); err != nil {
				return written, err //nolint:wrapcheck // from partWriter
			}

			w.column = 0
		}

		count := min(len(data), lineLength-w.column)
		if _, err := w.to.Write(data[:count]); err != nil {
			return written, err //nolint:wrapcheck // from partWriter
		}

		data = data[count:]
		w.column += count
		written += count
	}

	return written, nil
}

// openRegular opens a file. Anything else, such as a pipe, could wait forever.
func openRegular(path string) (*os.File, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("find file: %w", err)
	}

	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not an ordinary file", ErrOptions, path)
	}

	file, err := os.Open(path) //nolint:gosec // the caller chooses the path
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}

	return file, nil
}

// copyAll copies until the end, or until the context is canceled.
func copyAll(ctx context.Context, to io.Writer, from io.Reader) error {
	buffer := make([]byte, chunkSize)
	defer clear(buffer)

	for {
		if err := context.Cause(ctx); err != nil {
			return err //nolint:wrapcheck // the caller sees its own cause
		}

		count, err := from.Read(buffer)
		if _, failed := to.Write(buffer[:count]); failed != nil {
			return failed //nolint:wrapcheck // the writers wrap it
		}

		if errors.Is(err, io.EOF) {
			return nil
		}

		if err != nil {
			return wrap("read", err)
		}
	}
}

func wrap(doing string, err error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", doing, err)
	}

	return nil
}
