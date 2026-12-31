package cryptically

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/nehemming/cryptically/internal/atomicfile"
)

// maxManifest is more than a manifest with the most parts needs.
const maxManifest = 8 << 20

// DecryptOptions are the settings of [DecryptFile].
type DecryptOptions struct {
	// Directory is where to put the decrypted file. The default is the current directory.
	Directory string
	// BoundName is the name that the encrypted file had, without its extension, if that is not its
	// name now. For a manifest, it is the name of that.
	BoundName string
	// MaxExpanded limits what compressed content can expand to, in bytes. Zero means no limit.
	MaxExpanded int64
	// FileName replaces the original name, which the sender chose. It is needed if that is not safe to
	// use, or starts with a dot.
	FileName string
	// Signer is who has to have signed the file. If it is nil, a signature is not checked. So that a
	// key which failed to load is not taken for that, look at Decrypted.Verified too.
	Signer *VerifyingKey
	// Known are signers that are checked if there is no Signer, as in [ReaderOptions].
	Known []*VerifyingKey
	// Overwrite replaces a file that is already there, but never an encrypted file or a key.
	Overwrite bool
	// Keep are more files that must not be replaced, such as the one with the private key.
	Keep []string
	// Output gets the content instead of a file. If there is an error, it can have a part of it.
	Output io.Writer
}

// Decrypted says what [DecryptFile] did.
type Decrypted struct {
	// Path is the decrypted file, or "" if the content went to Output.
	Path string
	// FileName is the original name.
	FileName string
	// Files are the encrypted files that were read, with every part and the manifest.
	Files []string
	// SHA256 is the checksum of the content.
	SHA256 string
	// Signer is the fingerprint of whoever the file says has signed it, or "" if it is not signed. It
	// is certain only if Verified is set. Otherwise, anyone could have written it.
	Signer string
	// Verified says that a signer in the options signed the file for this key and name.
	Verified bool
	// Old says that gocrypt made the file.
	Old bool
	// Unencrypted says that gocrypt made the file without a key, so anyone could read or change it.
	Unencrypted bool
}

// DecryptFile decrypts a file. For a split file, give it the manifest, or any part if there is none.
// It also reads files that gocrypt made. The key can be nil only for one of those that is not encrypted.
//
// If there is a signature to check, Output gets nothing until that is known to be right. Until then, the
// content is in a temporary file, which is encrypted.
func DecryptFile(ctx context.Context, path string, key *PrivateKey, options DecryptOptions) (Decrypted, error) {
	directory, stem, extension := splitName(path)

	boundName := options.BoundName
	if boundName == "" {
		boundName = stem
	}

	first, err := openSource(path)
	if err != nil {
		return Decrypted{}, err
	}

	defer first.close()

	if isOld(first) {
		return decryptOld(ctx, path, first, key, boundName, options)
	}

	if first.form == formUnknown {
		return Decrypted{}, ErrFormat
	}

	if key == nil {
		return Decrypted{}, fmt.Errorf("%w: a private key is needed", ErrKey)
	}

	files, from := []string{path}, io.Reader(first)

	if first.form == formPart {
		if files, err = findParts(directory, stem, extension); err != nil {
			return Decrypted{}, err
		}

		if options.BoundName == "" {
			boundName = partName.FindStringSubmatch(stem)[1]
		}

		parts := &partReader{paths: files}
		defer parts.close()

		from = parts
	}

	reader, err := newReader(from, key, ReaderOptions{BoundName: boundName, MaxExpanded: options.MaxExpanded, Signer: options.Signer, Known: options.Known})
	if err != nil {
		return Decrypted{}, err
	}

	if reader.manifest {
		list, err := readManifest(ctx, reader)
		if err != nil {
			return Decrypted{}, err
		}

		return decryptParts(ctx, path, list, key, options)
	}

	return save(ctx, reader, Decrypted{FileName: reader.FileName(), Files: files}, options)
}

// findParts returns the parts of a file that has no manifest.
func findParts(directory, stem, extension string) ([]string, error) {
	match := partName.FindStringSubmatch(stem)
	if match == nil {
		return nil, ErrPart
	}

	var paths []string

	for number := 1; number <= maxParts; number++ {
		path := filepath.Join(directory, numberedName(match[1], number)+extension)
		if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
			break
		}

		paths = append(paths, path)
	}

	if given, err := strconv.Atoi(match[2]); err != nil || len(paths) < given {
		return nil, fmt.Errorf("%w: %s", ErrMissingPart, numberedName(match[1], len(paths)+1)+extension)
	}

	return paths, nil
}

func readManifest(ctx context.Context, from *Reader) (manifest, error) {
	var (
		list manifest
		data limitedBuffer
	)

	if err := copyAll(ctx, &data, from); err != nil {
		return list, fmt.Errorf("read manifest: %w", err)
	}

	if err := json.Unmarshal(data.data, &list); err != nil {
		return list, fmt.Errorf("read manifest: %w: %w", ErrFormat, err)
	}

	if list.Version < 1 || list.Version > manifestVersion || len(list.Parts) == 0 || len(list.Parts) > maxParts {
		return list, fmt.Errorf("read manifest: %w", ErrFormat)
	}

	// Whoever encrypted this chose the names, and they must not lead to another directory.
	seen := map[string]bool{}

	for _, part := range list.Parts {
		if err := checkFileName(part.Name); err != nil {
			return list, fmt.Errorf("read manifest: %w", err)
		}

		// Reading one large file many times would take hours. Some systems ignore the case of names.
		folded := strings.ToLower(part.Name)
		if seen[folded] {
			return list, fmt.Errorf("read manifest: %w: it has a part twice", ErrFormat)
		}

		seen[folded] = true
	}

	return list, nil
}

type limitedBuffer struct{ data []byte }

func (b *limitedBuffer) Write(data []byte) (int, error) {
	if len(b.data)+len(data) > maxManifest {
		return 0, ErrTooLarge
	}

	b.data = append(b.data, data...)

	return len(data), nil
}

// decryptParts decrypts what a manifest describes. The parts are in its directory.
func decryptParts(ctx context.Context, path string, list manifest, key *PrivateKey, options DecryptOptions) (Decrypted, error) {
	files := make([]string, len(list.Parts))

	// This finds every problem first, and can say which part has it.
	for i, part := range list.Parts {
		files[i] = filepath.Join(filepath.Dir(path), part.Name)
		if err := checkPart(ctx, files[i], part); err != nil {
			return Decrypted{}, err
		}
	}

	parts := &partReader{paths: files}
	defer parts.close()

	boundName := manifestBinding + list.BoundName
	if list.Version == 1 {
		boundName = list.BoundName
	}

	reader, err := NewReader(parts, key, ReaderOptions{BoundName: boundName, MaxExpanded: options.MaxExpanded, Signer: options.Signer, Known: options.Known})
	if err != nil {
		return Decrypted{}, err
	}

	// See manifestBinding for what could be wrong with it.
	if list.Version == 1 && reader.Signed() {
		return Decrypted{}, fmt.Errorf("%w: a manifest of the first version cannot have a signed file", ErrFormat)
	}

	return save(ctx, reader, Decrypted{FileName: reader.FileName(), Files: append([]string{path}, files...)}, options)
}

func checkPart(ctx context.Context, path string, part manifestPart) error {
	file, err := openRegular(path)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %s", ErrMissingPart, part.Name)
	} else if err != nil {
		return err
	}

	defer func() { _ = file.Close() }()

	info, err := file.Stat()
	if err != nil {
		return wrap("read part", err)
	}

	sum := sha256.New()

	if info.Size() == part.Size {
		if err = copyAll(ctx, sum, file); err != nil {
			return err
		}
	}

	if info.Size() == part.Size && hex.EncodeToString(sum.Sum(nil)) == part.SHA256 {
		return nil
	}

	// The checksum is of the text as it was made, and email can change where its lines end.
	same, err := isSameText(ctx, path, part)
	if err != nil {
		return err
	}

	if !same {
		return fmt.Errorf("%w: %s is not the part that the manifest describes", ErrDamaged, part.Name)
	}

	return nil
}

// source is an encrypted file, without the encoding if it is text.
type source struct {
	*bufio.Reader

	form   form
	file   *os.File
	isText bool
}

func openSource(path string) (*source, error) {
	file, err := openRegular(path)
	if err != nil {
		return nil, err
	}

	s := &source{Reader: bufio.NewReader(file), file: file}

	start, err := s.Peek(preambleSize)
	if err != nil && !errors.Is(err, io.EOF) {
		s.close()

		return nil, wrap("read", err)
	}

	if s.form = identify(start); s.form != formUnknown {
		return s, nil
	}

	if s.form, err = textForm(s.Reader); err != nil {
		s.close()

		return nil, err
	}

	if s.form != formUnknown {
		s.Reader, s.isText = bufio.NewReader(newTextReader(s.Reader)), true
	}

	return s, nil
}

func (s *source) close() { _ = s.file.Close() }

// partReader joins the parts of a split file. It opens one at a time.
type partReader struct {
	paths   []string
	current *source
}

func (r *partReader) Read(data []byte) (int, error) {
	for {
		if r.current == nil {
			if len(r.paths) == 0 {
				return 0, io.EOF
			}

			next, err := openSource(r.paths[0])
			if err != nil {
				return 0, err
			}

			if next.form != formPart {
				next.close()

				return 0, fmt.Errorf("%w: %s is not a part of a split file", ErrDamaged, filepath.Base(r.paths[0]))
			}

			_, _ = next.Discard(preambleSize) // it was peeked, so this cannot fail
			r.current, r.paths = next, r.paths[1:]
		}

		count, err := r.current.Read(data)
		if errors.Is(err, io.EOF) {
			r.close()

			err = nil
		}

		if count > 0 || err != nil || len(data) == 0 {
			return count, err
		}
	}
}

func (r *partReader) close() {
	if r.current != nil {
		r.current.close()
		r.current = nil
	}
}

// save writes decrypted content to where it should go.
func save(ctx context.Context, from checkedReader, result Decrypted, options DecryptOptions) (Decrypted, error) {
	if options.Output != nil {
		if err := output(ctx, options.Output, from, from.Signed() && (options.Signer != nil || len(options.Known) > 0), ""); err != nil {
			return Decrypted{}, err
		}

		result.SHA256, result.Signer = from.SHA256(), from.Signer()
		result.Verified = from.Verified()

		return result, nil
	}

	name, err := outputName(result, &options)
	if err != nil {
		return Decrypted{}, err
	}

	group, err := atomicfile.Open(options.Directory, options.Overwrite)
	if err != nil {
		return Decrypted{}, fmt.Errorf("decrypt: %w", err)
	}

	defer group.Close()

	// Decrypting can take long, and a key could have got this name since the first check.
	group.CheckOld = func(path string) error { return checkOld(path, group.Path(name), result, options) }

	file, err := group.CreateHidden(name, atomicfile.Private)
	if err != nil {
		return Decrypted{}, fmt.Errorf("decrypt: %w", err)
	}

	// Decrypting can take long, and content must not be left if the system ends the program. So if the
	// file has a name already, it gets the content only at the end.
	if err := output(ctx, file, from, !file.IsHidden(), options.Directory); err != nil {
		return Decrypted{}, err
	}

	if err := errors.Join(file.Close(), context.Cause(ctx)); err != nil {
		return Decrypted{}, err
	}

	result.Path, result.SHA256, result.Signer = group.Path(name), from.SHA256(), from.Signer()
	result.Verified = from.Verified()

	return result, wrap("decrypt", group.Commit())
}

// output copies decrypted content. If it is held, nothing is written until all of it is checked.
// Until then, it is encrypted, in a temporary file in the directory.
func output(ctx context.Context, to io.Writer, from io.Reader, hold bool, directory string) error {
	if !hold {
		return copyAll(ctx, to, from)
	}

	held, err := newSpool(directory)
	if err != nil {
		return err
	}

	defer held.close()

	if err := copyAll(ctx, held, from); err != nil {
		return err
	}

	return held.copyTo(ctx, to)
}

// outputName returns the name for decrypted content, once it is sure that this is safe to use.
func outputName(result Decrypted, options *DecryptOptions) (string, error) {
	if options.Directory == "" {
		options.Directory = "."
	}

	name, err := result.FileName, error(nil)

	if options.FileName != "" {
		name = options.FileName
		err = checkFileName(name)
	} else {
		err = CheckReceivedName(name)
	}

	if err != nil {
		return "", err
	}

	path := filepath.Join(options.Directory, name)

	return name, checkOld(path, path, result, *options)
}

// checkOld reports a file that must not be replaced. It can have another name for a moment, so the name
// for messages is separate.
func checkOld(path, name string, result Decrypted, options DecryptOptions) error {
	target, err := os.Stat(path)
	if err != nil {
		return nil //nolint:nilerr // there is nothing to replace
	}

	for _, path := range slices.Concat(result.Files, options.Keep) {
		if used, err := os.Stat(path); err == nil && os.SameFile(target, used) {
			return fmt.Errorf("%w: %s", ErrInUse, path)
		}
	}

	if options.Overwrite && target.Mode().IsRegular() {
		return checkPrecious(path, name)
	}

	return nil
}

// checkPrecious reports a key or an encrypted file. The sender chooses the name of decrypted
// content, and it could be that of a private key, or of an encrypted file that is still to be read.
func checkPrecious(path, name string) error {
	file, err := openSource(path)
	if err != nil {
		return err
	}

	defer file.close()

	if file.form != formUnknown || isOld(file) {
		return fmt.Errorf("%w: %s", ErrPrecious, name)
	}

	start, err := io.ReadAll(io.LimitReader(file, maxKeySearch))
	if err != nil {
		return wrap("read", err)
	}

	defer clear(start)

	if keyMark.Match(start) {
		return fmt.Errorf("%w: %s", ErrPrecious, name)
	}

	return nil
}

// maxKeySearch is how much of a file is searched for a key. Certificates or notes can be before it.
const maxKeySearch = 1 << 20

// keyMark finds keys of this program, OpenSSL, SSH, PGP, PuTTY and age. For SSH, that includes the lists of
// keys that can log in, and of known computers.
var keyMark = regexp.MustCompile(`---- ?BEGIN [A-Z0-9 ]*(PRIVATE|PUBLIC) KEY|PuTTY-User-Key-File-|` +
	`(ssh|ecdsa)-[a-z0-9@.-]+ AAAA|AGE-(SECRET-KEY|PLUGIN)-|\bage1[a-z0-9]{58}`)

type checkedReader interface {
	io.Reader
	SHA256() string
	Signed() bool
	Signer() string
	Verified() bool
}
