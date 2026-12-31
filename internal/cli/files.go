package cli

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/nehemming/cryptically"
	"github.com/nehemming/cryptically/internal/atomicfile"
	"github.com/nehemming/cryptically/internal/config"
	"github.com/nehemming/cryptically/qr"
)

// defaultMaxSize stops a small crafted file from filling the disk.
const defaultMaxSize = "10G"

const maxScan = 16 << 20

var (
	errNoKey    = errors.New("--key is needed")
	errOneFile  = errors.New("--name, --as and --stdout are for one file at a time")
	errNoOutput = errors.New("--output is needed")
	errNoParts  = errors.New("--manifest needs the parts too, such as parts/*.encoded")
	errForceSet = errors.New("--force is not for codes with a manifest, so use an empty directory")
	errOpen     = errors.New("--unencrypted is for files without a key, so it cannot be used with one")
	errSameName = errors.New("two of these files have the same name, so one would replace the other")
	errStdin    = errors.New("only one thing can be from standard input")
	errNoSign   = errors.New("--passphrase-file is for the key of --sign")
	errReadBack = errors.New("a picture could not be read back, so nothing was made")
	errSize     = errors.New("needs a size, such as 500K, 10M or 1G")
)

func (a *App) encrypt(ctx context.Context, args []string) error {
	var options cryptically.EncryptOptions

	flags := newFlags("encrypt")
	keyFile := flags.string("key", "k", "the public key of the receiver: a `file`, or its name in the key folder")
	output := flags.string("output", "o", "the `directory` for the encrypted files (default: the current one)")
	extension := flags.string("extension", "e", "what the names of encrypted files end with, as `text` (default: .encoded)")
	split := flags.string("split", "s", "split into files of at most this `size`, such as 500K or 10M")
	signFile := flags.string("sign", "", "sign with this private key, to prove that the files are from you: a `file`, or its name in the key folder")
	passphraseFile := flags.string("passphrase-file", "p", "read the passphrase of the signing key from a `file`, or - for standard input")
	flags.BoolVar(&options.Random, "random", false, "use random names, which are then needed to decrypt")
	flags.shorten("random", "r")
	flags.StringVar(&options.Prefix, "prefix", "", "start random names with this `text`")
	flags.BoolVar(&options.Compress, "compress", false, "make the content smaller first")
	flags.shorten("compress", "z")
	flags.BoolVar(&options.Text, "text", false, "write letters and digits, to paste into a message")
	flags.shorten("text", "t")
	flags.BoolVar(&options.Overwrite, "force", false, "replace files that are already there")
	flags.shorten("force", "f")

	files, err := a.parseFiles(flags, args)
	if err != nil {
		return err
	}

	if err = checkEncrypt(files, *keyFile, *signFile, *passphraseFile, options.Random); err != nil {
		return fmt.Errorf("%w: %w", ErrUsage, err)
	}

	settings, err := config.Load()
	if err != nil {
		return err
	}

	options.Directory, options.Extension = *output, cmp.Or(*extension, settings.Extension)

	if *split != "" {
		if options.PartSize, err = parseSize(*split); err != nil {
			return fmt.Errorf("%w: --split %w", ErrUsage, err)
		}
	}

	options.Keep = append(slices.Clone(files), *passphraseFile)

	key, err := a.encryptKeys(ctx, store{settings.Keys}, *keyFile, *signFile, *passphraseFile, &options)
	if err != nil {
		return err
	}

	for _, file := range files {
		made, err := a.encryptOne(ctx, file, key, options)
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}

		options.Keep = append(options.Keep, made...)
	}

	return nil
}

// encryptKeys reads the key of the receiver, and the key to sign with if there is one. With --force, one
// of these could be replaced, so it adds them to the files to keep.
func (a *App) encryptKeys(ctx context.Context, keys store, keyFile, signFile, passphraseFile string, options *cryptically.EncryptOptions) (*cryptically.PublicKey, error) {
	keyFile, err := keys.find(keyFile, "", publicSuffix)
	if err != nil {
		return nil, err
	}

	if signFile, err = keys.find(signFile, signingInfix, privateSuffix); err != nil {
		return nil, err
	}

	options.Keep = append(options.Keep, keyFile, signFile)

	key, err := a.publicKey(ctx, keyFile)
	if err != nil || signFile == "" {
		return key, err
	}

	options.Signer, err = a.signingKey(ctx, signFile, passphraseFile)

	return key, err
}

func checkEncrypt(files []string, keyFile, signFile, passphraseFile string, random bool) error {
	if keyFile == "" {
		return errNoKey
	}

	if signFile == "" && passphraseFile != "" {
		return errNoSign
	}

	if !random {
		names := map[string]bool{}

		for _, file := range files {
			name := strings.ToLower(filepath.Base(file))
			if names[name] {
				return fmt.Errorf("%w: %s", errSameName, filepath.Base(file))
			}

			names[name] = true
		}
	}

	// A second use of standard input would find it empty, and encrypt nothing.
	paths := slices.Concat(files, []string{keyFile, signFile, passphraseFile})
	if first := slices.Index(paths, "-"); first >= 0 && slices.Contains(paths[first+1:], "-") {
		return errStdin
	}

	return nil
}

func (a *App) encryptOne(ctx context.Context, file string, key *cryptically.PublicKey, options cryptically.EncryptOptions) ([]string, error) {
	var (
		result cryptically.Encrypted
		err    error
	)

	if file == "-" {
		result, err = cryptically.Encrypt(ctx, a.input(ctx), "stdin", key, options)
	} else {
		result, err = cryptically.EncryptFile(ctx, file, key, options)
	}

	if err != nil {
		return nil, err
	}

	a.print(oneLine(file) + "\n  sha256    " + result.SHA256 + "\n")

	for _, made := range result.Files {
		a.print("  made      " + oneLine(made) + "\n")
	}

	if result.Manifest != "" {
		a.print("  manifest  " + oneLine(result.Manifest) + " (decrypt this one, with all of the others beside it)\n")
	}

	return result.Files, nil
}

func (a *App) decrypt(ctx context.Context, args []string) error {
	var options cryptically.DecryptOptions

	flags := newFlags("decrypt")
	keyFile := flags.string("key", "k", "your private key: a `file`, or its name in the key folder (default: the key there that fits)")
	passphraseFile := passphraseFlag(flags)
	flags.StringVar(&options.Directory, "output", "", "the `directory` for the decrypted files (default: the current one)")
	flags.shorten("output", "o")
	flags.StringVar(&options.BoundName, "name", "", "the `name` that the encrypted file had, if it was renamed")
	flags.shorten("name", "n")
	flags.StringVar(&options.FileName, "as", "", "the `name` for the decrypted file, in place of its original name")
	signerFile := flags.string("signer", "", "the public key of who has to have signed this, or it fails: a `file`, or its name in the key folder")
	limit := flags.string("max-size", "", "the most that a compressed file can expand to, as a `size` (default: "+defaultMaxSize+")")
	toStdout := flags.bool("stdout", "c", "write the content to standard output, not to a file")
	flags.BoolVar(&options.Overwrite, "force", false, "replace files that are already there")
	flags.shorten("force", "f")
	open := flags.bool("unencrypted", "", "read files that gocrypt made without a key, which anyone could have written")

	files, err := a.parseFiles(flags, args)
	if err != nil {
		return err
	}

	one := *toStdout || options.BoundName != "" || options.FileName != ""
	if err = checkDecrypt(files, one, *open, *keyFile+*signerFile+*passphraseFile != ""); err != nil {
		return fmt.Errorf("%w: %w", ErrUsage, err)
	}

	if options.MaxExpanded, err = parseSize(cmp.Or(*limit, defaultMaxSize)); err != nil {
		return fmt.Errorf("%w: --max-size %w", ErrUsage, err)
	}

	if *toStdout {
		shown := newScreen(a.Stdout)
		defer shown.end()

		options.Output = shown
	}

	return a.decryptWith(ctx, files, *keyFile, *signerFile, *passphraseFile, *open, options)
}

func checkDecrypt(files []string, one, unencrypted, keys bool) error {
	if unencrypted && keys {
		return errOpen
	}

	if len(files) > 1 && one {
		return errOneFile
	}

	return nil
}

// decryptWith finds the keys, and decrypts files with them.
func (a *App) decryptWith(ctx context.Context, files []string, keyFile, signerFile, passphraseFile string, unencrypted bool, options cryptically.DecryptOptions) error {
	keys, err := openStore()
	if err != nil {
		return err
	}

	if keyFile, err = keys.find(decryptKey(keyFile), "", privateSuffix); err != nil {
		return err
	}

	if signerFile, err = keys.find(signerFile, signingInfix, publicSuffix); err != nil {
		return err
	}

	known, names := a.signers(ctx, keys)
	options.Known = known

	if signerFile != "" {
		if options.Signer, err = a.verifyingKey(ctx, signerFile); err != nil {
			return err
		}
	}

	open, err := a.opener(ctx, keys, keyFile, passphraseFile, unencrypted)
	if err != nil {
		return err
	}

	// The sender chose the names of the files, so one could be the name of your key.
	options.Keep = append(keys.files(), keyFile, passphraseFile, signerFile)
	options.Keep = append(options.Keep, files...)

	return a.decryptAll(ctx, files, open, names, options)
}

// opener decrypts a file, and returns the name of the key if it was found in the key folder.
type opener func(ctx context.Context, file string, options cryptically.DecryptOptions) (cryptically.Decrypted, string, error)

func (a *App) opener(ctx context.Context, keys store, keyFile, passphraseFile string, unencrypted bool) (opener, error) {
	if unencrypted {
		return func(ctx context.Context, file string, options cryptically.DecryptOptions) (cryptically.Decrypted, string, error) {
			result, err := cryptically.DecryptFile(ctx, file, nil, options)

			return result, "", err
		}, nil
	}

	if keyFile == "" {
		ring, err := a.keyring(ctx, keys, passphraseFile)
		if err != nil {
			return nil, err
		}

		return ring.decrypt, nil
	}

	key, err := a.privateKey(ctx, keyFile, passphraseFile)
	if err != nil {
		return nil, err
	}

	return func(ctx context.Context, file string, options cryptically.DecryptOptions) (cryptically.Decrypted, string, error) {
		result, err := decryptFile(ctx, file, key, options)

		return result, "", err
	}, nil
}

// decryptFile accepts a name with its extension too. Nothing says whether it has one, so this tries both.
func decryptFile(ctx context.Context, file string, key *cryptically.PrivateKey, options cryptically.DecryptOptions) (cryptically.Decrypted, error) {
	result, err := cryptically.DecryptFile(ctx, file, key, options)
	if extension := filepath.Ext(options.BoundName); extension != "" && errors.Is(err, cryptically.ErrKey) {
		options.BoundName = strings.TrimSuffix(options.BoundName, extension)

		return cryptically.DecryptFile(ctx, file, key, options)
	}

	return result, err
}

// decryptAll decrypts files, which can be all of the parts of split files in any order. The names are
// those of the signers in the key folder.
func (a *App) decryptAll(ctx context.Context, files []string, open opener, names map[string]string, options cryptically.DecryptOptions) error {
	used := map[string]bool{}

	var parts []string

	for _, file := range files {
		if used[filepath.Clean(file)] {
			continue
		}

		result, keyName, err := open(ctx, file, options)
		if errors.Is(err, cryptically.ErrPart) {
			// Its manifest could be one of the others.
			parts = append(parts, file)

			continue
		}

		if err != nil {
			if errors.Is(err, cryptically.ErrFileName) {
				err = fmt.Errorf("%w (choose another name with --as)", err)
			} else if errors.Is(err, cryptically.ErrNotEncrypted) {
				err = fmt.Errorf("%w (use --unencrypted if you trust it)", err)
			}

			return fmt.Errorf("%s: %w", file, err)
		}

		// Two files can have the same original name. With --force, the second would replace the first.
		if result.Path != "" {
			options.Keep = append(options.Keep, result.Path)
		}

		for _, path := range result.Files {
			used[filepath.Clean(path)] = true
		}

		a.showDecrypted(file, keyName, names, result)
	}

	for _, file := range parts {
		if !used[filepath.Clean(file)] {
			return fmt.Errorf("%s: %w", file, cryptically.ErrPart)
		}
	}

	return nil
}

func (a *App) showDecrypted(file, keyName string, names map[string]string, result cryptically.Decrypted) {
	file = oneLine(file)
	text := file + "\n  sha256    " + result.SHA256

	if keyName != "" {
		text += "\n  key       " + oneLine(keyName)
	}

	if result.Verified {
		who := result.Signer
		if name, found := names[who]; found {
			who = oneLine(name) + ", " + who
		}

		text += "\n  signed by " + who + " (checked)"
	} else if result.Signer == "" {
		text += "\n  not signed"
	}

	if result.Path != "" {
		a.print(text + "\n  made      " + oneLine(result.Path) + "\n")
	} else {
		a.warn(text)
	}

	if result.Signer != "" && !result.Verified {
		a.warn("note: " + file + " says that it is signed by " + result.Signer + ", and this was not checked (use --signer, or key add)")
	}

	if result.Unencrypted {
		a.warn("warning: " + file + " was not encrypted, so anyone could have read or changed it")
	} else if result.Old {
		a.warn("note: gocrypt made " + file + ". Its original name was not protected, so somebody could have changed that. Encrypt it again to use the new format.")
	}
}

// parseSize reads a number of bytes, with K, M or G for multiples of 1024.
func parseSize(text string) (int64, error) {
	unit := int64(1)
	number := strings.ToUpper(text)

	for i, letter := range []string{"K", "M", "G"} {
		if rest, found := strings.CutSuffix(number, letter); found {
			unit, number = 1<<(10*(i+1)), rest

			break
		}
	}

	size, err := strconv.ParseInt(number, 10, 64)
	if err != nil || size <= 0 || size > math.MaxInt64/unit {
		return 0, errSize
	}

	return size * unit, nil
}

// qrMake makes the pictures for each file.
func (a *App) qrMake(ctx context.Context, args []string) error {
	flags := newFlags("qr make")
	manifest := flags.string("manifest", "m", "the manifest `file` of a split file: make one series for it and its parts, and start with it")
	output := flags.string("output", "o", "the `directory` for the pictures (default: the current one)")
	force := flags.bool("force", "f", "replace files that are already there")

	files, err := a.parseFiles(flags, args)
	if err != nil {
		return err
	}

	if *manifest != "" {
		return a.qrMakeSet(ctx, *manifest, files, cmp.Or(*output, "."), *force)
	}

	for _, file := range files {
		if err := a.qrMakeOne(ctx, file, cmp.Or(*output, "."), *force); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
	}

	return nil
}

func (a *App) readForQR(ctx context.Context, file string) ([]byte, error) {
	data, err := a.readInput(ctx, file, qr.MaxSize)
	if errors.Is(err, errTooLong) {
		return nil, qr.ErrTooLarge
	}

	return data, err
}

func (a *App) qrMakeOne(ctx context.Context, file, directory string, force bool) error {
	data, err := a.readForQR(ctx, file)
	if err != nil {
		return err
	}

	texts, err := qr.Split(data)
	if err != nil {
		return fmt.Errorf("make QR codes: %w", err)
	}

	made, err := drawCodes(ctx, texts, codeNames(texts), directory, force)
	if err != nil {
		return err
	}

	a.print(oneLine(file) + "\n  made      " + strings.Join(made, "\n  made      ") + "\n")
	a.print("The pictures do not have the name of the file, which is needed to decrypt it: " + oneLine(filepath.Base(file)) + "\n")

	return nil
}

// qrMakeSet makes one series of pictures for a manifest and its parts. The manifest is first. It can be
// among the parts too, so that a pattern can name all of them.
func (a *App) qrMakeSet(ctx context.Context, manifest string, files []string, directory string, force bool) error {
	first, err := a.readForQR(ctx, manifest)
	if err != nil {
		return fmt.Errorf("%s: %w", manifest, err)
	}

	var (
		parts []qr.Part
		size  int
	)

	seen := map[string]bool{}

	for _, file := range files {
		if seen[filepath.Clean(file)] || sameFile(manifest, file) {
			continue
		}

		seen[filepath.Clean(file)] = true

		data, failed := a.readForQR(ctx, file)
		if failed != nil {
			return fmt.Errorf("%s: %w", file, failed)
		}

		if size += len(data); size > qr.MaxSize {
			return fmt.Errorf("make QR codes: %w", qr.ErrTooLarge)
		}

		parts = append(parts, qr.Part{Name: filepath.Base(file), Data: data})
	}

	if len(parts) == 0 {
		return fmt.Errorf("%w: %w", ErrUsage, errNoParts)
	}

	texts, count, err := qr.SplitSet(first, parts)
	if err != nil {
		return fmt.Errorf("make QR codes: %w", err)
	}

	made, err := drawCodes(ctx, texts, codeNames(texts), directory, force)
	if err != nil {
		return err
	}

	a.print(fmt.Sprintf("%s and %d parts\n  made      %s\n", oneLine(manifest), len(parts), strings.Join(made, "\n  made      ")))
	a.print(fmt.Sprintf("The manifest is in the first codes, up to number %d.\n", count))
	a.print("The pictures do not have the name of the manifest, which is needed to decrypt it: " + oneLine(filepath.Base(manifest)) + "\n")

	return nil
}

func sameFile(a, b string) bool {
	first, firstErr := os.Stat(a)
	second, secondErr := os.Stat(b)

	return firstErr == nil && secondErr == nil && os.SameFile(first, second)
}

// codeNames returns a file name for each code. The name of the file that they are of can be a secret, so
// the pictures do not have it. This is from the code.
func codeNames(texts []string) []string {
	names := make([]string, len(texts))
	for i, text := range texts {
		names[i] = fmt.Sprintf("qr-%s-%03d.png", strings.ToLower(strings.Split(text, ":")[1][:8]), i+1)
	}

	return names
}

// drawCodes makes a picture for each text, and returns their paths. It reads every picture again before
// any of them gets its name.
func drawCodes(ctx context.Context, texts, names []string, directory string, force bool) ([]string, error) {
	group, err := atomicfile.Open(directory, force)
	if err != nil {
		return nil, fmt.Errorf("make QR codes: %w", err)
	}

	defer group.Close()

	made := make([]string, len(texts))

	for i, text := range texts {
		if err := context.Cause(ctx); err != nil {
			return nil, err //nolint:wrapcheck // Run looks for this cause
		}

		made[i] = oneLine(group.Path(names[i]))

		var picture bytes.Buffer
		if err := qr.WritePNG(&picture, text); err != nil {
			return nil, fmt.Errorf("make QR codes: %w", err)
		}

		if again, err := qr.ReadPNG(picture.Bytes()); err != nil || again != text {
			return nil, fmt.Errorf("make QR codes: %w", errReadBack)
		}

		file, err := group.Create(names[i], atomicfile.Private)
		if err != nil {
			return nil, fmt.Errorf("make QR codes: %w", err)
		}

		_, err = file.Write(picture.Bytes())
		if err = errors.Join(err, file.Close()); err != nil {
			return nil, fmt.Errorf("make QR codes: %w", err)
		}
	}

	if err := group.Commit(); err != nil {
		return nil, fmt.Errorf("make QR codes: %w", err)
	}

	return made, nil
}

// readCodes returns the text of codes, from pictures of them or from text files.
func (a *App) readCodes(ctx context.Context, files []string) (string, error) {
	var text strings.Builder

	for _, file := range files {
		scan, err := a.readInput(ctx, file, maxScan)
		if err != nil {
			return "", err
		}

		if qr.IsPNG(scan) {
			code, err := qr.ReadPNG(scan)
			if err != nil {
				return "", fmt.Errorf("%s: %w (for a photo, or a tilted or skewed image, use a QR code reader, and give its text)", file, err)
			}

			scan = []byte(code)
		}

		text.Write(scan)
		text.WriteByte('\n')
	}

	return text.String(), nil
}

// qrJoin makes the file again from text.
func (a *App) qrJoin(ctx context.Context, args []string) error {
	flags := newFlags("qr join")
	output := flags.string("output", "o", "the `file` to make, with the name that the encrypted file had")
	force := flags.bool("force", "f", "replace a file that is already there")

	files, err := a.parseFiles(flags, args)
	if err != nil {
		return err
	}

	if *output == "" {
		return fmt.Errorf("%w: %w", ErrUsage, errNoOutput)
	}

	text, err := a.readCodes(ctx, files)
	if err != nil {
		return err
	}

	data, parts, err := qr.JoinSet(text)
	if errors.Is(err, qr.ErrMixed) {
		return fmt.Errorf("join: %w (give it the text for one encrypted file at a time)", err)
	} else if errors.Is(err, qr.ErrShare) {
		return fmt.Errorf("join: %w (use cryptically key join)", err)
	} else if err != nil {
		return fmt.Errorf("join: %w", err)
	}

	if len(parts) > 0 {
		return a.saveSet(ctx, *output, data, parts, *force)
	}

	if err := atomicfile.Create(*output, data, atomicfile.Private, *force); err != nil {
		return fmt.Errorf("join: %w", err)
	}

	a.print("made  " + oneLine(*output) + "\n")

	return nil
}

// saveSet writes a manifest, and the parts beside it. Whoever made the codes chose the names of the
// parts, so this never replaces a file, which could be a key.
func (a *App) saveSet(ctx context.Context, path string, manifest []byte, parts []qr.Part, force bool) error {
	if force {
		return fmt.Errorf("%w: %w", ErrUsage, errForceSet)
	}

	group, err := atomicfile.Open(filepath.Dir(path), false)
	if err != nil {
		return fmt.Errorf("join: %w", err)
	}

	defer group.Close()

	text := "manifest  " + oneLine(path) + " (decrypt this one)\n"

	for i, part := range slices.Concat([]qr.Part{{Name: filepath.Base(path), Data: manifest}}, parts) {
		if err := context.Cause(ctx); err != nil {
			return err //nolint:wrapcheck // Run looks for this cause
		}

		if i > 0 {
			if err := cryptically.CheckReceivedName(part.Name); err != nil {
				return fmt.Errorf("join: %w", err)
			}

			text += "part      " + oneLine(group.Path(part.Name)) + "\n"
		}

		file, err := group.Create(part.Name, atomicfile.Private)
		if err != nil {
			return fmt.Errorf("join: %w", err)
		}

		_, err = file.Write(part.Data)
		if err = errors.Join(err, file.Close()); err != nil {
			return fmt.Errorf("join: %w", err)
		}
	}

	if err := group.Commit(); err != nil {
		return fmt.Errorf("join: %w", err)
	}

	a.print(text)

	return nil
}
