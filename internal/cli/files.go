package cli

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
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
	errStdin    = errors.New("only one thing can be from standard input")
	errNoSign   = errors.New("--passphrase-file is for the key of --sign")
	errSize     = errors.New("needs a size, such as 500K, 10M or 1G")
)

func (a *App) encrypt(ctx context.Context, args []string) error {
	var options cryptically.EncryptOptions

	flags := newFlags("encrypt")
	keyFile := flags.string("key", "k", "the public key `file` of the receiver")
	output := flags.string("output", "o", "the `directory` for the encrypted files (default: the current one)")
	extension := flags.string("extension", "e", "what the names of encrypted files end with, as `text` (default: .encoded)")
	split := flags.string("split", "s", "split into files of at most this `size`, such as 500K or 10M")
	signFile := flags.string("sign", "", "sign with this private key `file`, to prove that the files are from you")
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

	if err = checkEncrypt(files, *keyFile, *signFile, *passphraseFile); err != nil {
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

	key, err := a.publicKey(ctx, *keyFile)
	if err != nil {
		return err
	}

	if *signFile != "" {
		if options.Signer, err = a.signingKey(ctx, *signFile, *passphraseFile); err != nil {
			return err
		}
	}

	for _, file := range files {
		if err := a.encryptOne(ctx, file, key, options); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
	}

	return nil
}

func checkEncrypt(files []string, keyFile, signFile, passphraseFile string) error {
	if keyFile == "" {
		return errNoKey
	}

	if signFile == "" && passphraseFile != "" {
		return errNoSign
	}

	// A second use of standard input would find it empty, and encrypt nothing.
	paths := slices.Concat(files, []string{keyFile, signFile, passphraseFile})
	if first := slices.Index(paths, "-"); first >= 0 && slices.Contains(paths[first+1:], "-") {
		return errStdin
	}

	return nil
}

func (a *App) encryptOne(ctx context.Context, file string, key *cryptically.PublicKey, options cryptically.EncryptOptions) error {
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
		return err
	}

	a.print(oneLine(file) + "\n  sha256    " + result.SHA256 + "\n")

	for _, made := range result.Files {
		a.print("  made      " + oneLine(made) + "\n")
	}

	if result.Manifest != "" {
		a.print("  manifest  " + oneLine(result.Manifest) + " (decrypt this one, with all of the others beside it)\n")
	}

	return nil
}

func (a *App) decrypt(ctx context.Context, args []string) error {
	var options cryptically.DecryptOptions

	flags := newFlags("decrypt")
	keyFile := flags.string("key", "k", "your private key `file`")
	passphraseFile := passphraseFlag(flags)
	flags.StringVar(&options.Directory, "output", "", "the `directory` for the decrypted files (default: the current one)")
	flags.shorten("output", "o")
	flags.StringVar(&options.BoundName, "name", "", "the `name` that the encrypted file had, if it was renamed")
	flags.shorten("name", "n")
	flags.StringVar(&options.FileName, "as", "", "the `name` for the decrypted file, in place of its original name")
	signerFile := flags.string("signer", "", "the public key `file` of who has to have signed this, or it fails")
	limit := flags.string("max-size", "", "the most that a compressed file can expand to, as a `size` (default: "+defaultMaxSize+")")
	toStdout := flags.bool("stdout", "c", "write the content to standard output, not to a file")
	flags.BoolVar(&options.Overwrite, "force", false, "replace files that are already there")
	flags.shorten("force", "f")

	files, err := a.parseFiles(flags, args)
	if err != nil {
		return err
	}

	if len(files) > 1 && (*toStdout || options.BoundName != "" || options.FileName != "") {
		return fmt.Errorf("%w: %w", ErrUsage, errOneFile)
	}

	if options.MaxExpanded, err = parseSize(cmp.Or(*limit, defaultMaxSize)); err != nil {
		return fmt.Errorf("%w: --max-size %w", ErrUsage, err)
	}

	if *toStdout {
		options.Output = a.Stdout
	}

	if *signerFile != "" {
		if options.Signer, err = a.verifyingKey(ctx, *signerFile); err != nil {
			return err
		}
	}

	// Without a key, this can still open what gocrypt made without one.
	var key *cryptically.PrivateKey
	if *keyFile != "" {
		if key, err = a.privateKey(ctx, *keyFile, *passphraseFile); err != nil {
			return err
		}
	}

	// The sender chose the names of the files, so one could be the name of your key.
	options.Keep = []string{*keyFile, *passphraseFile, *signerFile}

	return a.decryptAll(ctx, files, key, options)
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

// decryptAll decrypts files, which can be all of the parts of split files in any order.
func (a *App) decryptAll(ctx context.Context, files []string, key *cryptically.PrivateKey, options cryptically.DecryptOptions) error {
	used := map[string]bool{}

	var parts []string

	for _, file := range files {
		if used[filepath.Clean(file)] {
			continue
		}

		result, err := decryptFile(ctx, file, key, options)
		if errors.Is(err, cryptically.ErrPart) {
			// Its manifest could be one of the others.
			parts = append(parts, file)

			continue
		}

		if err != nil {
			if key == nil && errors.Is(err, cryptically.ErrKey) {
				err = fmt.Errorf("%w: %w", ErrUsage, errNoKey)
			}

			if errors.Is(err, cryptically.ErrFileName) {
				err = fmt.Errorf("%w (choose another name with --as)", err)
			}

			return fmt.Errorf("%s: %w", file, err)
		}

		for _, path := range result.Files {
			used[filepath.Clean(path)] = true
		}

		a.showDecrypted(file, result)
	}

	for _, file := range parts {
		if !used[filepath.Clean(file)] {
			return fmt.Errorf("%s: %w", file, cryptically.ErrPart)
		}
	}

	return nil
}

func (a *App) showDecrypted(file string, result cryptically.Decrypted) {
	file = oneLine(file)
	text := file + "\n  sha256    " + result.SHA256

	if result.Verified {
		text += "\n  signed by " + result.Signer + " (checked)"
	}

	if result.Path != "" {
		a.print(text + "\n  made      " + oneLine(result.Path) + "\n")
	} else {
		a.warn(text)
	}

	if result.Signer != "" && !result.Verified {
		a.warn("note: " + file + " says that it is signed by " + result.Signer + ", and this was not checked (use --signer)")
	}

	if result.Unencrypted {
		a.warn("warning: " + file + " was not encrypted, so anyone could have read or changed it")
	} else if result.Old {
		a.warn("note: gocrypt made " + file + ". Encrypt it again to use the new format.")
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
	output := flags.string("output", "o", "the `directory` for the pictures (default: the current one)")
	force := flags.bool("force", "f", "replace files that are already there")

	files, err := a.parseFiles(flags, args)
	if err != nil {
		return err
	}

	for _, file := range files {
		if err := a.qrMakeOne(ctx, file, cmp.Or(*output, "."), *force); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
	}

	return nil
}

func (a *App) qrMakeOne(ctx context.Context, file, directory string, force bool) error {
	data, err := a.readInput(ctx, file, qr.MaxSize)
	if errors.Is(err, errTooLong) {
		return qr.ErrTooLarge
	} else if err != nil {
		return err
	}

	texts, err := qr.Split(data)
	if err != nil {
		return fmt.Errorf("make QR codes: %w", err)
	}

	group, err := atomicfile.Open(directory, force)
	if err != nil {
		return fmt.Errorf("make QR codes: %w", err)
	}

	defer group.Close()

	made := make([]string, len(texts))

	for i, text := range texts {
		if err := context.Cause(ctx); err != nil {
			return err //nolint:wrapcheck // Run looks for this cause
		}

		// The name of the file can be a secret, so the pictures do not have it. This is from the code.
		name := fmt.Sprintf("qr-%s-%03d.png", strings.ToLower(strings.Split(text, ":")[1][:8]), i+1)
		made[i] = oneLine(group.Path(name))

		picture, err := group.Create(name, atomicfile.Private)
		if err != nil {
			return fmt.Errorf("make QR codes: %w", err)
		}

		if err := errors.Join(qr.WritePNG(picture, text), picture.Close()); err != nil {
			return fmt.Errorf("make QR codes: %w", err)
		}
	}

	if err := group.Commit(); err != nil {
		return fmt.Errorf("make QR codes: %w", err)
	}

	a.print(oneLine(file) + "\n  made      " + strings.Join(made, "\n  made      ") + "\n")
	a.print("The pictures do not have the name of the file, which is needed to decrypt it: " + oneLine(filepath.Base(file)) + "\n")

	return nil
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

	var text bytes.Buffer

	for _, file := range files {
		scan, failed := a.readInput(ctx, file, maxScan)
		if failed != nil {
			return failed
		}

		text.Write(scan)
		text.WriteByte('\n')
	}

	data, err := qr.Join(text.String())
	if errors.Is(err, qr.ErrMixed) {
		return fmt.Errorf("join: %w (give it the text for one encrypted file at a time)", err)
	} else if err != nil {
		return fmt.Errorf("join: %w", err)
	}

	if err := atomicfile.Create(*output, data, atomicfile.Private, *force); err != nil {
		return fmt.Errorf("join: %w", err)
	}

	a.print("made  " + oneLine(*output) + "\n")

	return nil
}
