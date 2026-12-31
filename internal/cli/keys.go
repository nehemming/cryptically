package cli

import (
	"bytes"
	"cmp"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/nehemming/cryptically"
	"github.com/nehemming/cryptically/internal/atomicfile"
	"github.com/nehemming/cryptically/internal/config"
	"github.com/nehemming/cryptically/internal/interrupt"
)

const (
	privateSuffix = "_private.pem"
	publicSuffix  = "_public.pem"
	// signingInfix makes "me_signing_private.pem", so that a person can have both kinds with one name.
	signingInfix = "_signing"
)

// secretKey is a private key of either kind, and publicKey belongs to one.
type secretKey interface {
	MarshalPEM() ([]byte, error)
	Protect(passphrase []byte) ([]byte, error)
}

type publicKey interface {
	MarshalText() ([]byte, error)
	Fingerprint() string
}

type keyPair struct {
	secret secretKey
	shared publicKey
}

// newPair takes the result of making or reading a key of either kind.
func newPair[Public publicKey, Secret interface {
	secretKey
	Public() Public
}](key Secret, err error) (keyPair, error) {
	if err != nil {
		return keyPair{}, err
	}

	return keyPair{key, key.Public()}, nil
}

var errSigningType = errors.New("--signing and --type cannot be used together")

var errMore = errors.New("something follows the key in this file, and would be lost, so move it to another file first")

// keygen makes key pairs. It never replaces a key, because nothing could be decrypted with the new one.
func (a *App) keygen(ctx context.Context, args []string) error {
	flags := newFlags("keygen")
	kind := flags.string("type", "t", "the `type` of key: pq (post-quantum, the default) or rsa")
	protect := flags.bool("passphrase", "", "protect the private key with a passphrase, and ask for it")
	file := flags.string("passphrase-file", "p", "protect the private key with the passphrase in a `file`, or - for standard input")
	signing := flags.bool("signing", "", "make keys for signatures: NAME_signing_private.pem and NAME_signing_public.pem")

	stored := flags.bool("store", "", "put the keys in the key folder, to use them by name")

	names, err := a.parse(flags, args, 1, -1)
	if err != nil {
		return err
	}

	if *signing && *kind != "" {
		return fmt.Errorf("%w: %w", ErrUsage, errSigningType)
	}

	settings, err := config.Load()
	if err != nil {
		return err
	}

	keyType, err := cryptically.ParseKeyType(cmp.Or(*kind, settings.KeyType))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUsage, err)
	}

	generate, infix := func() (keyPair, error) { return newPair(cryptically.GenerateKey(keyType)) }, ""
	if *signing {
		generate, infix = func() (keyPair, error) { return newPair(cryptically.GenerateSigningKey()) }, signingInfix
	}

	// A passphrase is optional, so this uses one only if an option asks for that.
	var passphrase []byte
	if *protect || *file != "" {
		if passphrase, err = a.newPassphrase(ctx, *file, true); err != nil {
			return err
		}
	}

	defer clear(passphrase)

	if *stored {
		if names, err = (store{settings.Keys}).places(names); err != nil {
			return err
		}
	}

	for _, name := range names {
		if err := a.makePair(ctx, name+infix, generate, passphrase); err != nil {
			return err
		}
	}

	return nil
}

// changedPassphrase returns the new passphrase for a key, or nil to remove it.
func (a *App) changedPassphrase(ctx context.Context, remove bool, file string) ([]byte, error) {
	if !remove {
		return a.newPassphrase(ctx, file, false)
	}

	if file != "" {
		return nil, fmt.Errorf("%w: %w", ErrUsage, errBoth)
	}

	return nil, nil
}

func (a *App) makePair(ctx context.Context, name string, generate func() (keyPair, error), passphrase []byte) error {
	group, err := atomicfile.Open(filepath.Dir(name), false)
	if err != nil {
		return fmt.Errorf("make key: %w", err)
	}

	defer group.Close()

	base := filepath.Base(name)

	private, err := group.Create(base+privateSuffix, atomicfile.Private)
	if err != nil {
		return fmt.Errorf("make key: %w", err)
	}

	public, err := group.Create(base+publicSuffix, atomicfile.Public)
	if err != nil {
		return fmt.Errorf("make key: %w", err)
	}

	// An RSA key can take seconds.
	key, err := interrupt.Wait(ctx, generate)
	if err != nil {
		return fmt.Errorf("make key: %w", err)
	}

	privateText, err := privateText(key.secret, passphrase)
	if err != nil {
		return err
	}

	defer clear(privateText)

	publicText, err := key.shared.MarshalText()
	if err != nil {
		return fmt.Errorf("make key: %w", err)
	}

	_, privateErr := private.Write(privateText)
	_, publicErr := public.Write(publicText)

	if err := errors.Join(privateErr, publicErr, private.Close(), public.Close(), context.Cause(ctx)); err != nil {
		return fmt.Errorf("make key: %w", err)
	}

	if err := group.Commit(); err != nil {
		return fmt.Errorf("make key: %w", err)
	}

	protection := "no passphrase"
	if passphrase != nil {
		protection = "protected by a passphrase"
	}

	a.print(fmt.Sprintf("private key  %s (%s; keep this secret, and keep a copy)\npublic key   %s (give this to others)\n%s  %s\n",
		oneLine(name+privateSuffix), protection, oneLine(name+publicSuffix), "fingerprint", key.shared.Fingerprint()))

	return nil
}

func privateText(key secretKey, passphrase []byte) ([]byte, error) {
	var (
		text []byte
		err  error
	)

	if passphrase == nil {
		text, err = key.MarshalPEM()
	} else {
		text, err = key.Protect(passphrase)
	}

	if err != nil {
		return nil, fmt.Errorf("make key: %w", err)
	}

	return text, nil
}

// keyShow shows what keys are. It needs the passphrase of a private key, because nothing outside the
// protection says which key it is.
func (a *App) keyShow(ctx context.Context, args []string) error {
	flags := newFlags("key show")
	file := passphraseFlag(flags)

	paths, err := a.parseFiles(flags, args)
	if err != nil {
		return err
	}

	keys, err := openStore()
	if err != nil {
		return err
	}

	for _, path := range paths {
		// The public key does not need a passphrase, so look for that first.
		found, err := keys.find(path, "", publicSuffix)
		if errors.Is(err, errNoStored) {
			found, err = keys.find(path, "", privateSuffix)
		}

		if err != nil {
			return err
		}

		kind, key, err := a.anyKey(ctx, found, *file)
		if err != nil {
			return err
		}

		a.print(fmt.Sprintf("%s\n  %s\n  %s\n", oneLine(path), kind+describeKey(key), key.Fingerprint()))
	}

	return nil
}

func describeKey(key publicKey) string {
	if key, ok := key.(*cryptically.PublicKey); ok {
		return " key, " + key.Type().String() + " (" + key.Type().Algorithm() + ")"
	}

	return " key for signatures (" + cryptically.SigningAlgorithm + ")"
}

// anyKey returns the public part of a key of any kind. It reads the file once, which can be standard input.
func (a *App) anyKey(ctx context.Context, path, passphraseFile string) (kind string, key publicKey, err error) {
	data, err := a.readKeyData(ctx, path)
	if err != nil {
		return "", nil, err
	}

	defer clear(data)

	return a.identifyKey(ctx, data, path, passphraseFile)
}

// identifyKey is like anyKey, for a file that was read already.
func (a *App) identifyKey(ctx context.Context, data []byte, path, passphraseFile string) (kind string, key publicKey, err error) {
	if public, failed := cryptically.ParsePublicKey(data); failed == nil {
		return "public", public, nil
	}

	if verifying, failed := cryptically.ParseVerifyingKey(data); failed == nil {
		return "public", verifying, nil
	}

	pair, err := openKey(ctx, a, data, path, passphraseFile, parseSecret)

	return "private", pair.shared, err
}

// anySecret reads a private key, or a key that signs.
func (a *App) anySecret(ctx context.Context, path, passphraseFile string) (keyPair, error) {
	return readKey(ctx, a, path, passphraseFile, parseSecret)
}

func parseSecret(data, passphrase []byte) (keyPair, error) {
	pair, err := newPair(cryptically.ParsePrivateKey(data, passphrase))
	if errors.Is(err, cryptically.ErrKeyFormat) {
		if signing, failed := newPair(cryptically.ParseSigningKey(data, passphrase)); failed == nil {
			return signing, nil
		}
	}

	return pair, err
}

func passphraseFlag(flags *flagSet) *string {
	return flags.string("passphrase-file", "p", "read the passphrase of the private key from a `file`, or - for standard input")
}

// keyPublic makes the public key again.
func (a *App) keyPublic(ctx context.Context, args []string) error {
	flags := newFlags("key public")
	file := passphraseFlag(flags)

	paths, err := a.parse(flags, args, 1, 1)
	if err != nil {
		return err
	}

	keys, err := openStore()
	if err != nil {
		return err
	}

	path, err := keys.find(paths[0], "", privateSuffix)
	if err != nil {
		return err
	}

	key, err := a.anySecret(ctx, path, *file)
	if err != nil {
		return err
	}

	text, err := key.shared.MarshalText()
	if err != nil {
		return fmt.Errorf("write public key: %w", err)
	}

	a.print(string(text))

	return nil
}

// keyPassphrase protects a private key again. This also brings a key from gokeygen up to date.
func (a *App) keyPassphrase(ctx context.Context, args []string) error {
	flags := newFlags("key passphrase")
	file := passphraseFlag(flags)
	newFile := flags.string("new-passphrase-file", "", "read the new passphrase from a `file`, or - for standard input")
	open := flags.bool("no-passphrase", "", "remove the protection")

	paths, err := a.parse(flags, args, 1, 1)
	if err != nil {
		return err
	}

	keys, err := openStore()
	if err != nil {
		return err
	}

	path, err := keys.find(paths[0], "", privateSuffix)
	if err != nil {
		return err
	}

	// Replace the file itself, and not a link to it.
	if path, err = filepath.EvalSymlinks(path); err != nil {
		return fmt.Errorf("find key: %w", err)
	}

	if err = a.checkOnlyKey(ctx, path); err != nil {
		return err
	}

	key, err := a.anySecret(ctx, path, *file)
	if err != nil {
		return err
	}

	passphrase, err := a.changedPassphrase(ctx, *open, *newFile)
	if err != nil {
		return err
	}

	defer clear(passphrase)

	text, err := privateText(key.secret, passphrase)
	if err != nil {
		return err
	}

	defer clear(text)

	if err := context.Cause(ctx); err != nil {
		return err //nolint:wrapcheck // Run looks for this cause
	}

	if err := atomicfile.Create(path, text, atomicfile.Private, true); err != nil {
		return fmt.Errorf("change passphrase: %w", err)
	}

	a.print("Changed " + oneLine(path) + ". Copies of the old file still open with the old passphrase.\n")

	return nil
}

// checkOnlyKey reports a file that has more than a key in it, which would be lost.
func (a *App) checkOnlyKey(ctx context.Context, path string) error {
	data, err := a.readInput(ctx, path, maxKeyFile)
	if err != nil {
		return err
	}

	defer clear(data)

	if _, rest := pem.Decode(data); len(bytes.TrimSpace(rest)) > 0 && len(rest) < len(data) {
		return fmt.Errorf("%w: %s", errMore, path)
	}

	return nil
}

// config shows the settings that apply.
func (a *App) config(_ context.Context, args []string) error {
	if _, err := a.parse(newFlags("config"), args, 0, 0); err != nil {
		return err
	}

	path, err := config.Path()
	if err != nil {
		return err
	}

	settings, err := config.Load()
	if err != nil {
		return err
	}

	a.print(fmt.Sprintf("file       %s\nkeyType    %s\nextension  %s\nkeys       %s\n", path, settings.KeyType, settings.Extension, settings.Keys))

	return nil
}
