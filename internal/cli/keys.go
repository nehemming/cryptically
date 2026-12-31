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
)

var errMore = errors.New("something follows the key in this file, and would be lost, so move it to another file first")

// keygen makes key pairs. It never replaces a key, because nothing could be decrypted with the new one.
func (a *App) keygen(ctx context.Context, args []string) error {
	flags := newFlags("keygen")
	kind := flags.string("type", "t", "the `type` of key: pq (post-quantum, the default) or rsa")
	file := flags.string("passphrase-file", "p", "read the passphrase from a `file`, or - for standard input")
	open := flags.bool("no-passphrase", "", "do not protect the private key")

	names, err := a.parse(flags, args, 1, -1)
	if err != nil {
		return err
	}

	settings, err := config.Load()
	if err != nil {
		return err
	}

	keyType, err := cryptically.ParseKeyType(cmp.Or(*kind, settings.KeyType))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUsage, err)
	}

	passphrase, err := a.protection(ctx, *open, *file, true)
	if err != nil {
		return err
	}

	defer clear(passphrase)

	for _, name := range names {
		if err := a.makePair(ctx, name, keyType, passphrase); err != nil {
			return err
		}
	}

	return nil
}

// protection returns the new passphrase for a key, or nil if the user wants none.
func (a *App) protection(ctx context.Context, open bool, file string, useEnvironment bool) ([]byte, error) {
	if !open {
		return a.newPassphrase(ctx, file, useEnvironment)
	}

	if file != "" {
		return nil, fmt.Errorf("%w: %w", ErrUsage, errBoth)
	}

	a.warn("warning: anyone who can read this private key can use it")

	return nil, nil
}

func (a *App) makePair(ctx context.Context, name string, kind cryptically.KeyType, passphrase []byte) error {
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
	key, err := interrupt.Wait(ctx, func() (*cryptically.PrivateKey, error) { return cryptically.GenerateKey(kind) })
	if err != nil {
		return fmt.Errorf("make key: %w", err)
	}

	privateText, err := privateText(key, passphrase)
	if err != nil {
		return err
	}

	defer clear(privateText)

	publicText, err := key.Public().MarshalText()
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

	a.print(fmt.Sprintf("private key  %s (keep this secret, and keep a copy)\npublic key   %s (give this to others)\n%s  %s\n",
		name+privateSuffix, name+publicSuffix, "fingerprint", key.Public().Fingerprint()))

	return nil
}

func privateText(key *cryptically.PrivateKey, passphrase []byte) ([]byte, error) {
	var (
		text []byte
		err  error
	)

	if passphrase == nil {
		text, err = key.MarshalText()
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

	paths, err := a.parse(flags, args, 1, -1)
	if err != nil {
		return err
	}

	for _, path := range paths {
		kind := "public"

		key, err := a.publicKey(ctx, path)
		if errors.Is(err, cryptically.ErrKeyFormat) {
			private, privateErr := a.privateKey(ctx, path, *file)
			if privateErr != nil {
				return privateErr
			}

			kind, key, err = "private", private.Public(), nil
		}

		if err != nil {
			return err
		}

		a.print(fmt.Sprintf("%s\n  %s key, %s (%s)\n  %s\n", path, kind, key.Type(), key.Type().Algorithm(), key.Fingerprint()))
	}

	return nil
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

	key, err := a.privateKey(ctx, paths[0], *file)
	if err != nil {
		return err
	}

	text, err := key.Public().MarshalText()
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

	// Replace the file itself, and not a link to it.
	path, err := filepath.EvalSymlinks(paths[0])
	if err != nil {
		return fmt.Errorf("find key: %w", err)
	}

	if err = a.checkOnlyKey(ctx, path); err != nil {
		return err
	}

	key, err := a.privateKey(ctx, path, *file)
	if err != nil {
		return err
	}

	passphrase, err := a.protection(ctx, *open, *newFile, false)
	if err != nil {
		return err
	}

	defer clear(passphrase)

	text, err := privateText(key, passphrase)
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

	a.print("Changed " + path + ". Copies of the old file still open with the old passphrase.\n")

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

	a.print(fmt.Sprintf("file       %s\nkeyType    %s\nextension  %s\n", path, settings.KeyType, settings.Extension))

	return nil
}
