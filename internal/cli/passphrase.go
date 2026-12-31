package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/nehemming/cryptically"
	"github.com/nehemming/cryptically/internal/interrupt"
	"golang.org/x/term"
)

const (
	passphraseVariable = "CRYPTICALLY_PASSPHRASE"
	maxPassphrase      = 4 << 10
	maxKeyFile         = 64 << 10
)

var (
	errNoTerminal = errors.New("there is no terminal to ask for the passphrase (use --passphrase-file, or " + passphraseVariable + ")")
	errDifferent  = errors.New("the passphrases are not the same")
	errTooLong    = errors.New("the file is too large for this")
	errBoth       = errors.New("--no-passphrase cannot be used with a passphrase file")
)

// Terminal asks for a passphrase in the terminal, without showing it.
func Terminal(ctx context.Context, prompt string) ([]byte, error) {
	input := int(os.Stdin.Fd())

	state, err := term.GetState(input)
	if err != nil {
		return nil, errNoTerminal
	}

	_, _ = fmt.Fprint(os.Stderr, printable(oneLine(prompt)))
	defer func() { _, _ = fmt.Fprintln(os.Stderr) }()

	passphrase, err := interrupt.Wait(ctx, func() ([]byte, error) { return term.ReadPassword(input) })
	if ctx.Err() != nil {
		// The read goes on until the process ends, so it does not turn the echo on again.
		_ = term.Restore(input, state)
	}

	if err != nil {
		return nil, fmt.Errorf("read passphrase: %w", err)
	}

	return passphrase, nil
}

// passphrase returns the passphrase of an existing key, from a file, the environment or the user.
func (a *App) passphrase(ctx context.Context, file, prompt string) ([]byte, error) {
	if file != "" {
		return a.passphraseFile(ctx, file)
	}

	if value := os.Getenv(passphraseVariable); value != "" {
		return []byte(value), nil
	}

	return a.Ask(ctx, prompt)
}

func (a *App) passphraseFile(ctx context.Context, file string) ([]byte, error) {
	data, err := a.readInput(ctx, file, maxPassphrase)
	if err != nil {
		return nil, fmt.Errorf("read passphrase: %w", err)
	}

	// An editor puts a line break at the end, which is not a part of it.
	return bytes.TrimSuffix(bytes.TrimSuffix(data, []byte("\n")), []byte("\r")), nil
}

// newPassphrase is like passphrase, but the user has to enter it twice.
func (a *App) newPassphrase(ctx context.Context, file string, useEnvironment bool) ([]byte, error) {
	if file != "" {
		return a.passphraseFile(ctx, file)
	}

	if value := os.Getenv(passphraseVariable); value != "" && useEnvironment {
		return []byte(value), nil
	}

	first, err := a.Ask(ctx, "New passphrase: ")
	if err != nil {
		return nil, err
	}

	if err = cryptically.CheckPassphrase(first); err != nil {
		return nil, err
	}

	second, err := a.Ask(ctx, "The same again: ")
	if err != nil {
		return nil, err
	}

	defer clear(second)

	if !bytes.Equal(first, second) {
		return nil, errDifferent
	}

	return first, nil
}

// readInput reads a small file, or standard input for "-".
func (a *App) readInput(ctx context.Context, path string, limit int64) ([]byte, error) {
	from := a.input(ctx)

	if path != "-" {
		file, err := os.Open(path) //nolint:gosec // the user names the file
		if err != nil {
			return nil, fmt.Errorf("open: %w", err)
		}

		defer func() { _ = file.Close() }()

		from = file
	}

	data, err := io.ReadAll(io.LimitReader(from, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %s", errTooLong, path)
	}

	return data, nil
}

// input returns standard input, in a form that Ctrl-C can interrupt.
func (a *App) input(ctx context.Context) io.Reader {
	return readerFunc(func(data []byte) (int, error) {
		type result struct{ data []byte }

		size := len(data)

		read, err := interrupt.Wait(ctx, func() (result, error) {
			// Data is not used here, because an abandoned read could still write to it.
			own := make([]byte, size)
			count, err := a.Stdin.Read(own)

			return result{own[:count]}, err //nolint:wrapcheck // readers return io.EOF as it is
		})

		return copy(data, read.data), err
	})
}

type readerFunc func(data []byte) (int, error)

func (f readerFunc) Read(data []byte) (int, error) { return f(data) }

// publicKey reads a public key file.
func (a *App) publicKey(ctx context.Context, path string) (*cryptically.PublicKey, error) {
	data, err := a.readKeyData(ctx, path)
	if err != nil {
		return nil, err
	}

	key, err := cryptically.ParsePublicKey(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	return key, nil
}

// verifyingKey reads a public key file for signatures.
func (a *App) verifyingKey(ctx context.Context, path string) (*cryptically.VerifyingKey, error) {
	data, err := a.readKeyData(ctx, path)
	if err != nil {
		return nil, err
	}

	key, err := cryptically.ParseVerifyingKey(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	return key, nil
}

// privateKey reads a private key file, and asks for its passphrase if it has one.
func (a *App) privateKey(ctx context.Context, path, passphraseFile string) (*cryptically.PrivateKey, error) {
	return readKey(ctx, a, path, passphraseFile, cryptically.ParsePrivateKey)
}

func (a *App) signingKey(ctx context.Context, path, passphraseFile string) (*cryptically.SigningKey, error) {
	return readKey(ctx, a, path, passphraseFile, cryptically.ParseSigningKey)
}

// readKey reads a secret key of either kind.
func readKey[Key any](
	ctx context.Context, a *App, path, passphraseFile string, parse func(data, passphrase []byte) (Key, error),
) (Key, error) {
	data, err := a.readKeyData(ctx, path)
	if err != nil {
		var none Key

		return none, err
	}

	defer clear(data)

	return openKey(ctx, a, data, path, passphraseFile, parse)
}

// openKey is like readKey, for a file that was read already.
func openKey[Key any](
	ctx context.Context, a *App, data []byte, path, passphraseFile string, parse func(data, passphrase []byte) (Key, error),
) (Key, error) {
	var none Key

	a.warnReadable(path)

	key, err := parse(data, nil)
	if errors.Is(err, cryptically.ErrPassphraseRequired) {
		var passphrase []byte
		if passphrase, err = a.passphrase(ctx, passphraseFile, "Passphrase of "+path+": "); err != nil {
			return none, err
		}

		defer clear(passphrase)

		key, err = parse(data, passphrase)
	}

	if err != nil {
		return none, fmt.Errorf("%s: %w", path, err)
	}

	a.warnWeak(path, data)

	return key, nil
}

// warnWeak warns about the protection that gokeygen gave keys. It is so fast that many passphrases can
// be tried.
func (a *App) warnWeak(path string, data []byte) {
	if bytes.Contains(data, []byte("\nProc-Type:")) {
		a.warn("warning: gokeygen made " + oneLine(path) + ", and its passphrase is quick to guess (use: cryptically key passphrase)")
	}
}

// warnReadable warns about a private key that other users can read.
func (a *App) warnReadable(path string) {
	// Windows does not say in the mode who can read a file.
	if info, err := os.Stat(path); err == nil && runtime.GOOS != "windows" && info.Mode().IsRegular() && info.Mode().Perm()&0o077 != 0 {
		a.warn("warning: other users can read " + oneLine(path) + " (use: chmod 600)")
	}
}
