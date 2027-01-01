package cli

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/nehemming/cryptically"
	"github.com/nehemming/cryptically/internal/atomicfile"
	"github.com/nehemming/cryptically/qr"
)

var (
	errShares     = errors.New("--shares is needed, with the number of sheets to make, such as --shares 5")
	errNumber     = errors.New("needs a whole number, such as 3")
	errKeyOutput  = errors.New("--output is needed, with the name for the private key")
	errNotKey     = errors.New("this is not a private key")
	errKeyChanged = errors.New("the sheets did not give the same key back, so nothing was made")
)

// keySplit makes pictures of QR codes for the shares of a private key. The key stays as it is in its
// file, so one with a passphrase still needs that.
func (a *App) keySplit(ctx context.Context, args []string) error {
	flags := newFlags("key split")
	sharesText := flags.string("shares", "s", "the `number` of sheets to make, from 2 to 255")
	neededText := flags.string("needed", "n", "the `number` of sheets that rebuild the key (default: all of them)")
	output := flags.string("output", "o", "the `directory` for the pictures (default: the current one)")

	paths, err := a.parse(flags, args, 1, 1)
	if err != nil {
		return err
	}

	if *sharesText == "" {
		return fmt.Errorf("%w: %w", ErrUsage, errShares)
	}

	shares, sharesErr := strconv.Atoi(*sharesText)
	needed, neededErr := strconv.Atoi(cmp.Or(*neededText, *sharesText))

	if sharesErr != nil || neededErr != nil {
		return fmt.Errorf("%w: --shares and --needed: %w", ErrUsage, errNumber)
	}

	keys, err := openStore()
	if err != nil {
		return err
	}

	path, err := keys.find(paths[0], "", privateSuffix)
	if err != nil {
		return err
	}

	key, err := a.readKeyData(ctx, path)
	if err != nil {
		return err
	}

	defer clear(key)

	protected, err := isProtected(key)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}

	a.warnWeak(path, key)

	sheets, err := divide(key, shares, needed)
	if err != nil {
		return err
	}

	made, err := drawCodes(ctx, slices.Concat(sheets...), sheetNames(sheets), cmp.Or(*output, "."), false)
	if err != nil {
		return err
	}

	a.print(oneLine(paths[0]) + "\n  made      " + strings.Join(made, "\n  made      ") + "\n")

	a.print("sha256 of the key file: " + checksum(key) + "\nWrite this down, away from the sheets, to compare it after the key is rebuilt.\n")

	if needed == shares {
		a.print(fmt.Sprintf("All %d sheets are needed to rebuild the private key. If one is lost, the others are useless.\n", shares))
	} else {
		a.print(fmt.Sprintf("Any %d of the %d sheets rebuild the private key. Fewer cannot.\n", needed, shares))
	}

	if protected {
		a.print("The rebuilt key still needs its passphrase, which is not on the sheets.\n")
	} else {
		a.warn("note: this key has no passphrase, so whoever has " + strconv.Itoa(needed) + " of the sheets can use it")
	}

	return nil
}

func checksum(data []byte) string {
	sum := sha256.Sum256(data)

	return hex.EncodeToString(sum[:])
}

// divide returns the codes for each sheet, once it is sure that they give the key back.
func divide(key []byte, shares, needed int) ([][]string, error) {
	sheets, err := qr.SplitShares(key, shares, needed)
	if err != nil {
		return nil, fmt.Errorf("split key: %w", err)
	}

	// The fewest sheets have to be enough, from either end, and all of them have to agree.
	for _, some := range [][][]string{sheets[:needed], sheets[shares-needed:], sheets} {
		again, err := qr.JoinShares(strings.Join(slices.Concat(some...), "\n"))
		if err != nil || !bytes.Equal(again, key) {
			return nil, fmt.Errorf("split key: %w", errKeyChanged)
		}

		clear(again)
	}

	return sheets, nil
}

// sheetNames returns a file name for each code. The first code of sheet 2 is "key-abcdefgh-sheet-2.png",
// and more codes on the same sheet add their number.
func sheetNames(sheets [][]string) (names []string) {
	// The data starts with the random name of the set. The ID of a sheet would say something about the
	// content of that sheet to whoever sees the names.
	set := strings.ToLower(strings.Split(sheets[0][0], ":")[4][:8])

	for i, texts := range sheets {
		for code := range texts {
			name := fmt.Sprintf("key-%s-sheet-%d", set, i+1)
			if len(texts) > 1 {
				name += fmt.Sprintf("-code-%d", code+1)
			}

			names = append(names, name+".png")
		}
	}

	return names
}

// isProtected checks that data is a private key of any kind, and reports whether it has a passphrase.
func isProtected(data []byte) (bool, error) {
	_, err := parseSecret(data, nil)
	if errors.Is(err, cryptically.ErrPassphraseRequired) {
		return true, nil
	} else if err != nil {
		return false, fmt.Errorf("%w: %w", errNotKey, err)
	}

	return false, nil
}

// keyJoin makes the file of a private key again. It never replaces a file, which could be another key.
func (a *App) keyJoin(ctx context.Context, args []string) error {
	flags := newFlags("key join")
	output := flags.string("output", "o", "the `file` to make for the private key, such as me_private.pem")

	files, err := a.parseFiles(flags, args)
	if err != nil {
		return err
	}

	if *output == "" {
		return fmt.Errorf("%w: %w", ErrUsage, errKeyOutput)
	}

	text, err := a.readCodes(ctx, files)
	if err != nil {
		return err
	}

	key, err := qr.JoinShares(text)
	if err != nil {
		return fmt.Errorf("join key: %w", err)
	}

	defer clear(key)

	protected, err := isProtected(key)
	if err != nil {
		return fmt.Errorf("join key: %w", err)
	}

	if err := atomicfile.Create(*output, key, atomicfile.Private, false); err != nil {
		return fmt.Errorf("join key: %w", err)
	}

	protection := "no passphrase"
	if protected {
		protection = "protected by a passphrase"
	}

	a.print(fmt.Sprintf("private key  %s (%s)\nsha256       %s (compare this with what key split printed)\nTo make its public key: cryptically key public %s\n",
		oneLine(*output), protection, checksum(key), oneLine(filepath.Clean(*output))))

	return nil
}
