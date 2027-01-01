package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/nehemming/cryptically"
	"github.com/nehemming/cryptically/internal/atomicfile"
	"github.com/nehemming/cryptically/internal/config"
	"github.com/nehemming/cryptically/internal/privatefile"
)

const (
	// keyVariable has a private key for decrypt, for example from credrun.
	keyVariable = "CRYPTICALLY_KEY"
	// fromVariable starts the name of a variable in place of the path of a key.
	fromVariable = "env:"
)

var (
	errKeyName  = errors.New("not a name for a key: use letters and digits, without a directory")
	errNoStored = errors.New("there is no such key")
	errPrivate  = errors.New("this removes a private key, and without it, its files can never be decrypted (use --force if you are sure)")
	errOneName  = errors.New("--name is for one key at a time")
	errOtherKey = errors.New("the key folder has another key with this name")
	errVariable = errors.New("the environment variable is not set")
	errNoneFits = errors.New("no key in the key folder fits this file, or it was renamed or changed")
)

// store is the key folder. Its files have the names that keygen gives them, so that a name such as "me"
// is enough to find each of them.
type store struct{ directory string }

func openStore() (store, error) {
	settings, err := config.Load()

	return store{settings.Keys}, err
}

func (s store) path(name, suffix string) string { return filepath.Join(s.directory, name+suffix) }

// check reports a key file, or its directory, that other users can change. They could put their own key
// in the place of a public key.
func (s store) check(path string) error {
	data, err := privatefile.Read(path)
	clear(data)

	if err != nil {
		return fmt.Errorf("key folder: %w", err)
	}

	return nil
}

// names returns the name of every key that has a file with one of the suffixes.
func (s store) names(suffixes ...string) ([]string, error) {
	entries, err := os.ReadDir(s.directory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("key folder: %w", err)
	}

	var names []string

	for _, entry := range entries {
		for _, suffix := range suffixes {
			if name, found := strings.CutSuffix(entry.Name(), suffix); found && checkKeyName(name) == nil {
				names = append(names, name)
			}
		}
	}

	slices.Sort(names)

	return slices.Compact(names), nil
}

// make creates the key folder, if it is not there.
func (s store) make() error {
	if err := os.MkdirAll(s.directory, 0o700); err != nil {
		return fmt.Errorf("key folder: %w", err)
	}

	if err := privatefile.CheckDirectory(s.directory); err != nil {
		return fmt.Errorf("key folder: %w", err)
	}

	return nil
}

func checkKeyName(name string) error {
	if isPath(name) || strings.HasPrefix(name, "-") || cryptically.CheckReceivedName(name) != nil {
		return fmt.Errorf("%w: %q", errKeyName, name)
	}

	return nil
}

func isPath(name string) bool { return strings.ContainsAny(name, `/\:`) }

// find returns the path of a key, from what the user gave for it. A name in the key folder comes before
// a file in the current directory, where somebody else could have put one with this name. Such a file is
// used only if what the user gave looks like one.
func (s store) find(given, infix, suffix string) (string, error) {
	if given == "" || given == "-" || isPath(given) {
		return given, nil
	}

	path := s.path(strings.TrimSuffix(given, infix)+infix, suffix)
	if _, err := os.Stat(path); err == nil {
		return path, s.check(path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("key folder: %w", err)
	}

	if _, err := os.Stat(given); errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("%w: %s is not a file, and the key folder has no %s", errNoStored, given, filepath.Base(path))
	}

	// This was meant as the name of a stored key. A file with that name can be from somebody else.
	if extension := strings.ToLower(filepath.Ext(given)); extension != ".pem" && extension != ".key" {
		return "", fmt.Errorf("%w: the key folder has no %s (to use the file, write .%c%s)", errNoStored, filepath.Base(path), filepath.Separator, given)
	}

	return given, nil
}

// readKeyData reads a key from a file, standard input, or the variable that follows "env:".
func (a *App) readKeyData(ctx context.Context, path string) ([]byte, error) {
	name, found := strings.CutPrefix(path, fromVariable)
	if !found {
		return a.readInput(ctx, path, maxKeyFile)
	}

	value := os.Getenv(name)
	if value == "" {
		return nil, fmt.Errorf("%w: %s", errVariable, name)
	}

	return restoreLines([]byte(value)), nil
}

// restoreLines puts back the line breaks of a key, which the text field of a password manager can lose.
func restoreLines(text []byte) []byte {
	const dashes = "-----"

	parts := strings.Split(strings.TrimSpace(string(text)), dashes)
	if len(parts) != 5 || strings.Contains(parts[2], ":") {
		return text
	}

	body := strings.Join(strings.Fields(strings.ReplaceAll(parts[2], `\n`, " ")), "\n")

	return []byte(dashes + parts[1] + dashes + "\n" + body + "\n" + dashes + parts[3] + dashes + "\n")
}

// signers returns the stored keys that check signatures, and the name of each by its fingerprint. A
// problem is only a warning, because the user did not ask for these.
func (a *App) signers(ctx context.Context, keys store) (known []*cryptically.VerifyingKey, names map[string]string) {
	names = map[string]string{}

	found, err := keys.names(signingInfix + publicSuffix)
	if err != nil {
		a.warn("warning: " + oneLine(err.Error()))
	}

	for _, name := range found {
		path := keys.path(name, signingInfix+publicSuffix)

		key, err := (*cryptically.VerifyingKey)(nil), keys.check(path)
		if err == nil {
			key, err = a.verifyingKey(ctx, path)
		}

		if err != nil {
			a.warn("warning: not used: " + oneLine(err.Error()))

			continue
		}

		known = append(known, key)
		names[key.Fingerprint()] = name
	}

	return known, names
}

// storedKey is a private key in the key folder.
type storedKey struct {
	name, path string
	key        *cryptically.PrivateKey
}

// keyring finds the key that fits a file.
type keyring struct {
	app        *App
	passphrase func(name string) ([]byte, error)
	open       []storedKey
	// locked have a passphrase, so they are tried last, and only if they are needed.
	locked []storedKey
}

func (a *App) keyring(ctx context.Context, keys store, passphraseFile string) (*keyring, error) {
	names, err := keys.names(privateSuffix)
	if err != nil {
		return nil, err
	}

	ring := &keyring{app: a}

	var fromFile []byte

	ring.passphrase = func(name string) ([]byte, error) {
		// Standard input can be read only once.
		if passphraseFile == "" || fromFile == nil {
			next, err := a.passphrase(ctx, passphraseFile, "Passphrase of "+name+": ")
			if err != nil || passphraseFile == "" {
				return next, err
			}

			fromFile = next
		}

		return bytes.Clone(fromFile), nil
	}

	for _, name := range names {
		if strings.HasSuffix(name, signingInfix) {
			continue
		}

		next := storedKey{name: name, path: keys.path(name, privateSuffix)}

		err := keys.check(next.path)
		if err == nil {
			next.key, err = ring.read(ctx, next.path, nil)
		}

		switch {
		case errors.Is(err, cryptically.ErrPassphraseRequired):
			ring.locked = append(ring.locked, next)
		case err != nil:
			a.warn("warning: not used: " + oneLine(err.Error()))
		default:
			ring.open = append(ring.open, next)
		}
	}

	return ring, nil
}

func (r *keyring) read(ctx context.Context, path string, passphrase []byte) (*cryptically.PrivateKey, error) {
	data, err := r.app.readInput(ctx, path, maxKeyFile)
	if err != nil {
		return nil, err
	}

	defer clear(data)

	r.app.warnReadable(path)

	key, err := cryptically.ParsePrivateKey(data, passphrase)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	r.app.warnWeak(path, data)

	return key, nil
}

// decrypt tries each key until one fits, and returns its name. A key that does not fit fails before
// anything is written.
func (r *keyring) decrypt(ctx context.Context, file string, options cryptically.DecryptOptions) (cryptically.Decrypted, string, error) {
	var (
		result cryptically.Decrypted
		err    error
	)

	if len(r.open)+len(r.locked) == 0 {
		return result, "", fmt.Errorf("%w: %w, because the key folder has no private key to use", ErrUsage, errNoKey)
	}

	for _, next := range r.open {
		if result, err = decryptFile(ctx, file, next.key, options); !errors.Is(err, cryptically.ErrKey) {
			return result, next.name, err
		}
	}

	for len(r.locked) > 0 {
		next := r.locked[0]

		passphrase, err := r.passphrase(next.name)
		if err != nil {
			return result, "", err
		}

		r.locked = r.locked[1:]
		next.key, err = r.read(ctx, next.path, passphrase)
		clear(passphrase)

		if err != nil {
			r.app.warn("warning: not used: " + oneLine(err.Error()))

			continue
		}

		r.open = append(r.open, next)

		if result, err = decryptFile(ctx, file, next.key, options); !errors.Is(err, cryptically.ErrKey) {
			return result, next.name, err
		}
	}

	return result, "", errNoneFits
}

// keyAdd copies keys into the key folder.
func (a *App) keyAdd(ctx context.Context, args []string) error {
	flags := newFlags("key add")
	given := flags.string("name", "n", "the `name` for the key (default: from the name of the file)")
	file := passphraseFlag(flags)

	paths, err := a.parseFiles(flags, args)
	if err != nil {
		return err
	}

	if *given != "" && len(paths) > 1 {
		return fmt.Errorf("%w: %w", ErrUsage, errOneName)
	}

	keys, err := openStore()
	if err != nil {
		return err
	}

	for _, path := range paths {
		if err := a.addKey(ctx, keys, path, *given, *file); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}

	return nil
}

func (a *App) addKey(ctx context.Context, keys store, path, name, passphraseFile string) error {
	data, err := a.readKeyData(ctx, path)
	if err != nil {
		return err
	}

	secret := data
	defer clear(secret)

	kind, key, err := a.identifyKey(ctx, data, path, passphraseFile)
	if err != nil {
		return err
	}

	if name == "" {
		if name, err = nameOf(path); err != nil {
			return err
		}
	}

	name = strings.TrimSuffix(name, signingInfix)
	if err = checkKeyName(name); err != nil {
		return err
	}

	if _, ok := key.(*cryptically.VerifyingKey); ok {
		name += signingInfix
	}

	if err = keys.make(); err != nil {
		return err
	}

	// The public key goes with a private one, so that both work.
	text, err := key.MarshalText()
	if err != nil {
		return fmt.Errorf("add key: %w", err)
	}

	same, err := a.sameKey(ctx, keys.path(name, publicSuffix), key)
	if err != nil {
		return err
	}

	if same {
		text = nil
	}

	if kind != "private" {
		data = nil
	}

	if err := keys.save(ctx, name, data, text); err != nil {
		return fmt.Errorf("add key: %w", err)
	}

	a.print(fmt.Sprintf("%s\n  %s\n  %s\n", oneLine(name), kind+describeKey(key), key.Fingerprint()))

	return nil
}

// save writes the files of a key, without one that is nil. It never replaces a key.
func (s store) save(ctx context.Context, name string, private, public []byte) error {
	group, err := atomicfile.Open(s.directory, false)
	if err != nil {
		return err
	}

	defer group.Close()

	for _, file := range []struct {
		suffix  string
		mode    fs.FileMode
		content []byte
	}{{privateSuffix, atomicfile.Private, private}, {publicSuffix, atomicfile.Public, public}} {
		if file.content == nil {
			continue
		}

		next, err := group.Create(name+file.suffix, file.mode)
		if err != nil {
			return err
		}

		_, err = next.Write(file.content)
		if err = errors.Join(err, next.Close()); err != nil {
			return err
		}
	}

	if err := context.Cause(ctx); err != nil {
		return err //nolint:wrapcheck // Run looks for this cause
	}

	return group.Commit()
}

// nameOf returns "anna" for anna_public.pem and anna_signing_public.pem.
func nameOf(path string) (string, error) {
	if path == "-" || strings.HasPrefix(path, fromVariable) {
		return "", fmt.Errorf("%w: --name is needed", ErrUsage)
	}

	base := filepath.Base(path)
	base = strings.TrimSuffix(base, filepath.Ext(base))

	for _, suffix := range []string{privateSuffix, publicSuffix} {
		base = strings.TrimSuffix(base, strings.TrimSuffix(suffix, ".pem"))
	}

	return base, nil
}

// sameKey reports whether a public key is there already. It is an error if that is another key.
func (a *App) sameKey(ctx context.Context, path string, key publicKey) (bool, error) {
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}

	_, stored, err := a.anyKey(ctx, path, "")
	if err != nil {
		return false, err
	}

	if stored.Fingerprint() != key.Fingerprint() {
		return false, fmt.Errorf("%w: %s", errOtherKey, path)
	}

	return true, nil
}

// keyList shows what is in the key folder.
func (a *App) keyList(ctx context.Context, args []string) error {
	if _, err := a.parse(newFlags("key list"), args, 0, 0); err != nil {
		return err
	}

	keys, err := openStore()
	if err != nil {
		return err
	}

	names, err := keys.names(privateSuffix, publicSuffix)
	if err != nil {
		return err
	}

	a.print("Key folder: " + oneLine(keys.directory) + "\n")

	if len(names) == 0 {
		a.print("There are no keys in it.\n")

		return nil
	}

	var text strings.Builder

	table := tabwriter.NewWriter(&text, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(table, "\nNAME\tHAS\tTYPE\tFINGERPRINT") // a builder never fails

	for _, name := range names {
		has, kind, fingerprint := a.describeStored(ctx, keys, name)
		_, _ = fmt.Fprintf(table, "%s\t%s\t%s\t%s\n", oneLine(name), has, kind, fingerprint)
	}

	_ = table.Flush()

	a.print(text.String())

	return nil
}

// describeStored never needs a passphrase. Without a public key, it cannot say what a protected key is.
func (a *App) describeStored(ctx context.Context, keys store, name string) (has, kind, fingerprint string) {
	var (
		parts  []string
		public publicKey
	)

	kind, fingerprint = "unknown", "unknown"

	if data, err := a.readInput(ctx, keys.path(name, privateSuffix), maxKeyFile); err == nil {
		pair, failed := parseSecret(data, nil)
		clear(data)

		switch {
		case errors.Is(failed, cryptically.ErrPassphraseRequired):
			parts = append(parts, "private (passphrase)")
		case failed != nil:
			parts = append(parts, "private (damaged)")
		default:
			parts, public = append(parts, "private"), pair.shared
		}
	}

	path := keys.path(name, publicSuffix)
	if _, err := os.Lstat(path); err == nil {
		if _, key, failed := a.anyKey(ctx, path, ""); failed == nil {
			parts, public = append(parts, "public"), key
		} else {
			parts = append(parts, "public (damaged)")
		}
	}

	if public != nil {
		kind, fingerprint = "signing", public.Fingerprint()
		if key, ok := public.(*cryptically.PublicKey); ok {
			kind = key.Type().String()
		}
	}

	return strings.Join(parts, ", "), kind, fingerprint
}

// keyRemove deletes keys from the key folder. It looks at all of them first.
func (a *App) keyRemove(_ context.Context, args []string) error {
	flags := newFlags("key remove")
	force := flags.bool("force", "f", "remove private keys too")

	names, err := a.parse(flags, args, 1, -1)
	if err != nil {
		return err
	}

	keys, err := openStore()
	if err != nil {
		return err
	}

	var paths []string

	for _, name := range names {
		if err := checkKeyName(name); err != nil {
			return err
		}

		found := false

		for _, suffix := range []string{privateSuffix, publicSuffix} {
			path := keys.path(name, suffix)
			if _, err := os.Lstat(path); err != nil {
				continue
			}

			if suffix == privateSuffix && !*force {
				return fmt.Errorf("%s: %w", name, errPrivate)
			}

			found = true
			paths = append(paths, path)
		}

		if !found {
			return fmt.Errorf("%w: %s", errNoStored, name)
		}
	}

	slices.Sort(paths)

	for _, path := range slices.Compact(paths) {
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove key: %w", err)
		}

		a.print("removed  " + oneLine(path) + "\n")
	}

	return nil
}

// files returns every key file, so that decrypting never replaces one.
func (s store) files() []string {
	names, _ := s.names(privateSuffix, publicSuffix) // a problem was reported already

	files := make([]string, 0, 2*len(names))
	for _, name := range names {
		files = append(files, s.path(name, privateSuffix), s.path(name, publicSuffix))
	}

	return files
}

// decryptKey returns what the user gave for the private key, or the variable for it.
func decryptKey(given string) string {
	if given == "" && os.Getenv(keyVariable) != "" {
		return fromVariable + keyVariable
	}

	return given
}

// places returns the paths for new keys in the key folder.
func (s store) places(names []string) ([]string, error) {
	paths := make([]string, len(names))

	for i, name := range names {
		if err := checkKeyName(name); err != nil {
			return nil, err
		}

		paths[i] = s.path(name, "")
	}

	return paths, s.make()
}
