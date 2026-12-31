package cryptically

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// DefaultExtension is what the names of encrypted files end with.
	DefaultExtension = ".encoded"

	randomNameSize = 16
	maxFileName    = 255
)

// partName matches the names of parts that have no manifest, such as notes.txt-001.
var partName = regexp.MustCompile(`^(.+)-(\d{3,5})$`)

// randomName returns a name that cannot be guessed.
func randomName(prefix string) string {
	random := make([]byte, randomNameSize)
	_, _ = rand.Read(random) // never fails

	return prefix + hex.EncodeToString(random)
}

// checkFileName reports a name that is not safe to use for a file on any system. The name in an
// encrypted file is from whoever encrypted it, and must not lead to another directory, or look like
// something else in a terminal.
func checkFileName(name string) error {
	reason := ""

	switch {
	case name == "" || name == "." || name == "..":
		reason = "it is not a name"
	case len(name) > maxFileName:
		reason = "it is too long"
	case !utf8.ValidString(name):
		reason = "it is not UTF-8 text"
	case strings.ContainsAny(name, `/\`):
		reason = "it has a directory in it"
	case strings.ContainsFunc(name, isHidden):
		reason = "it has invisible characters in it"
	case !filepath.IsLocal(name) || runtime.GOOS == "windows" && (strings.ContainsAny(name, `<>:"|?*`) || strings.TrimRight(name, ". ") != name):
		reason = "this system does not allow it"
	default:
		return nil
	}

	return fmt.Errorf("%w: %q: %s", ErrFileName, name, reason)
}

// CheckReceivedName reports a name that is not safe to use for a new file, when somebody else chose it.
// It is stricter than what [EncryptFile] allows. A file whose name starts with a dot is not shown, and a
// shell or another program can run it. One that starts with a dash can become an option of a command.
func CheckReceivedName(name string) error {
	if strings.HasPrefix(name, ".") {
		return fmt.Errorf("%w: %q: it starts with a dot", ErrFileName, name)
	}

	// A pattern such as *.txt would give it to a program, which would take it as an option.
	if strings.HasPrefix(name, "-") {
		return fmt.Errorf("%w: %q: it starts with a dash", ErrFileName, name)
	}

	return checkFileName(name)
}

// isHidden finds characters that control a terminal, and those that nobody can see. Some of them change
// the direction of text, which can make "exe.txt" of a name that ends in "txt.exe". Two joiners are
// allowed, because some languages and emoji need them.
func isHidden(r rune) bool {
	const nonJoiner, joiner = '\u200c', '\u200d'

	// These are letters or symbols by their type, and nothing is drawn for them.
	if strings.ContainsRune("\u034f\u115f\u1160\u17b4\u17b5\u2800\u3164\uffa0", r) {
		return true
	}

	return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Cf, r) && r != nonJoiner && r != joiner
}

// checkExtension returns an extension with its dot.
func checkExtension(extension string) (string, error) {
	if extension == "" {
		return DefaultExtension, nil
	}

	extension = "." + strings.TrimPrefix(extension, ".")
	if len(extension) < 2 || strings.Contains(extension[1:], ".") || checkFileName("x"+extension) != nil {
		return "", fmt.Errorf("%w: the extension %q is not usable", ErrOptions, extension)
	}

	return extension, nil
}

// splitName returns the directory of a file, its name without the extension, and the extension.
func splitName(path string) (directory, stem, extension string) {
	name := filepath.Base(path)
	extension = filepath.Ext(name)

	return filepath.Dir(path), strings.TrimSuffix(name, extension), extension
}

func numberedName(stem string, number int) string { return fmt.Sprintf("%s-%03d", stem, number) }
