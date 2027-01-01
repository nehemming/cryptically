package cli_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/nehemming/cryptically/internal/cli"
	"github.com/nehemming/cryptically/internal/interrupt"
	"github.com/nehemming/cryptically/internal/release"
)

const passphrase = "four quiet green lamps"

// program runs cryptically in a directory of its own.
type program struct {
	*testing.T

	app      *cli.App
	answers  []string // to questions
	out, err bytes.Buffer
}

func start(t *testing.T) *program {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))

	for _, name := range []string{"CRYPTICALLY_CONFIG", "CRYPTICALLY_KEY_TYPE", "CRYPTICALLY_EXTENSION", "CRYPTICALLY_PASSPHRASE", "CRYPTICALLY_KEYS", "CRYPTICALLY_KEY"} {
		t.Setenv(name, "")
	}

	p := &program{T: t}
	p.app = &cli.App{Stdin: strings.NewReader(""), Stdout: &p.out, Stderr: &p.err, Version: "v1.2.3", Commit: "abc", Ask: p.ask}

	return p
}

var errNoAnswer = errors.New("nobody is here")

func (p *program) ask(context.Context, string) ([]byte, error) {
	if len(p.answers) == 0 {
		return nil, errNoAnswer
	}

	next := p.answers[0]
	p.answers = p.answers[1:]

	return []byte(next), nil
}

// run runs a command and returns what it printed.
func (p *program) run(want int, args ...string) string {
	p.Helper()
	p.out.Reset()
	p.err.Reset()

	if got := p.app.Run(p.Context(), args); got != want {
		p.Fatalf("%q: got exit code %d, want %d\n%s%s", args, got, want, p.out.String(), p.err.String())
	}

	return p.out.String()
}

func (p *program) wantError(text string) {
	p.Helper()

	if !strings.Contains(p.err.String(), text) {
		p.Errorf("the error does not have %q: %s", text, p.err.String())
	}
}

func (p *program) write(name, content string) {
	p.Helper()

	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		p.Fatal(err)
	}
}

func (p *program) read(name string) string {
	p.Helper()

	data, err := os.ReadFile(name)
	if err != nil {
		p.Fatal(err)
	}

	return string(data)
}

func made(output string) (paths []string) {
	for _, found := range regexp.MustCompile(`(?m)^  (?:made|manifest)\s+(\S+)`).FindAllStringSubmatch(output, -1) {
		paths = append(paths, found[1])
	}

	return paths
}

func TestWholeCycle(t *testing.T) {
	p := start(t)
	p.answers = []string{passphrase, passphrase}
	p.run(0, "keygen", "--passphrase", "me")
	p.write("notes.txt", "secret notes")

	output := p.run(0, "encrypt", "-rzk", "me_public.pem", "notes.txt")
	if err := os.Mkdir("out", 0o700); err != nil {
		t.Fatal(err)
	}

	p.answers = []string{passphrase}
	decrypted := p.run(0, "decrypt", "--key=me_private.pem", "-oout", made(output)[0])

	if got := p.read(filepath.Join("out", "notes.txt")); got != "secret notes" {
		t.Errorf("got %q", got)
	}

	sum := regexp.MustCompile(`[0-9a-f]{64}`)
	if want := sum.FindString(output); want == "" || sum.FindString(decrypted) != want {
		t.Errorf("the checksums differ:\n%s%s", output, decrypted)
	}
}

// TestPassphraseIsOptional checks that nobody is asked for one, and that the output says which it is.
func TestPassphraseIsOptional(t *testing.T) {
	p := start(t)
	t.Setenv("CRYPTICALLY_PASSPHRASE", passphrase) // this is for a key that has one

	for _, args := range [][]string{{"keygen", "open"}, {"keygen", "--signing", "open"}} {
		if got := p.run(0, args...); !strings.Contains(got, "(no passphrase;") {
			t.Errorf("%q: got %s", args, got)
		}
	}

	if got := p.run(0, "keygen", "--passphrase", "safe"); !strings.Contains(got, "(protected by a passphrase;") {
		t.Errorf("got %s", got)
	}

	t.Setenv("CRYPTICALLY_PASSPHRASE", "")
	p.run(0, "key", "public", "open_private.pem")
	p.run(0, "key", "public", "open_signing_private.pem")
	p.run(1, "key", "public", "safe_private.pem")
}

// TestPipedPassphrase uses a key from start to end with nobody to ask.
func TestPipedPassphrase(t *testing.T) {
	p := start(t)
	p.write("notes", "content")

	pipe := func() { p.app.Stdin = strings.NewReader(passphrase + "\n") }

	pipe()

	if got := p.run(0, "keygen", "--passphrase-file", "-", "me"); !strings.Contains(got, "(protected by a passphrase;") {
		t.Errorf("got %s", got)
	}

	pipe()
	p.run(0, "keygen", "--signing", "-p", "-", "me")
	pipe()

	file := made(p.run(0, "encrypt", "-k", "me_public.pem", "--sign", "me_signing_private.pem", "-p", "-", "notes"))[0]

	pipe()

	if got := p.run(0, "decrypt", "-c", "-k", "me_private.pem", "-p", "-", file); got != "content" {
		t.Errorf("got %q", got)
	}

	// An empty pipe must not make a key without a passphrase.
	p.app.Stdin = strings.NewReader("")
	p.run(1, "keygen", "-p", "-", "you")
	p.wantError("too short")
}

func TestSplitInAnyOrder(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "me")
	p.write("a", strings.Repeat("a", 5000))
	p.write("b", strings.Repeat("b", 5000))

	files := made(p.run(0, "encrypt", "-k", "me_public.pem", "-r", "-s", "2K", "a"))
	files = append(files, made(p.run(0, "encrypt", "-k", "me_public.pem", "-s", "2k", "b"))...)

	// The parts are before their manifest, and each split file is made only once.
	if got := made(p.run(0, append([]string{"decrypt", "-f", "-k", "me_private.pem"}, files...)...)); strings.Join(got, " ") != "a b" {
		t.Errorf("got %q", got)
	}

	p.run(1, "decrypt", "-f", "-k", "me_private.pem", files[0])
	p.wantError("manifest")
}

// TestShuffledParts gives the parts of a split file in many orders, and checks the content each time.
func TestShuffledParts(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "me")

	var content strings.Builder
	for i := range 4000 {
		fmt.Fprintln(&content, "line", i) // no two parts have the same content
	}

	p.write("a", content.String())

	for _, options := range [][]string{{"-r"}, {"-r", "-t"}, {}, {"-t"}} {
		directory := t.TempDir()
		files := made(p.run(0, append([]string{"encrypt", "-k", "me_public.pem", "-s", "5K", "-o", directory, "a"}, options...)...))

		if len(files) < 8 {
			t.Fatalf("%v: only %d files", options, len(files))
		}

		slices.Reverse(files)

		for range 10 {
			output := t.TempDir()
			p.run(0, append([]string{"decrypt", "-k", "me_private.pem", "-o", output}, files...)...)

			if got, err := os.ReadFile(filepath.Join(output, "a")); err != nil || string(got) != content.String() {
				t.Fatalf("%v, %v: got %d bytes, %v", options, files, len(got), err)
			}

			rand.Shuffle(len(files), func(i, j int) { files[i], files[j] = files[j], files[i] })
		}
	}
}

func TestStandardStreams(t *testing.T) {
	p := start(t)
	p.write("pass", passphrase+"\r\n")
	p.run(0, "keygen", "-t", "pq", "-p", "pass", "me")

	p.app.Stdin = strings.NewReader("from a pipe")
	file := made(p.run(0, "encrypt", "-k", "me_public.pem", "-"))[0]

	p.app.Stdin = strings.NewReader(passphrase)
	if got := p.run(0, "decrypt", "-c", "-p", "-", "-k", "me_private.pem", file); got != "from a pipe" {
		t.Errorf("got %q", got)
	}

	p.wantError("sha256")

	if err := os.Rename(file, "other.x"); err != nil {
		t.Fatal(err)
	}

	t.Setenv("CRYPTICALLY_PASSPHRASE", passphrase)
	p.run(1, "decrypt", "-c", "-k", "me_private.pem", "other.x")

	for _, name := range []string{"stdin", "stdin.encoded"} {
		if got := p.run(0, "decrypt", "-c", "-n", name, "-k", "me_private.pem", "other.x"); got != "from a pipe" {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

func TestKeyCommands(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "me")

	if got := p.run(0, "key", "public", "me_private.pem"); got != p.read("me_public.pem") {
		t.Errorf("got %s", got)
	}

	shown := p.run(0, "key", "show", "me_private.pem", "me_public.pem")
	prints := regexp.MustCompile(`SHA256:\S+`).FindAllString(shown, -1)

	if len(prints) != 2 || prints[0] != prints[1] || !strings.Contains(shown, "private key, pq") || !strings.Contains(shown, "public key, pq") {
		t.Errorf("got %s", shown)
	}

	before := p.read("me_private.pem")
	p.run(1, "keygen", "me") // it never replaces a key
	p.wantError("already exists")

	if p.read("me_private.pem") != before {
		t.Error("it changed the key")
	}

	p.answers = []string{passphrase, "something else"}
	p.run(1, "key", "passphrase", "me_private.pem")
	p.wantError("not the same")

	p.answers = []string{"short"}
	p.run(1, "key", "passphrase", "me_private.pem")
	p.wantError("too short")

	p.answers = []string{passphrase, passphrase}
	p.run(0, "key", "passphrase", "me_private.pem")
	p.answers = []string{"wrong"}
	p.run(1, "key", "public", "me_private.pem")
	p.wantError("wrong passphrase")

	p.write("new", "another long passphrase\n")
	p.answers = []string{passphrase}
	p.run(0, "key", "passphrase", "--new-passphrase-file", "new", "me_private.pem")
	p.run(0, "key", "passphrase", "-p", "new", "--no-passphrase", "me_private.pem")

	if got := p.read("me_private.pem"); got != before {
		t.Errorf("got %s", got)
	}

	p.run(1, "key", "public", "me_public.pem")
	p.wantError("this is a public key")
	p.run(1, "key", "show", "none")
}

func TestSigning(t *testing.T) {
	p := start(t)
	p.write("pass", passphrase)
	p.run(0, "keygen", "me")
	p.run(0, "keygen", "--signing", "-p", "pass", "anna", "bob")
	p.write("wallet", "an address")

	fingerprint := regexp.MustCompile(`SHA256:\S+`)
	shown := p.run(0, "key", "show", "-p", "pass", "anna_signing_private.pem", "anna_signing_public.pem")
	prints := fingerprint.FindAllString(shown, -1)

	if len(prints) != 2 || prints[0] != prints[1] || strings.Count(shown, "key for signatures") != 2 {
		t.Fatalf("got %s", shown)
	}

	if got := p.run(0, "key", "public", "-p", "pass", "anna_signing_private.pem"); got != p.read("anna_signing_public.pem") {
		t.Errorf("got %s", got)
	}

	p.answers = []string{passphrase}
	signed := made(p.run(0, "encrypt", "-r", "-k", "me_public.pem", "--sign", "anna_signing_private.pem", "wallet"))[0]
	unsigned := made(p.run(0, "encrypt", "-r", "-k", "me_public.pem", "wallet"))[0]

	if got := p.run(0, "decrypt", "-f", "-k", "me_private.pem", "--signer", "anna_signing_public.pem", signed); !strings.Contains(got, "signed by "+prints[0]+" (checked)") {
		t.Errorf("got %s", got)
	}

	if got := p.run(0, "decrypt", "-f", "-k", "me_private.pem", signed); strings.Contains(got, "signed") {
		t.Errorf("got %s", got)
	}

	p.wantError("this was not checked")

	// A file without a signature has nothing about who made it.
	if got := p.run(0, "decrypt", "-f", "-k", "me_private.pem", unsigned); !strings.Contains(got, "\n  not signed\n") || strings.Contains(p.err.String(), "sign") {
		t.Errorf("got %s%s", got, p.err.String())
	}

	p.run(1, "decrypt", "-c", "-k", "me_private.pem", "--signer", "bob_signing_public.pem", signed)
	p.wantError("not from the expected signer")
	p.wantError(prints[0])

	if p.run(1, "decrypt", "-c", "-k", "me_private.pem", "--signer", "anna_signing_public.pem", unsigned) != "" {
		t.Error("it wrote content that nobody signed")
	}

	p.wantError("not signed")

	p.run(1, "encrypt", "-k", "anna_signing_public.pem", "wallet")
	p.wantError("cannot encrypt")
	p.run(1, "encrypt", "-k", "me_public.pem", "--sign", "me_private.pem", "wallet")
	p.wantError("not a key for signing")
	p.run(1, "decrypt", "-k", "me_private.pem", "--signer", "me_public.pem", signed)
	p.wantError("not a public key for signatures")

	p.run(0, "key", "passphrase", "-p", "pass", "--no-passphrase", "anna_signing_private.pem")
	p.run(0, "encrypt", "-r", "-k", "me_public.pem", "--sign", "anna_signing_private.pem", "wallet")
}

// TestNamesStayOnOneLine checks that a name cannot look like what the program says.
func TestNamesStayOnOneLine(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no such names")
	}

	p := start(t)
	p.run(0, "keygen", "me")
	p.write("a", "content")

	file := made(p.run(0, "encrypt", "-k", "me_public.pem", "a"))[0]
	bad := "x\n  signed by SHA256:Anna (checked).encoded"

	if err := os.Rename(file, bad); err != nil {
		t.Fatal(err)
	}

	forged := regexp.MustCompile(`(?m)^\s*signed by`)
	if got := p.run(0, "decrypt", "-f", "-n", "a", "-k", "me_private.pem", bad) + p.err.String(); forged.MatchString(got) {
		t.Errorf("got %s", got)
	}

	p.run(1, "decrypt", "-f", "-k", "me_private.pem", bad)

	if forged.MatchString(p.err.String()) {
		t.Errorf("got %s", p.err.String())
	}
}

func TestShowFromStandardInput(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "me")
	p.run(0, "keygen", "--signing", "me")

	for _, name := range []string{"me_public.pem", "me_private.pem", "me_signing_public.pem", "me_signing_private.pem"} {
		p.app.Stdin = strings.NewReader(p.read(name))
		if got := p.run(0, "key", "show", "-"); !strings.Contains(got, "SHA256:") {
			t.Errorf("%s: got %s", name, got)
		}
	}
}

func TestOldKeyIsUpdated(t *testing.T) {
	old, err := filepath.Abs("../../testdata/legacy")
	if err != nil {
		t.Fatal(err)
	}

	p := start(t)
	p.write("old.key", p.read(filepath.Join(old, "safe_private.key")))
	p.answers = []string{"safe"}
	p.run(0, "key", "public", "old.key")
	p.wantError("quick to guess")

	p.answers = []string{"safe", passphrase, passphrase}
	p.run(0, "key", "passphrase", "old.key")

	files, _ := filepath.Glob(filepath.Join(old, "H*.encoded"))
	p.answers = []string{passphrase}

	if got := p.run(0, "decrypt", "-c", "-k", "old.key", files[0]); !strings.HasPrefix(got, "A sample") {
		t.Errorf("got %q", got)
	}

	p.wantError("gocrypt made")
	p.wantError("name was not protected")

	if strings.Contains(p.err.String(), "quick to guess") {
		t.Error("it still warns about the old passphrase")
	}

	p.answers = []string{passphrase}
	p.run(1, "decrypt", "-k", "old.key", filepath.Join(old, "sample.plain"))
	p.wantError("use --unencrypted")
	p.run(2, "decrypt", "--unencrypted", "-k", "old.key", filepath.Join(old, "sample.plain"))
	p.run(1, "decrypt", "--unencrypted", files[0])
	p.run(0, "decrypt", "--unencrypted", filepath.Join(old, "sample.plain"))
	p.wantError("was not encrypted")
	p.run(2, "decrypt", files[0])
	p.wantError("--key is needed")
}

func TestReadableKeyWarning(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the mode of a file does not say this on Windows")
	}

	p := start(t)
	p.run(0, "keygen", "me")

	if err := os.Chmod("me_private.pem", 0o644); err != nil {
		t.Fatal(err)
	}

	p.run(0, "key", "public", "me_private.pem")
	p.wantError("other users can read")
}

func TestSettings(t *testing.T) {
	p := start(t)
	p.write("config.json", `{"keyType": "rsa", "extension": ".dat"}`)
	t.Setenv("CRYPTICALLY_CONFIG", "config.json")

	if got := p.run(0, "config"); !strings.Contains(got, "rsa") || !strings.Contains(got, ".dat") {
		t.Errorf("got %s", got)
	}

	p.run(0, "keygen", "r")

	if got := p.run(0, "key", "show", "r_public.pem"); !strings.Contains(got, "public key, rsa") {
		t.Errorf("got %s", got)
	}

	t.Setenv("CRYPTICALLY_KEY_TYPE", "pq")
	p.run(0, "keygen", "q")
	p.write("a", "x")

	if got := made(p.run(0, "encrypt", "-k", "q_public.pem", "a")); got[0] != "a.dat" {
		t.Errorf("got %q", got)
	}

	t.Setenv("CRYPTICALLY_KEY_TYPE", "des")

	for _, args := range [][]string{{"config"}, {"keygen", "x"}, {"encrypt", "-k", "q_public.pem", "a"}} {
		p.run(1, args...)
		p.wantError("unknown type of key")
	}
}

func TestQR(t *testing.T) {
	p := start(t)
	p.write("a.encoded", strings.Repeat("x", 1500))

	if got := made(p.run(0, "qr", "make", "a.encoded")); len(got) != 3 || strings.Contains(strings.Join(got, ""), "encoded") || !strings.HasPrefix(p.read(got[2]), "\x89PNG") {
		t.Errorf("got %q", got)
	}

	p.run(1, "qr", "make", "a.encoded")
	p.wantError("already exists")
	p.run(0, "qr", "make", "-f", "a.encoded")
	p.run(2, "qr", "join", "scan.txt")
	p.wantError("--output")

	p.write("scan.txt", "hello")
	p.run(1, "qr", "join", "-o", "b", "scan.txt")
	p.wantError("no codes")
	p.run(1, "qr", "join", "-o", "b", "none")

	p.write("large", strings.Repeat("x", 700<<10))
	p.run(1, "qr", "make", "large")
	p.wantError("too large")
	p.write("empty", "")
	p.run(1, "qr", "make", "empty")
	p.run(1, "qr", "make", "none")
	p.run(1, "qr", "make", "-o", "none", "a.encoded")
}

func TestNameWithExtension(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "me")

	for _, args := range [][]string{{"n.encoded"}, {"n.txt", "-e", "dat"}} {
		p.write(args[0], "content")
		file := made(p.run(0, append([]string{"encrypt", "-k", "me_public.pem"}, args...)...))[0]

		if err := os.Rename(file, "z.jpg"); err != nil {
			t.Fatal(err)
		}

		for _, name := range []string{file, args[0]} {
			if got := p.run(0, "decrypt", "-c", "-k", "me_private.pem", "-n", name, "z.jpg"); got != "content" {
				t.Errorf("%s: got %q", name, got)
			}
		}
	}
}

func TestDecryptProtectsKey(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "me")

	key := p.read("me_private.pem")
	if err := os.Mkdir("evil", 0o700); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"me_private.pem", ".zshenv"} {
		p.write(filepath.Join("evil", name), "evil")
		file := made(p.run(0, "encrypt", "-r", "-k", "me_public.pem", filepath.Join("evil", name)))[0]
		p.run(1, "decrypt", "-f", "-k", "me_private.pem", file)

		if name == ".zshenv" {
			p.wantError("--as")
			p.run(0, "decrypt", "-k", "me_private.pem", "--as", "safe", file)
		}
	}

	if p.read("me_private.pem") != key {
		t.Error("the key was replaced")
	}
}

func TestPassphraseKeepsEverything(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "me")
	p.write("two.pem", p.read("me_private.pem")+p.read("me_public.pem"))
	p.run(1, "key", "passphrase", "two.pem")
	p.wantError("would be lost")
	p.run(1, "key", "passphrase", "-")

	key := "me_private.pem"

	if runtime.GOOS != "windows" {
		key = "link.pem"
		if err := os.Symlink("me_private.pem", key); err != nil {
			t.Fatal(err)
		}
	}

	p.answers = []string{passphrase, passphrase}
	p.run(0, "key", "passphrase", key)

	if !strings.Contains(p.read("me_private.pem"), "PROTECTED") {
		t.Error("the key itself is not protected")
	}

	before := p.read("me_private.pem")
	ctx, cancel := context.WithCancelCause(t.Context())
	p.answers = []string{passphrase, passphrase, passphrase}
	ask := p.app.Ask
	p.app.Ask = func(ctx context.Context, prompt string) ([]byte, error) {
		if len(p.answers) == 1 {
			cancel(&interrupt.Error{Signal: syscall.SIGINT})
		}

		return ask(ctx, prompt)
	}

	if got := p.app.Run(ctx, []string{"key", "passphrase", "me_private.pem"}); got != 130 || p.read("me_private.pem") != before {
		t.Errorf("got %d, or the key changed", got)
	}
}

func TestUsageErrors(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "me")

	for _, args := range [][]string{
		{},
		{"unknown"},
		{"--unknown"},
		{"help", "unknown"},
		{"key"},
		{"key", "unknown"},
		{"keygen"},
		{"keygen", "-t", "des", "x"},
		{"keygen", "-passphrase", "x"},
		{"keygen", "--no-passphrase", "x"},
		{"encrypt", "a"},
		{"encrypt", "-k"},
		{"encrypt", "-k", "me_public.pem", "-s", "0", "a"},
		{"encrypt", "-k", "me_public.pem", "-s", "x", "a"},
		{"encrypt", "-k", "me_public.pem", "-s", "99999999999G", "a"},
		{"keygen", "--signing", "-t", "rsa", "x"},
		{"encrypt", "-k", "me_public.pem", "-p", "pass", "a"},
		{"encrypt", "-k", "me_public.pem", "--sign", "s", "-p", "-", "-"},
		{"encrypt", "-k", "me_public.pem", "-", "-"},
		{"decrypt", "-k", "me_private.pem", "--signer", "", "a"},
		{"decrypt", "-k", "me_private.pem", "--signer=", "a"},
		{"encrypt", "-k", "me_public.pem", "--sign", "", "a"},
		{"decrypt", "-k", "me_private.pem", "--max-size", "x", "a"},
		{"decrypt", "-k", "me_private.pem", "-c", "a", "b"},
		{"decrypt", "-k", "me_private.pem", "-n", "x", "a", "b"},
		{"version", "x"},
		{"config", "x"},
		{"verify", "x", "y"},
	} {
		p.run(2, args...)
		p.wantError("usage")
	}
}

func TestHelp(t *testing.T) {
	p := start(t)
	if got := p.run(0, "--help"); got != p.run(0, "help") || !strings.Contains(got, "key passphrase FILE") {
		t.Errorf("got %s", got)
	}

	if got := p.run(0, "help", "key", "show"); !strings.Contains(got, "-p, --passphrase-file FILE") || got != p.run(0, "key", "show", "-h") {
		t.Errorf("got %s", got)
	}

	if got := p.run(0, "help", "qr"); !strings.Contains(got, "join --output FILE") {
		t.Errorf("got %s", got)
	}

	if got := p.run(0, "--version"); got != "cryptically v1.2.3\n" {
		t.Errorf("got %s", got)
	}
}

func TestFailures(t *testing.T) {
	p := start(t)
	p.run(1, "keygen", "--passphrase", "me")
	p.wantError("nobody is here")
	p.run(1, "keygen", filepath.Join("none", "me"))
	p.run(1, "keygen", "-p", "none", "me")
	p.run(0, "keygen", "me")
	p.run(1, "encrypt", "-k", "me_public.pem", "none")
	p.run(1, "encrypt", "-k", "me_private.pem", "me_public.pem")
	p.wantError("a public key is needed")
	p.write("long", strings.Repeat("x", 70<<10))
	p.run(1, "encrypt", "-k", "./long", "a")
	p.wantError("too large")
	p.run(1, "decrypt", "-k", "me_private.pem", "long")
	p.wantError("not an encrypted file")
}

func TestNoTerminalCodes(t *testing.T) {
	p := start(t)
	p.run(2, "\x1b[2J")

	if strings.Contains(p.err.String(), "\x1b") {
		t.Errorf("got %q", p.err.String())
	}
}

// TestCtrlC cancels a command that waits for its input.
func TestCtrlC(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "me")

	never, writer := io.Pipe()
	defer func() { _ = writer.Close() }()

	p.app.Stdin = never
	ctx, cancel := context.WithCancelCause(t.Context())

	go cancel(&interrupt.Error{Signal: syscall.SIGINT})

	if got := p.app.Run(ctx, []string{"encrypt", "-k", "me_public.pem", "-"}); got != 130 {
		t.Errorf("got %d: %s", got, p.err.String())
	}

	if files, _ := os.ReadDir("."); len(files) != 2 {
		t.Errorf("left %v", files)
	}
}

func TestOwnChecksum(t *testing.T) {
	p := start(t)
	name := release.FileName(runtime.GOOS, runtime.GOARCH)
	sum := regexp.MustCompile(`sha256\s+(\S+)`).FindStringSubmatch(p.run(0, "version"))[1]

	// A copy of a release does nothing until it is checked.
	p.app.Official = true
	p.app.Releases = "http://127.0.0.1:1"
	p.run(1, "config")
	p.wantError("connect to the internet")
	p.run(1, "verify")

	p.write("bad", strings.Repeat("0", 64)+"  "+name+"\n")
	p.run(1, "verify", "bad")
	p.wantError("NOT THE PUBLISHED ONE")
	p.run(1, "config")
	p.run(1, "verify", "none")

	p.write("good", sum+"  "+name+"\n")
	p.run(0, "verify", "good")
	p.run(0, "config")

	p.app.Version = "v1.2.4" // another version is checked again
	p.run(1, "config")
}
