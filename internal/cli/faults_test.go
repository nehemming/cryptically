package cli_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/nehemming/cryptically/internal/interrupt"
	"github.com/nehemming/cryptically/internal/release"
	"github.com/nehemming/cryptically/qr"
)

// TestQRCycle takes an encrypted file through QR codes and back.
func TestQRCycle(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "me")
	p.write("wallet", "an address")

	file := made(p.run(0, "encrypt", "-r", "-k", "me_public.pem", "wallet"))[0]

	texts, err := qr.Split([]byte(p.read(file)))
	if err != nil {
		t.Fatal(err)
	}

	p.run(0, "qr", "make", file)

	// This is what a reader finds in the pictures, in two scans and with one code twice.
	p.write("one", texts[len(texts)-1]+"\n"+texts[0])
	p.app.Stdin = strings.NewReader(strings.Join(texts, " "))

	if err := os.Mkdir("out", 0o700); err != nil {
		t.Fatal(err)
	}

	p.run(0, "qr", "join", "-o", filepath.Join("out", file), "one", "-")

	if got := p.run(0, "decrypt", "-c", "-k", "me_private.pem", filepath.Join("out", file)); got != "an address" {
		t.Errorf("got %q", got)
	}
}

// TestQRManifest takes a file that was split into parts with random names through one series of codes.
func TestQRManifest(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "me")
	p.write("wallet", strings.Repeat("an address ", 200))

	if err := errors.Join(os.Mkdir("parts", 0o700), os.Mkdir("codes", 0o700), os.Mkdir("got", 0o700), os.Mkdir("bad", 0o700)); err != nil {
		t.Fatal(err)
	}

	output := p.run(0, "encrypt", "-k", "me_public.pem", "-r", "-s", "1K", "-o", "parts", "wallet")
	manifest := regexp.MustCompile(`manifest\s+(\S+)`).FindStringSubmatch(output)[1]

	// The pattern has the manifest too.
	output = p.run(0, "qr", "make", "-o", "codes", "--manifest", manifest, "parts/*.encoded", manifest)
	if !strings.Contains(output, "4 parts") || !strings.Contains(output, "is in the first codes") || !strings.Contains(output, filepath.Base(manifest)) {
		t.Errorf("got %s", output)
	}

	p.run(2, "qr", "make", "-o", "codes", "-m", manifest, manifest)
	p.run(1, "qr", "make", "-o", "codes", "-m", "none", manifest)
	p.run(1, "qr", "make", "-o", "codes", "-m", manifest, "none")
	p.run(1, "qr", "make", "-o", "none", "-m", manifest, "parts/*")

	// The pictures are enough to get it back.
	pictured := filepath.Join("pictured", filepath.Base(manifest))
	if err := os.Mkdir("pictured", 0o700); err != nil {
		t.Fatal(err)
	}

	p.run(0, "qr", "join", "-o", pictured, "codes/*.png")

	if got := p.run(0, "decrypt", "-c", "-k", "me_private.pem", pictured); got != p.read("wallet") {
		t.Errorf("from pictures: got %q", got)
	}

	p.write("other.png", "\x89PNG\r\n\x1a\nnothing")
	p.run(1, "qr", "join", "-o", "other", "other.png")
	p.wantError("other.png: this is not a clear picture")

	first := []byte(p.read(manifest))

	var parts []qr.Part

	files, _ := filepath.Glob("parts/*")
	for _, file := range files {
		if file != filepath.Clean(manifest) {
			parts = append(parts, qr.Part{Name: filepath.Base(file), Data: []byte(p.read(file))})
		}
	}

	texts, _, err := qr.SplitSet(first, parts)
	if err != nil {
		t.Fatal(err)
	}

	for i, text := range texts {
		p.write(filepath.Join("codes", string(rune('z'-i))+".txt"), text)
	}

	rebuilt := filepath.Join("got", filepath.Base(manifest))
	p.run(2, "qr", "join", "--force", "-o", rebuilt, "codes/*.txt")
	p.wantError("--force")
	p.run(0, "qr", "join", "-o", rebuilt, "codes/*.txt")

	if got := p.run(0, "decrypt", "-c", "-k", "me_private.pem", rebuilt); got != p.read("wallet") {
		t.Errorf("got %q", got)
	}

	p.run(1, "qr", "join", "-o", rebuilt, "codes/*.txt")
	p.wantError("already exists")

	// The names of the parts are from whoever made the codes.
	for _, name := range []string{"../escaped", ".zshenv", "manifest", "a\nb"} {
		texts, _, err := qr.SplitSet(first, []qr.Part{{Name: name, Data: first}})
		if err != nil {
			t.Fatal(err)
		}

		p.write("scan", strings.Join(texts, ""))
		p.run(1, "qr", "join", "-o", filepath.Join("bad", "manifest"), "scan")

		if left, _ := os.ReadDir("bad"); len(left) > 0 {
			t.Errorf("%q: left %v", name, left)
		}
	}
}

// TestKeyFolder uses keys by name, and finds the one that fits.
func TestKeyFolder(t *testing.T) {
	p := start(t)
	folder := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "cryptically", "keys")

	if got := p.run(0, "key", "list"); !strings.Contains(got, "no keys") || !strings.Contains(got, folder) {
		t.Errorf("got %s", got)
	}

	p.write("a.txt", "content")
	p.write("pass", "four quiet green lamps")
	p.run(0, "keygen", "--store", "me", "other")
	p.run(0, "keygen", "--store", "--passphrase-file", "pass", "locked")
	p.run(2, "keygen", "--type", "none", "--store", "x")
	p.run(1, "keygen", "--store", "../x")
	p.run(0, "keygen", "anna")
	p.run(0, "keygen", "--signing", "anna", "eve")

	// The private key is first, and has the public one with it.
	p.run(0, "key", "add", "anna_*.pem", "eve_signing_public.pem")
	p.run(1, "key", "add", "anna_private.pem")
	p.wantError("already exists")
	p.run(1, "key", "add", "--name", "me", "anna_public.pem")
	p.wantError("another key with this name")
	p.run(2, "key", "add", "--name", "x", "anna_public.pem", "anna_private.pem")
	p.run(1, "key", "add", "a.txt")
	p.run(1, "key", "add", "none")
	p.run(1, "key", "add", "--name", ".x", "anna_public.pem")

	list := p.run(0, "key", "list")
	for _, want := range []string{
		`anna +private, public +pq +SHA256`, `anna_signing +private, public +signing +SHA256`,
		`eve_signing +public +signing`, `locked +private \(passphrase\), public +pq +SHA256`,
	} {
		if !regexp.MustCompile(want).MatchString(list) {
			t.Errorf("the list does not have %q:\n%s", want, list)
		}
	}

	for _, name := range []string{"me", "other", "anna"} {
		p.run(0, "encrypt", "-f", "-k", name, "a.txt")

		if got := p.run(0, "decrypt", "-f", "a.txt.encoded"); !strings.Contains(got, "key       "+name+"\n") || !strings.Contains(got, "not signed") {
			t.Errorf("%s: got %s", name, got)
		}
	}

	// It asks only for a file that needs the locked key, and once for all of the files.
	p.run(0, "encrypt", "-f", "-k", "locked", "a.txt")
	p.write("b.txt", "more")
	p.run(0, "encrypt", "-f", "-k", "locked", "b.txt")
	p.run(1, "decrypt", "-f", "a.txt.encoded")

	p.answers = []string{"four quiet green lamps"}
	p.run(0, "decrypt", "-f", "a.txt.encoded", "b.txt.encoded")

	p.answers = []string{"not this passphrase"}
	p.run(1, "decrypt", "-f", "a.txt.encoded")
	p.wantError("no key in the key folder fits")

	p.app.Stdin = strings.NewReader("four quiet green lamps\n")
	p.run(0, "decrypt", "-f", "-p", "-", "a.txt.encoded")

	// Names work for the other commands.
	if got := p.run(0, "key", "show", "me", "anna_signing"); strings.Count(got, "SHA256") != 2 {
		t.Errorf("got %s", got)
	}

	if got := p.run(0, "key", "public", "anna_signing"); got != p.read("anna_signing_public.pem") {
		t.Errorf("got %s", got)
	}

	p.run(0, "key", "passphrase", "-p", "pass", "--no-passphrase", "locked")
	p.run(0, "decrypt", "-f", "a.txt.encoded")

	p.run(1, "encrypt", "-k", "nobody", "a.txt")
	p.wantError("the key folder has no nobody_public.pem")
	p.run(1, "encrypt", "-k", "me", "--sign", "nobody", "a.txt")
	p.run(1, "decrypt", "-k", "nobody", "a.txt.encoded")
	p.run(1, "decrypt", "--signer", "nobody", "a.txt.encoded")
	p.run(1, "key", "show", "nobody")
	p.run(1, "key", "public", "nobody")
	p.run(1, "key", "passphrase", "nobody")

	// A file in the current directory cannot take the place of a stored key.
	p.write("me", p.read("anna_public.pem"))
	p.run(0, "encrypt", "-f", "-k", "me", "a.txt")

	if got := p.run(0, "decrypt", "-f", "a.txt.encoded"); !strings.Contains(got, "key       me\n") {
		t.Errorf("got %s", got)
	}

	// Decrypting never replaces a stored key.
	p.write("me_private.pem", "not a key")
	p.run(0, "encrypt", "-k", "me", "me_private.pem")
	p.run(1, "decrypt", "-f", "-o", folder, "me_private.pem.encoded")
	p.wantError("in use")

	p.run(1, "key", "remove", "eve_signing", "me")
	p.wantError("--force")
	p.run(1, "key", "remove", "nobody")
	p.run(1, "key", "remove", "../me")

	if got := p.run(0, "key", "remove", "--force", "me", "eve_signing"); strings.Count(got, "removed") != 3 {
		t.Errorf("got %s", got)
	}

	p.run(1, "decrypt", "-f", "a.txt.encoded")
	p.wantError("no key in the key folder fits")

	t.Setenv("CRYPTICALLY_KEYS", "relative")
	p.run(1, "key", "list")
	p.run(1, "decrypt", "a.txt.encoded")
}

// TestKnownSigner checks a signature without --signer.
func TestKnownSigner(t *testing.T) {
	p := start(t)
	p.write("a.txt", "content")
	p.run(0, "keygen", "--store", "me")
	p.run(0, "keygen", "--signing", "anna", "eve")
	p.run(0, "key", "add", "anna_signing_public.pem")
	p.run(0, "encrypt", "-k", "me", "--sign", "anna_signing_private.pem", "a.txt")

	if got := p.run(0, "decrypt", "-f", "a.txt.encoded"); !strings.Contains(got, "signed by anna, SHA256:") {
		t.Errorf("got %s", got)
	}

	p.run(0, "decrypt", "-f", "--signer", "anna", "a.txt.encoded")
	p.run(0, "encrypt", "-f", "-k", "me", "--sign", "eve_signing_private.pem", "a.txt")

	if got := p.run(0, "decrypt", "-f", "a.txt.encoded"); strings.Contains(got, "signed") {
		t.Errorf("got %s", got)
	}

	p.wantError("was not checked")
	p.run(1, "decrypt", "-f", "--signer", "anna", "a.txt.encoded")

	// A damaged key is a warning, because nobody asked for it.
	p.write(filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "cryptically", "keys", "bad_signing_public.pem"), "x")
	p.write(filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "cryptically", "keys", "bad_private.pem"), "x")
	p.run(0, "decrypt", "-f", "a.txt.encoded")
	p.wantError("not used")

	if got := p.run(0, "key", "list"); !strings.Contains(got, "private (damaged)") || !strings.Contains(got, "public (damaged)") {
		t.Errorf("got %s", got)
	}
}

// TestSharedKeyFolder has a folder in which somebody else could put their own key.
func TestSharedKeyFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("it has no such permissions")
	}

	p := start(t)
	folder := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "cryptically", "keys")
	p.write("a.txt", "content")
	p.run(0, "keygen", "--store", "me")

	if err := os.Chmod(folder, 0o777); err != nil {
		t.Fatal(err)
	}

	p.run(1, "encrypt", "-k", "me", "a.txt")
	p.wantError("other users can change")
	p.run(1, "keygen", "--store", "other")
	p.run(0, "encrypt", "-k", filepath.Join(folder, "me_public.pem"), "a.txt") // the user chose the file
	p.run(2, "decrypt", "-f", "a.txt.encoded")
	p.wantError("not used")
}

// TestKeyFromVariable is how credrun gives keys from a password manager.
func TestKeyFromVariable(t *testing.T) {
	p := start(t)
	p.write("a.txt", "content")
	p.write("pass", "four quiet green lamps")
	p.run(0, "keygen", "me")
	p.run(0, "keygen", "-p", "pass", "locked")
	p.run(0, "keygen", "--signing", "me")
	p.run(0, "encrypt", "-k", "me_public.pem", "a.txt")

	key := p.read("me_private.pem")
	for name, value := range map[string]string{
		"as it is": key, "spaces": strings.ReplaceAll(key, "\n", " "), "escaped": strings.ReplaceAll(key, "\n", `\n`),
		"nothing": strings.ReplaceAll(key, "\n", ""),
	} {
		t.Setenv("CRYPTICALLY_KEY", value)

		if code := p.app.Run(p.Context(), []string{"decrypt", "-f", "a.txt.encoded"}); code != 0 {
			t.Errorf("%s: got exit code %d: %s", name, code, p.err.String())
		}
	}

	// An option wins over the variable.
	p.run(1, "decrypt", "-f", "-k", "locked_private.pem", "-p", "pass", "a.txt.encoded")
	t.Setenv("CRYPTICALLY_KEY", "nonsense")
	p.run(1, "decrypt", "-f", "a.txt.encoded")

	t.Setenv("LOCKED", p.read("locked_private.pem"))
	t.Setenv("CRYPTICALLY_PASSPHRASE", "four quiet green lamps")
	p.run(0, "encrypt", "-f", "-k", "locked_public.pem", "a.txt")
	p.run(0, "decrypt", "-f", "-k", "env:LOCKED", "a.txt.encoded")
	p.run(1, "decrypt", "-f", "-k", "env:NOT_THERE", "a.txt.encoded")
	p.wantError("NOT_THERE")

	t.Setenv("SIGN", p.read("me_signing_private.pem"))
	p.run(0, "encrypt", "-f", "-k", "locked_public.pem", "--sign", "env:SIGN", "a.txt")
	p.run(0, "decrypt", "-f", "-k", "env:LOCKED", "--signer", "me_signing_public.pem", "a.txt.encoded")
	p.run(2, "key", "add", "env:SIGN")
	p.run(0, "key", "add", "-n", "me", "env:SIGN")
	p.run(0, "encrypt", "-f", "-k", "locked_public.pem", "--sign", "me", "a.txt")
}

// TestPatterns gives patterns that the shell did not replace, as on Windows.
func TestPatterns(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "me")
	p.write("a.txt", "a")
	p.write("b.txt", "b")

	files := made(p.run(0, "encrypt", "-k", "me_public.pem", "*.txt"))
	if strings.Join(files, " ") != "a.txt.encoded b.txt.encoded" {
		t.Errorf("got %q", files)
	}

	if got := made(p.run(0, "decrypt", "-f", "-k", "me_private.pem", "?.txt.encoded")); strings.Join(got, " ") != "a.txt b.txt" {
		t.Errorf("got %q", got)
	}

	if got := p.run(0, "key", "show", "me_*.pem"); strings.Count(got, "SHA256:") != 2 {
		t.Errorf("got %s", got)
	}

	// Each code is in a file of its own, and in another order than its number.
	content := strings.Repeat("content", 300)

	texts, err := qr.Split([]byte(content))
	if err != nil || len(texts) != 4 {
		t.Fatal(len(texts), err)
	}

	for i, name := range []string{"scan-3", "scan-1", "scan-4", "scan-2"} {
		p.write(name, "found: "+texts[i]+"\n")
	}

	p.run(0, "qr", "join", "-o", "joined", "scan-*")

	if p.read("joined") != content {
		t.Errorf("got %q", p.read("joined"))
	}

	others, err := qr.Split([]byte("another file"))
	if err != nil {
		t.Fatal(err)
	}

	p.write("scan-5", others[0])
	p.run(1, "qr", "join", "-o", "mixed", "scan-*")
	p.wantError("one encrypted file at a time")
	p.run(1, "qr", "join", "-o", "none", "nothing-*")
	p.wantError("nothing-*")

	// A name that looks like a pattern is a name first.
	p.write("[ab].txt", "brackets")

	if got := made(p.run(0, "encrypt", "-k", "me_public.pem", "[ab].txt")); len(got) != 1 || got[0] != "[ab].txt.encoded" {
		t.Errorf("got %q", got)
	}
}

func TestNoSecondChance(t *testing.T) {
	p := start(t)
	p.write("scan", "x")

	texts, err := qr.Split([]byte("content"))
	if err != nil {
		t.Fatal(err)
	}

	p.write("scan", texts[0])
	p.write("taken", "theirs")
	p.run(1, "qr", "join", "-o", "taken", "scan")
	p.wantError("already exists")

	if got := p.read("taken"); got != "theirs" {
		t.Errorf("got %q", got)
	}

	p.run(0, "qr", "join", "-f", "-o", "taken", "scan")

	if got := p.read("taken"); got != "content" {
		t.Errorf("got %q", got)
	}
}

// TestCanceled runs commands when Ctrl-C was pressed already.
func TestCanceled(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "me")
	p.write("a", "content")
	p.write("new", passphrase)

	before := p.read("me_private.pem")
	files, _ := os.ReadDir(".")

	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(&interrupt.Error{Signal: syscall.SIGINT})

	for _, args := range [][]string{
		{"encrypt", "-k", "me_public.pem", "a"},
		{"qr", "make", "a"},
		{"keygen", "you"},
		{"key", "passphrase", "--new-passphrase-file", "new", "me_private.pem"},
	} {
		if got := p.app.Run(ctx, args); got != 130 {
			t.Errorf("%q: got %d", args, got)
		}
	}

	if left, _ := os.ReadDir("."); len(left) != len(files) || p.read("me_private.pem") != before {
		t.Errorf("got %v", left)
	}
}

func TestArguments(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "me")
	p.write("-r", "a file with the name of an option")

	if got := made(p.run(0, "encrypt", "-k", "me_public.pem", "--", "-r")); len(got) != 1 || got[0] != "-r.encoded" {
		t.Errorf("got %q", got)
	}

	p.run(2, "encrypt", "-x", "a")
	p.wantError("unknown option -x")
	p.run(2, "encrypt", "--force=yes", "a")
	p.wantError("does not take a value")
	p.run(2, "version", "-V")
	p.run(1, "decrypt", "-k", "me_public.pem", "--", "-r.encoded")
	p.wantError("this is a public key")

	// A name with a code for the terminal in it is shown, and does nothing.
	p.run(1, "encrypt", "-k", "me_public.pem", "\x1b[2J")

	if text := p.err.String(); strings.Contains(text, "\x1b") || !strings.Contains(text, `\x1b[2J`) {
		t.Errorf("got %q", text)
	}
}

func TestPassphraseSources(t *testing.T) {
	p := start(t)
	p.answers = []string{passphrase} // and then nobody is there
	p.run(1, "keygen", "--passphrase", "me")
	p.run(1, "keygen", "-p", ".", "me") // a directory
	p.write("short", "short")
	p.run(1, "keygen", "-p", "short", "me")
	p.wantError("too short")

	if files, _ := os.ReadDir("."); len(files) != 1 {
		t.Errorf("left %v", files)
	}

	t.Setenv("CRYPTICALLY_PASSPHRASE", passphrase)
	p.run(0, "keygen", "--passphrase", "me")
	p.run(0, "key", "public", "me_private.pem")
	t.Setenv("CRYPTICALLY_PASSPHRASE", "")
	p.run(1, "key", "public", "me_private.pem") // nobody is there
	p.run(1, "key", "passphrase", "me_private.pem")
	p.run(1, "key", "passphrase", "none")
	p.run(1, "key", "passphrase", ".")
	p.run(1, "decrypt", "-k", "none", "a")
	p.run(1, "decrypt", "-k", "me_private.pem", "--signer", "none", "a")

	t.Setenv("CRYPTICALLY_PASSPHRASE", passphrase)
	p.run(1, "key", "passphrase", "--new-passphrase-file", "short", "me_private.pem")
	p.wantError("too short")

	// Only one half of a pair is there.
	if err := os.Remove("me_private.pem"); err != nil {
		t.Fatal(err)
	}

	p.run(1, "keygen", "--passphrase", "me")
	p.wantError("me_public.pem")

	if _, err := os.Stat("me_private.pem"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("got %v", err)
	}
}

func TestNoHome(t *testing.T) {
	p := start(t)
	sum := regexp.MustCompile(`sha256\s+(\S+)`).FindStringSubmatch(p.run(0, "version"))[1]
	p.write("sums", sum+"  "+release.FileName(runtime.GOOS, runtime.GOARCH)+"\n")

	for _, name := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_STATE_HOME"} {
		t.Setenv(name, "")
	}

	p.run(1, "config")
	p.wantError("find configuration")
	p.run(1, "keygen", "me")
	p.run(1, "verify", "sums")

	p.app.Official = true
	p.run(2, "help", "encrypt", "extra")
	p.run(1, "config")
	p.wantError("check this copy")

	p.app.Official = false
	t.Setenv("CRYPTICALLY_CONFIG", "none")
	p.run(1, "config")
}

// TestTamperedCopy is a released program that somebody changed.
func TestTamperedCopy(t *testing.T) {
	p := start(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("0", 64) + "  " + release.FileName(runtime.GOOS, runtime.GOARCH) + "\n"))
	}))
	defer server.Close()

	p.app.Official, p.app.Releases = true, server.URL
	p.run(1, "keygen", "me")
	p.wantError("NOT THE PUBLISHED ONE")

	if files, _ := os.ReadDir("."); len(files) > 0 {
		t.Errorf("it made %v", files)
	}
}
