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
