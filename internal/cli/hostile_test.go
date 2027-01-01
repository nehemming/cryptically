package cli_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nehemming/cryptically"
)

// TestNamesThatAreOptions has files that somebody else named after an option, for a pattern to match.
func TestNamesThatAreOptions(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "me")
	p.run(0, "keygen", "mallory")
	p.write("notes.txt", "secret")
	p.write("x.txt", p.read("mallory_public.pem"))
	p.write("--key=x.txt", "")

	// The shell puts the names in the place of *.txt.
	p.run(2, "encrypt", "--key", "me_public.pem", "--key=x.txt", "notes.txt", "x.txt")
	p.wantError("a file has this name")
	p.run(0, "encrypt", "--key", "me_public.pem", "./--key=x.txt", "./notes.txt", "./x.txt")
	p.run(0, "decrypt", "-c", "--key", "me_private.pem", "./notes.txt.encoded")

	// It cannot be given twice either, in any form.
	for _, args := range [][]string{{"--key", "mallory_public.pem"}, {"-kmallory_public.pem"}, {"--key=mallory_public.pem"}} {
		p.run(2, append([]string{"encrypt", "-f", "-k", "me_public.pem", "notes.txt"}, args...)...)
		p.wantError("only once")
	}

	// Decrypting does not make such a file.
	p.run(1, "decrypt", "--key", "me_private.pem", "-o", t.TempDir(), "./--key=x.txt.encoded")
	p.wantError("starts with a dash")
	p.run(0, "decrypt", "--key", "me_private.pem", "-o", t.TempDir(), "--as", "x", "./--key=x.txt.encoded")
}

// TestMissingKeyIsNotAFile has a file in the current directory with the name of a key that is not stored.
func TestMissingKeyIsNotAFile(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "--store", "me")
	p.run(0, "keygen", "mallory")
	p.run(0, "keygen", "--signing", "mallory")
	p.write("notes", "secret")
	p.write("anna", p.read("mallory_public.pem"))
	p.write("bob", p.read("mallory_signing_public.pem"))

	p.run(1, "encrypt", "-k", "anna", "notes")
	p.wantError("to use the file, write ." + string(filepath.Separator) + "anna")
	p.run(0, "encrypt", "-k", "me", "--sign", "mallory_signing_private.pem", "notes")
	p.run(1, "decrypt", "--signer", "bob", "-o", t.TempDir(), "notes.encoded")
	p.run(0, "decrypt", "--signer", "./bob", "-o", t.TempDir(), "notes.encoded")

	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		return
	}

	// A folder that cannot be read is not an empty one.
	folder := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "cryptically", "keys")
	if err := os.Chmod(folder, 0); err != nil {
		t.Fatal(err)
	}

	defer func() { _ = os.Chmod(folder, 0o700) }()

	p.run(1, "encrypt", "-f", "-k", "me_public.pem", "notes")
	p.wantError("permission denied")
}

// TestOneFileDoesNotReplaceAnother has files with the same name, from different directories.
func TestOneFileDoesNotReplaceAnother(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "me")

	for _, directory := range []string{"a", "b", "out"} {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}

		p.write(filepath.Join(directory, "pay.txt"), directory)
	}

	one, two := filepath.Join("a", "pay.txt"), filepath.Join("b", "pay.txt")
	p.run(2, "encrypt", "-f", "-k", "me_public.pem", "-o", "out", one, two)
	p.wantError("the same name")
	p.run(0, "encrypt", "-r", "-k", "me_public.pem", "-o", t.TempDir(), one, two)
	p.run(0, "encrypt", "-k", "me_public.pem", "-o", "a", one)
	p.run(0, "encrypt", "-k", "me_public.pem", "-o", "b", two)
	p.run(1, "decrypt", "-f", "-k", "me_private.pem", "-o", "out", one+".encoded", two+".encoded")

	if got := p.read(filepath.Join("out", "pay.txt")); got != "a" {
		t.Errorf("got %q", got)
	}
}

func TestReceivedNames(t *testing.T) {
	for _, name := range []string{"-rf", "--key=x", ".bashrc", "a\u3164b", "a\u2800b", "a\u202eb", "a\x1bb", "../a", "a/b", ""} {
		if err := cryptically.CheckReceivedName(name); err == nil {
			t.Errorf("%q was accepted", name)
		}
	}

	// A screenshot on a Mac has a narrow space in its name.
	for _, name := range []string{"a-b", "Screenshot at 9.41.00\u202fAM.png", "héllo.txt", "日本語.txt"} {
		if err := cryptically.CheckReceivedName(name); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
}

// TestForceKeepsWhatMatters has names from a sender that are those of other files here.
func TestForceKeepsWhatMatters(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "me")
	p.run(0, "keygen", "other")

	for _, directory := range []string{"evil", "parts", "in"} {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	p.write("b.txt", strings.Repeat("genuine ", 1000))
	p.run(0, "encrypt", "-k", "me_public.pem", "b.txt")
	p.run(0, "encrypt", "-k", "me_public.pem", "-t", "-s", "5K", "-o", "parts", "b.txt")

	// Mallory's files decrypt to the name of a file that comes later, of a part, and of a key.
	for name, directory := range map[string]string{"b.txt.encoded": ".", "b.txt-002.encoded": "parts", "other_private.pem": "."} {
		path := filepath.Join("evil", name)
		p.write(path, "EVIL")
		p.run(0, "encrypt", "-f", "-r", "--prefix", "0", "-k", "me_public.pem", "-o", "in", path)

		first, err := filepath.Glob(filepath.Join("in", "0*"))
		if err != nil || len(first) != 1 {
			t.Fatal(first, err)
		}

		before := p.read(filepath.Join(directory, name))
		p.run(1, "decrypt", "-f", "-k", "me_private.pem", "-o", directory, first[0])
		p.wantError("refusing to replace")
		p.run(1, "decrypt", "-f", "-k", "me_private.pem", "-o", directory, first[0], "b.txt.encoded")

		if p.read(filepath.Join(directory, name)) != before {
			t.Errorf("%s was replaced", name)
		}

		if err := os.Remove(first[0]); err != nil {
			t.Fatal(err)
		}
	}

	// These are keys too, and one has much text before it.
	for name, content := range map[string]string{
		"chain.pem":       strings.Repeat("a certificate\n", 5000) + p.read("other_private.pem"),
		"anna_public.pem": p.read("other_public.pem"),
		"pgp.asc":         "-----BEGIN PGP PRIVATE KEY BLOCK-----\n",
		"login.ppk":       "PuTTY-User-Key-File-3: ssh-ed25519\n",
		"age.txt":         "# created\nAGE-SECRET-KEY-1ABC\n",
		"plugin.txt":      "AGE-PLUGIN-YUBIKEY-1ABC\n",
		"receiver.txt":    "age1" + strings.Repeat("q", 58) + "\n",
		"ssh2":            "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\n",
		"id_ed25519.pub":  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHV1 me@example\n",
		"authorized_keys": "# mine\nrestrict,pty sk-ssh-ed25519@openssh.com AAAAGnNrLXNz me@example\n",
	} {
		p.write(filepath.Join("evil", name), "EVIL")
		p.run(0, "encrypt", "-f", "-k", "me_public.pem", "-o", "in", filepath.Join("evil", name))
		p.write(name, content)
		p.run(1, "decrypt", "-f", "-k", "me_private.pem", filepath.Join("in", name+".encoded"))
		p.wantError("refusing to replace")
	}

	// Another file can still be replaced.
	p.run(0, "decrypt", "-f", "-k", "me_private.pem", "b.txt.encoded")
}

// TestEncryptKeepsInputs would replace a file before it is read.
func TestEncryptKeepsInputs(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "me")
	p.write("n", "one")
	p.write("n.encoded", "two")
	p.run(1, "encrypt", "-f", "-k", "me_public.pem", "n", "n.encoded")
	p.wantError("in use: n.encoded")

	// Nor does it replace the key that it signs with.
	p.run(0, "keygen", "--signing", "me")
	p.write("me_signing_private", "three")
	p.run(1, "encrypt", "-f", "-k", "me_public.pem", "--sign", "me_signing_private.pem", "-e", "pem", "me_signing_private")
	p.wantError("in use: me_signing_private.pem")

	// The same is true for keys that are given by their names in the key folder.
	p.run(0, "keygen", "--store", "you")
	p.run(0, "keygen", "--store", "--signing", "you")

	folder := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "cryptically", "keys")
	for _, name := range []string{"you_public", "you_signing_private"} {
		p.write(name, "four")
		before := p.read(filepath.Join(folder, name+".pem"))
		p.run(1, "encrypt", "-f", "-k", "you", "--sign", "you", "-e", "pem", "-o", folder, name)
		p.wantError("in use")

		if p.read(filepath.Join(folder, name+".pem")) != before {
			t.Errorf("%s was replaced", name)
		}
	}

	if got := p.read("n.encoded"); got != "two" {
		t.Errorf("got %q", got)
	}
}
