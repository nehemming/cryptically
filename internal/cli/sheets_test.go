package cli_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestKeySheets takes keys of every type through sheets, and uses them again.
func TestKeySheets(t *testing.T) {
	p := start(t)
	p.write("pass", passphrase)
	p.write("notes", "content")
	p.run(0, "keygen", "me")
	p.run(0, "keygen", "-p", "pass", "safe")
	p.run(0, "keygen", "-p", "pass", "-t", "rsa", "old")
	p.run(0, "keygen", "--signing", "me")

	for _, key := range []string{"me_private.pem", "safe_private.pem", "old_private.pem", "me_signing_private.pem"} {
		directory := t.TempDir()
		output := p.run(0, "key", "split", "--shares", "4", "--needed", "2", "-o", directory, key)

		if open := strings.HasPrefix(key, "me_"); open != strings.Contains(p.err.String(), "no passphrase") || open == strings.Contains(output, "still needs its passphrase") {
			t.Errorf("%s: got %s%s", key, output, p.err.String())
		}

		for _, sheets := range [][]string{{"sheet-1*", "sheet-4*"}, {"sheet-3*", "sheet-2*"}, {"*"}} {
			back := filepath.Join(t.TempDir(), "back.pem")
			args := []string{"key", "join", "-o", back}

			for _, sheet := range sheets {
				args = append(args, filepath.Join(directory, "*"+sheet))
			}

			joined := p.run(0, args...)
			if sum := regexp.MustCompile(`[0-9a-f]{64}`).FindString(output); sum == "" || !strings.Contains(joined, sum) {
				t.Errorf("%s: the checksums differ:\n%s%s", key, output, joined)
			}

			if p.read(back) != p.read(key) {
				t.Errorf("%s from %v: it is not the same", key, sheets)
			}
		}

		p.run(1, "key", "join", "-o", "none.pem", filepath.Join(directory, "*sheet-1*"))
		p.wantError("2 are needed, and 1")
	}

	if _, err := os.Stat("none.pem"); err == nil {
		t.Error("it made a key from too few sheets")
	}
}

func TestSheetProblems(t *testing.T) {
	p := start(t)
	p.run(0, "keygen", "--store", "me")
	p.run(0, "keygen", "me")
	p.write("text", "hello")

	// A key from the key folder, and every sheet needed.
	if got := p.run(0, "key", "split", "-s", "2", "me"); !strings.Contains(got, "All 2 sheets are needed") {
		t.Errorf("got %s", got)
	}

	for _, test := range []struct {
		code int
		want string
		args string
	}{
		{2, "--shares is needed", "split me"},
		{2, "whole number", "split -s many me"},
		{2, "whole number", "split -s 3 -n few me"},
		{2, "Usage", "split -s 3"},
		{1, "cannot be used together", "split -s 3 -n 1 me"},
		{1, "cannot be used together", "split -s 3 -n 4 me"},
		{1, "not a private key", "split -s 3 me_public.pem"},
		{1, "not a private key", "split -s 3 ./text"},
		{1, "nobody", "split -s 3 nobody"},
		{1, "none", "split -s 3 -o none me"},
		{2, "--output is needed", "join key-*.png"},
		{1, "no codes", "join -o x text"},
		{1, "none", "join -o x none"},
		{1, "already exists", "join -o me_private.pem key-*.png"},
	} {
		p.run(test.code, append([]string{"key"}, strings.Fields(test.args)...)...)

		if test.want != "Usage" {
			p.wantError(test.want)
		}
	}

	p.run(1, "qr", "join", "-o", "x", "key-*.png")
	p.wantError("use cryptically key join")
}
