//go:build darwin || linux

package cli_test

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/nehemming/cryptically/internal/cli"
	"github.com/nehemming/cryptically/internal/interrupt"
	"golang.org/x/sys/unix"
)

// useTerminal gives this process a new terminal, and returns the side that the user types on.
func useTerminal(t *testing.T) (user, terminal *os.File) {
	t.Helper()

	user, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no terminals here: %v", err)
	}

	t.Cleanup(func() { _ = user.Close() })

	name, err := unlockTerminal(int(user.Fd()))
	if err != nil {
		t.Fatal(err)
	}

	terminal, err = os.OpenFile(name, os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = terminal.Close() })

	// Closing the terminal waits until somebody has read what is on it.
	go func() { _, _ = io.Copy(io.Discard, user) }()

	useFiles(t, terminal)

	return user, terminal
}

func useFiles(t *testing.T, input *os.File) {
	t.Helper()

	prompts, err := os.Create(filepath.Join(t.TempDir(), "prompts"))
	if err != nil {
		t.Fatal(err)
	}

	stdin, stderr := os.Stdin, os.Stderr
	os.Stdin, os.Stderr = input, prompts

	t.Cleanup(func() {
		os.Stdin, os.Stderr = stdin, stderr
		_ = prompts.Close()
	})
}

func echoes(t *testing.T, terminal *os.File) bool {
	t.Helper()

	state, err := unix.IoctlGetTermios(int(terminal.Fd()), getTermios)
	if err != nil {
		t.Fatal(err)
	}

	return state.Lflag&unix.ECHO != 0
}

// waitForQuiet waits until the terminal does not show what is typed.
func waitForQuiet(t *testing.T, terminal *os.File) {
	t.Helper()

	for range 1000 {
		if !echoes(t, terminal) {
			return
		}

		time.Sleep(5 * time.Millisecond)
	}

	t.Fatal("the terminal still shows what is typed")
}

type answer struct {
	text []byte
	err  error
}

func ask(ctx context.Context) <-chan answer {
	done := make(chan answer, 1)

	go func() {
		text, err := cli.Terminal(ctx, "Passphrase: ")
		done <- answer{text, err}
	}()

	return done
}

func TestTerminal(t *testing.T) {
	user, terminal := useTerminal(t)
	done := ask(t.Context())

	waitForQuiet(t, terminal)

	if _, err := user.WriteString("four quiet lamps\n"); err != nil {
		t.Fatal(err)
	}

	if got := <-done; got.err != nil || string(got.text) != "four quiet lamps" {
		t.Errorf("got %q, %v", got.text, got.err)
	}

	if !echoes(t, terminal) {
		t.Error("the terminal does not show what is typed any more")
	}

	prompt, err := os.ReadFile(os.Stderr.Name())
	if err != nil || string(prompt) != "Passphrase: \n" {
		t.Errorf("got %q, %v", prompt, err)
	}
}

func TestTerminalCtrlC(t *testing.T) {
	user, terminal := useTerminal(t)
	ctx, cancel := context.WithCancelCause(t.Context())
	done := ask(ctx)

	waitForQuiet(t, terminal)

	cause := &interrupt.Error{Signal: syscall.SIGINT}
	cancel(cause)

	if got := <-done; !errors.Is(got.err, cause) || got.text != nil {
		t.Errorf("got %q, %v", got.text, got.err)
	}

	if !echoes(t, terminal) {
		t.Error("the terminal does not show what is typed any more")
	}

	// In the program, the process ends here. This ends the read that was left behind.
	if _, err := user.WriteString("\n"); err != nil {
		t.Fatal(err)
	}
}

func TestNotATerminal(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "file"))
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = file.Close() }()

	useFiles(t, file)

	if got := <-ask(t.Context()); got.err == nil {
		t.Errorf("got %q", got.text)
	}
}
