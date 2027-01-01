// Package cli implements the cryptically command line.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"

	"github.com/nehemming/cryptically/internal/interrupt"
)

const (
	exitFailure = 1
	exitUsage   = 2
	// exitSignal is what shells add to a signal number to make an exit code.
	exitSignal = 128
)

// ErrUsage reports a mistake on the command line.
var ErrUsage = errors.New("usage")

// App is the cryptically program.
type App struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// Ask asks the user for a passphrase, which must not be shown.
	Ask func(ctx context.Context, prompt string) ([]byte, error)

	Version string
	Commit  string
	// Official says that this copy was built for a public release, so it has to match that.
	Official bool
	// Releases is the address of the published releases.
	Releases string
}

// Run runs cryptically with command line arguments and returns its exit code. Ctrl-C cancels it.
func (a *App) Run(ctx context.Context, args []string) int {
	ctx, stop := interrupt.Context(ctx)
	defer stop()

	err := a.dispatch(ctx, args)
	if err != nil && ctx.Err() != nil {
		err = context.Cause(ctx)
	}

	var canceled *interrupt.Error

	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, &canceled):
		a.report(err)

		return exitSignal + int(canceled.Signal)
	case errors.Is(err, ErrUsage):
		a.report(err)

		return exitUsage
	default:
		a.report(err)

		return exitFailure
	}
}

func (a *App) dispatch(ctx context.Context, args []string) error {
	flags := newFlags("cryptically")
	version := flags.bool("version", "", "print the version")

	args, _, err := readOptions(flags.FlagSet, args, map[flag.Value]bool{})
	if errors.Is(err, flag.ErrHelp) {
		a.print(usage())

		return nil
	} else if err != nil {
		return fmt.Errorf("%w: %w (see cryptically --help)", ErrUsage, err)
	}

	if *version {
		a.print("cryptically " + a.Version + "\n")

		return nil
	}

	if len(args) == 0 {
		return fmt.Errorf("%w: name a command (see cryptically --help)", ErrUsage)
	}

	next, found := find(commands(), args[0])
	if !found {
		return fmt.Errorf("%w: there is no command %q (see cryptically --help)", ErrUsage, args[0])
	}

	// These still work in a copy that is wrong, to find out what it is.
	if next.name != "version" && next.name != "verify" && next.name != "help" {
		if err := a.requireRelease(ctx); err != nil {
			return err
		}
	}

	return next.start(a, ctx, args[1:])
}

// print writes to standard output. A failed write has nowhere to be reported.
func (a *App) print(text string) {
	_, _ = io.WriteString(a.Stdout, printable(text))
}

func (a *App) report(err error) {
	a.warn("cryptically: " + oneLine(err.Error()))
}

// warn writes a line to standard error.
func (a *App) warn(text string) {
	_, _ = io.WriteString(a.Stderr, printable(text)+"\n")
}

// oneLine keeps a name that somebody else chose from looking like a line of its own.
func oneLine(text string) string { return strings.ReplaceAll(text, "\n", `\n`) }

// printable replaces characters that could control a terminal, except new lines. The text can have
// names in it that somebody else chose, and those need oneLine first.
func printable(text string) string {
	var clean strings.Builder

	for _, r := range text {
		if r == '\n' || unicode.IsPrint(r) {
			clean.WriteRune(r)
		} else {
			clean.WriteString(strings.Trim(strconv.QuoteRuneToASCII(r), "'"))
		}
	}

	return clean.String()
}
