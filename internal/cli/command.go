package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// reference is where every command is described in full.
const reference = "https://github.com/nehemming/cryptically/blob/main/docs/commands.md"

type action func(a *App, ctx context.Context, args []string) error

// command is one of cryptically's commands. The help is made from these.
type command struct {
	name string
	// args is a short form of its arguments.
	args  string
	about string
	run   action
	// parts are the commands of a group, such as "cryptically key show". A group has no run.
	parts []command
}

// commands returns every command, in the order in which the help lists them.
func commands() []command {
	return []command{
		{name: "keygen", args: "NAME...", about: "make a key pair: NAME_private.pem and NAME_public.pem", run: (*App).keygen},
		{name: "encrypt", args: "--key PUBLIC FILE...", about: "encrypt files with a public key", run: (*App).encrypt},
		{name: "decrypt", args: "[--key PRIVATE] FILE...", about: "decrypt files, and join those that were split", run: (*App).decrypt},
		{name: "key", about: "look at keys, and keep them in the key folder", parts: []command{
			{name: "add", args: "FILE...", about: "copy keys into the key folder, to use them by name", run: (*App).keyAdd},
			{name: "list", about: "list the keys in the key folder", run: (*App).keyList},
			{name: "remove", args: "NAME...", about: "delete keys from the key folder", run: (*App).keyRemove},
			{name: "show", args: "FILE...", about: "show the type and the fingerprint of keys", run: (*App).keyShow},
			{name: "public", args: "FILE", about: "print the public key that belongs to a private key", run: (*App).keyPublic},
			{name: "passphrase", args: "FILE", about: "change the passphrase of a private key", run: (*App).keyPassphrase},
			{name: "split", args: "--shares NUMBER FILE", about: "split a private key into sheets of QR codes, to print", run: (*App).keySplit},
			{name: "join", args: "--output FILE SHEET...", about: "rebuild a private key from its sheets", run: (*App).keyJoin},
		}},
		{name: "qr", about: "make QR codes, and rebuild files from them", parts: []command{
			{name: "make", args: "FILE...", about: "make pictures of QR codes for encrypted files", run: (*App).qrMake},
			{name: "join", args: "--output FILE SCAN...", about: "rebuild a file from its QR codes", run: (*App).qrJoin},
		}},
		{name: "config", about: "show the settings, and where the configuration file is", run: (*App).config},
		{name: "version", about: "print the version, commit and checksum of this copy", run: (*App).version},
		{name: "verify", args: "[SHA256SUMS]", about: "compare this copy with its release", run: (*App).verify},
		{name: "help", args: "[COMMAND]", about: "describe a command, or list them all", run: (*App).help},
	}
}

func find(from []command, name string) (command, bool) {
	for _, next := range from {
		if next.name == name {
			return next, true
		}
	}

	return command{}, false
}

// start runs a command, or the part of a group that the arguments name.
func (c command) start(a *App, ctx context.Context, args []string) error {
	if len(c.parts) == 0 {
		return c.run(a, ctx, args)
	}

	if len(args) > 0 {
		if part, found := find(c.parts, args[0]); found {
			return part.start(a, ctx, args[1:])
		}

		if isHelp(args[0]) {
			a.print("Usage: cryptically " + c.name + " COMMAND\n\n" + sentence(c.about) + "\n\nCommands:\n" +
				listCommands(c.parts, "") + "\nMore: " + reference + "\n")

			return nil
		}
	}

	names := make([]string, len(c.parts))
	for i, part := range c.parts {
		names[i] = part.name
	}

	return fmt.Errorf("%w: cryptically %s %s", ErrUsage, c.name, strings.Join(names, "|"))
}

// help describes a command in the same way as its option --help.
func (a *App) help(ctx context.Context, args []string) error {
	args, err := a.parse(newFlags("help"), args, 0, -1)
	if err != nil {
		return err
	}

	if len(args) == 0 {
		a.print(usage())

		return nil
	}

	var (
		found command
		ok    bool
	)

	group := commands()

	for _, name := range args {
		if found, ok = find(group, name); !ok {
			return fmt.Errorf("%w: there is no command %q (see cryptically --help)", ErrUsage, strings.Join(args, " "))
		}

		group = found.parts
	}

	return found.start(a, ctx, []string{"--help"})
}

// usage is the help for cryptically itself.
func usage() string {
	return `cryptically encrypts files with a public key, and decrypts them with the matching private key.

Usage:
  cryptically COMMAND [OPTIONS] [ARGUMENTS]

Commands:
` + listCommands(commands(), "") + `
To start:
  cryptically keygen me
  cryptically encrypt --key me_public.pem --random notes.txt
  cryptically decrypt --key me_private.pem FILE.encoded

"cryptically help COMMAND" describes a command. In full: ` + reference + `
`
}

// listCommands has the commands of a group in place of the group.
func listCommands(from []command, group string) string {
	var text strings.Builder

	for _, next := range from {
		if len(next.parts) > 0 {
			text.WriteString(listCommands(next.parts, next.name+" "))
		} else {
			text.WriteString(entry(strings.TrimSpace(group+next.name+" "+next.args), next.about))
		}
	}

	return text.String()
}

// entry is a line of help. The text goes below a name that is too long to have it beside it.
func entry(name, about string) string {
	const width = 24

	if len(name) > width {
		return fmt.Sprintf("  %s\n  %*s  %s\n", name, width, "", about)
	}

	return fmt.Sprintf("  %-*s  %s\n", width, name, about)
}

func sentence(text string) string {
	return strings.ToUpper(text[:1]) + text[1:] + "."
}

// flagSet is the options of a command. Many have a short form too.
type flagSet struct {
	*flag.FlagSet

	short map[string]string
}

func newFlags(name string) *flagSet {
	return &flagSet{FlagSet: flag.NewFlagSet(name, flag.ContinueOnError), short: map[string]string{}}
}

func (f *flagSet) string(name, short, about string) *string {
	value := f.String(name, "", about)
	f.shorten(name, short)

	return value
}

func (f *flagSet) bool(name, short, about string) *bool {
	value := f.Bool(name, false, about)
	f.shorten(name, short)

	return value
}

func (f *flagSet) shorten(name, short string) {
	if short != "" {
		f.short[name] = short
		f.Var(f.Lookup(name).Value, short, "")
	}
}

func (f *flagSet) list() string {
	var text strings.Builder

	f.VisitAll(func(option *flag.Flag) {
		if len(option.Name) == 1 {
			return
		}

		name := optionName(option)
		if short, found := f.short[option.Name]; found {
			name = "-" + short + ", " + name
		}

		value, about := flag.UnquoteUsage(option)
		text.WriteString(entry(strings.TrimSpace(name+" "+strings.ToUpper(value)), about))
	})

	return text.String()
}

// synopsis returns how to use a command, and what it does.
func synopsis(name string) (use, about string) {
	group := commands()
	use = "cryptically"

	for part := range strings.FieldsSeq(name) {
		found, _ := find(group, part)
		use += " " + found.name
		group = found.parts

		if found.run != nil {
			return strings.TrimSpace(use + " " + found.args), sentence(found.about)
		}
	}

	return use, ""
}

// parse reads the options of a command and checks how many arguments there are. The options can be
// before the arguments, after them, or both. A maximum below zero means there is no limit.
func (a *App) parse(flags *flagSet, args []string, minimum, maximum int) ([]string, error) {
	use, about := synopsis(flags.Name())

	var found []string

	seen := map[flag.Value]bool{}

	for len(args) > 0 {
		rest, ended, err := readOptions(flags.FlagSet, args, seen)
		if errors.Is(err, flag.ErrHelp) {
			text := "Usage: " + use + "\n\n" + about + "\n"
			if options := flags.list(); options != "" {
				text += "\nOptions:\n" + options
			}

			a.print(text + "\nMore: " + reference + "#cryptically-" + strings.ReplaceAll(flags.Name(), " ", "-") + "\n")

			return nil, flag.ErrHelp
		} else if err != nil {
			return nil, fmt.Errorf("%w: %w (see cryptically %s --help)", ErrUsage, err, flags.Name())
		}

		// Everything that follows "--" is an argument.
		if ended {
			found = append(found, rest...)

			break
		}

		if args = rest; len(rest) > 0 {
			found, args = append(found, rest[0]), rest[1:]
		}
	}

	if len(found) < minimum || (maximum >= 0 && len(found) > maximum) {
		return nil, fmt.Errorf("%w: %s", ErrUsage, use)
	}

	return found, nil
}

// parseFiles is like parse, for one or more files. It replaces patterns such as *.txt with the files that
// match, because not every shell does that.
func (a *App) parseFiles(flags *flagSet, args []string) ([]string, error) {
	args, err := a.parse(flags, args, 1, -1)
	if err != nil {
		return nil, err
	}

	var files []string

	for _, arg := range args {
		files = append(files, expand(arg)...)
	}

	return files, nil
}

// expand returns the files that match a pattern. A file with exactly this name comes first, and without
// a match this is an ordinary name, so that the error is about that.
func expand(pattern string) []string {
	if _, err := os.Lstat(pattern); err == nil {
		return []string{pattern}
	}

	if found, err := filepath.Glob(pattern); err == nil && len(found) > 0 {
		return found
	}

	return []string{pattern}
}
