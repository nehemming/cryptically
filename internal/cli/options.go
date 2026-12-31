package cli

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"unicode/utf8"
)

var (
	errUnknownOption = errors.New("unknown option")
	errNeedsValue    = errors.New("needs a value")
	errNoValue       = errors.New("does not take a value")
	errOneDash       = errors.New("needs two dashes")
	errTwice         = errors.New("can be given only once")
	errFileOption    = errors.New("this could be an option or a file, because a file has this name (write ./ before file names and patterns, such as ./*.txt)")
)

const (
	oneDash  = "-"
	twoDash  = "--"
	helpWord = "help"
	helpFlag = "h"
)

// readOptions sets options from arguments, in the way of POSIX and GNU: one dash is for letters,
// which can be together, and two dashes are for a word. Package flag holds the options of a command,
// but does not tell those apart, so it does not read them.
//
// It stops at the first argument that is not an option, and returns what is left. Ended says that
// this follows "--", so all of it is arguments. An error never has the value of an option in it,
// which could be a secret. Seen has the options that were set before, so that none is given twice.
func readOptions(flags *flag.FlagSet, args []string, seen map[flag.Value]bool) (rest []string, ended bool, err error) {
	for len(args) > 0 {
		if args[0] == twoDash {
			return args[1:], true, nil
		}

		if !isOption(args[0]) {
			break
		}

		found, err := splitOption(flags, args[0])
		if err != nil {
			return nil, false, err
		}

		args = args[1:]

		for _, next := range found {
			if next.needsValue() {
				if len(args) == 0 {
					return nil, false, fmt.Errorf("%s %w", optionName(next.option), errNeedsValue)
				}

				next.value, args = args[0], args[1:]
			}

			if err := next.set(seen); err != nil {
				return nil, false, err
			}
		}
	}

	return args, false, nil
}

// isOption says whether an argument has the form of an option. A dash alone is standard input.
func isOption(arg string) bool {
	return len(arg) > 1 && strings.HasPrefix(arg, oneDash)
}

func isHelp(arg string) bool {
	return arg == twoDash+helpWord || arg == oneDash+helpFlag
}

// given is an option in an argument.
type given struct {
	option   *flag.Flag
	value    string
	hasValue bool
}

// needsValue says that the value is the next argument.
func (g given) needsValue() bool {
	return !g.hasValue && !isBool(g.option)
}

// set refuses an empty value. A script with a variable that is not set would otherwise turn off a check
// without a word. It also refuses a second value, because the first would be ignored.
func (g given) set(seen map[flag.Value]bool) error {
	if g.value == "" {
		return fmt.Errorf("%s %w", optionName(g.option), errNeedsValue)
	}

	if err := g.option.Value.Set(g.value); err != nil {
		return fmt.Errorf("%s: %w", optionName(g.option), err)
	}

	// The letter and the word of an option share this.
	if seen[g.option.Value] && !isBool(g.option) {
		return fmt.Errorf("%s %w", optionName(g.option), errTwice)
	}

	seen[g.option.Value] = true

	return nil
}

// splitOption returns the options in one argument, such as --env, --env=prod, -v or -vx. Only the
// last can need a value. For a request for help, the error is flag.ErrHelp.
func splitOption(flags *flag.FlagSet, arg string) ([]given, error) {
	// A pattern such as *.txt can match a file with this name, which somebody else chose.
	if _, err := os.Lstat(arg); err == nil {
		return nil, fmt.Errorf("%w: %q", errFileOption, arg)
	}

	if strings.HasPrefix(arg, twoDash) {
		return splitWord(flags, arg)
	}

	letters := arg[len(oneDash):]

	if word, _, _ := strings.Cut(letters, "="); utf8.RuneCountInString(word) > 1 && (word == helpWord || flags.Lookup(word) != nil) {
		return nil, fmt.Errorf("-%s %w: --%s", word, errOneDash, word)
	}

	var found []given

	for at, letter := range letters {
		name := string(letter)

		option := flags.Lookup(name)
		if option == nil {
			if name == helpFlag {
				return nil, flag.ErrHelp
			}

			return nil, fmt.Errorf("%w -%s", errUnknownOption, name)
		}

		if isBool(option) {
			found = append(found, given{option: option, value: "true"})

			continue
		}

		// What follows the letter is its value.
		value := letters[at+len(name):]

		return append(found, given{option: option, value: value, hasValue: value != ""}), nil
	}

	return found, nil
}

func splitWord(flags *flag.FlagSet, arg string) ([]given, error) {
	name, value, hasValue := strings.Cut(arg[len(twoDash):], "=")

	option := flags.Lookup(name)

	switch {
	case name == helpWord && !hasValue && option == nil:
		return nil, flag.ErrHelp
	case option == nil || utf8.RuneCountInString(name) == 1: // --v is not -v
		return nil, fmt.Errorf("%w --%s", errUnknownOption, name)
	case !isBool(option):
		return []given{{option: option, value: value, hasValue: hasValue}}, nil
	case hasValue:
		return nil, fmt.Errorf("--%s %w", name, errNoValue)
	}

	return []given{{option: option, value: "true"}}, nil
}

func isBool(option *flag.Flag) bool {
	value, ok := option.Value.(interface{ IsBoolFlag() bool })

	return ok && value.IsBoolFlag()
}

// optionName returns an option as it is written.
func optionName(option *flag.Flag) string {
	if utf8.RuneCountInString(option.Name) == 1 {
		return oneDash + option.Name
	}

	return twoDash + option.Name
}
