// Command cryptically encrypts files with a public key, decrypts them with the matching private key,
// and creates those keys.
//
// Usage:
//
//	cryptically COMMAND [OPTIONS] [ARGUMENTS]
//
// To start, make a key pair, encrypt with the public key, and decrypt with the private key:
//
//	cryptically keygen me
//	cryptically encrypt --key me_public.pem --random notes.txt
//	cryptically decrypt --key me_private.pem FILE.encoded
//
// "cryptically --help" lists the commands, and "cryptically COMMAND --help" the options of one. To
// do the same in a Go program, see package [github.com/nehemming/cryptically].
package main

import (
	"cmp"
	"context"
	"os"
	"runtime/debug"

	"github.com/nehemming/cryptically/internal/cli"
	"github.com/nehemming/cryptically/internal/coredump"
	"github.com/nehemming/cryptically/internal/release"
)

// The linker sets these. See .goreleaser.yaml.
var (
	version string
	commit  string
	// official is "yes" only in the programs of a public release.
	official string
)

func main() {
	coredump.Forbid() // until the process ends

	os.Exit(newApp().Run(context.Background(), os.Args[1:]))
}

func newApp() *cli.App {
	info, _ := debug.ReadBuildInfo()
	builtVersion, builtCommit := stamp(info)

	return &cli.App{
		Stdin:    os.Stdin,
		Stdout:   os.Stdout,
		Stderr:   os.Stderr,
		Ask:      cli.Terminal,
		Version:  builtVersion,
		Commit:   builtCommit,
		Official: official == "yes",
		Releases: release.URL,
	}
}

// stamp returns the version and commit that the linker set. For a program built without them, such as
// with go install, it returns what Go recorded.
func stamp(info *debug.BuildInfo) (builtVersion, builtCommit string) {
	builtVersion, builtCommit = version, commit

	if info != nil {
		builtVersion = cmp.Or(builtVersion, info.Main.Version)

		for _, setting := range info.Settings {
			if setting.Key == "vcs.revision" {
				builtCommit = cmp.Or(builtCommit, setting.Value)
			}
		}
	}

	return cmp.Or(builtVersion, "unknown"), cmp.Or(builtCommit, "unknown")
}
