# Contributing

## Making a change

1. Create a branch from `main`.
2. Make the change, with tests. Bug fixes need a test that fails without the fix.
3. Run `make check`. It runs everything CI runs, and needs Docker for one of the checks. `make test` is enough while you work.
4. Open a pull request.

## Layout

| Package | Purpose |
| --- | --- |
| `cryptically` | The library: keys, the format, and files |
| `qr` | Creates QR code images, and rebuilds a file from them or from scanned text. Reads only its own images, because photos would need too many dependencies |
| `cmd/cryptically` | The program |
| `internal/cli` | The commands |
| `internal/config` | The settings |
| `internal/atomicfile` | Creates files that appear only when they are complete |
| `internal/release` | Compares the program with its published checksums |
| `internal/interrupt`, `internal/coredump`, `internal/paths`, `internal/privatefile` | From [credrun](https://github.com/nehemming/credrun): cancelling, crash files, places for files, and permissions |

## Rules

- **No cryptography of our own.** Use Go's standard library. Anything else is a decision for the maintainer.
- **Few dependencies.** `make deps-check` fails if there is a new one.
- **The format is a promise.** Never change what `testdata/v1` tests. A change to the format needs a new version of it, and an update to [docs/format.md](docs/format.md).
- **Never show a secret.** Errors and messages must not include content, keys or passphrases.
- **Treat every encrypted file as hostile**, even one that decrypts. Anyone can have the public key.
- **Everything can be cancelled**, and leaves nothing behind.
- Exported names need doc comments. A change in behavior needs an update in `docs`, and a line in `CHANGELOG.md`.
- Commit messages and pull request titles follow [Conventional Commits](https://www.conventionalcommits.org).

## Releasing

1. In `CHANGELOG.md`, move the entries under `Unreleased` to a heading for the version. Merge that.
2. Tag that commit on `main`, and push the tag:

   ```bash
   git tag -a v1.2.3 -m v1.2.3
   ```

   ```bash
   git push origin v1.2.3
   ```

The workflow runs every check, builds the programs with GoReleaser, uploads them as a draft, checks the draft, and publishes it. Never move a tag, because programs check themselves against the checksums of their version.

While the repository is private, a release has no CodeQL scan and no Sigstore attestation, because GitHub does not offer them, and the programs do not check themselves. All three start with the first release after it is public. Before that, turn on CodeQL's default setup in the settings of the repository, because a public release needs its scan.

The macOS programs are not signed by Apple, so macOS warns about one that was downloaded with a browser.
