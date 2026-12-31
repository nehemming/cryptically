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

The workflow does the rest. Never move a tag, because programs check themselves against the checksums of their version.

| Job | What it does | What it can reach |
| --- | --- | --- |
| Check | Runs every check of a pull request again, and requires a clean CodeQL scan | Nothing that is secret |
| Build | Builds the programs and the packages with GoReleaser | Nothing that is secret |
| Sign for macOS | Signs the macOS programs, waits until Apple has checked them for malware, and lists the checksums | The Apple secrets |
| Publish | Attests every file with Sigstore, uploads a draft, checks it, and publishes it | Can write to the repository. It runs no build tools |
| Homebrew | Copies the cask to the tap, unless the version is a pre-release | A key for the tap only |

To build all of it on your own computer without publishing, run `make snapshot`. The files are in `dist/release`. `make test-deb` tries the Linux packages. GitHub installs and removes the Windows installer. Nothing there runs the macOS programs, so before a release, run `make check` on a Mac.

| File in `installer` | Purpose |
| --- | --- |
| `tools.sh` | Downloads `rcodesign`, which signs for macOS on any computer, and compares it with a checksum. To update it, change the version and the checksums |
| `collect.sh` | Gives the files the names that a release has |
| `build-msi.sh`, `cryptically.wxs` | Make the Windows installer, with Docker |
| `sign-macos.sh` | Signs the macOS programs, and sends them to Apple |
| `finish.sh`, `cryptically.rb` | List the checksums, and make the Homebrew cask |

### Setting up the repository

Do this once, before the first release:

- **Visibility:** public. The workflow refuses to release from a private repository, because programs could not download their checksums from it.
- **A ruleset for `main`:** require a pull request, a linear history, and the status check `All checks passed`. Block force pushes and deletion.
- **A ruleset for tags that match `v*`:** let only repository admins create, change or delete them. Whoever can push such a tag can publish a release.
- **Actions:** allow only those of GitHub, and require a full commit SHA for each. Give workflows read access by default.
- **Releases:** turn on immutable releases.
- **Security:** turn on private vulnerability reporting, which `SECURITY.md` links to, secret scanning, push protection, CodeQL's default setup, and Dependabot's alerts and security updates.
- **An environment named `apple`**, which only tags that match `v*` can use, with these secrets:
  - `APPLE_CERTIFICATE_P12`: a certificate of the type **Developer ID Application**, exported with its private key as a `.p12` file, and encoded with `base64`.
  - `APPLE_CERTIFICATE_PASSWORD`: the password of that file.
  - `APPLE_API_KEY`: the text of the `.p8` file of a team key from App Store Connect, with the role Developer.
  - `APPLE_API_KEY_ID` and `APPLE_API_ISSUER_ID`: the IDs that App Store Connect shows for that key.
- **An environment named `homebrew-tap`**, which only tags that match `v*` can use, with the secret `HOMEBREW_TAP_KEY`. This is the private half of a deploy key with write access to `nehemming/homebrew-tap`.
