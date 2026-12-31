# Changelog

This project uses [semantic versioning](https://semver.org).

## Unreleased

One program, `cryptically`, replaces `gocrypt` and `gokeygen`, and the package `cryptically` replaces `filecrypto`.

### Added

- Post-quantum keys, which are the default. A configuration file or an environment variable can make RSA the default.
- Options in the POSIX and GNU style.
- Splitting, with an encrypted manifest for parts with random names.
- Optional signatures, with Ed25519 and ML-DSA-65 together. `keygen --signing`, `encrypt --sign` and `decrypt --signer`.
- Compression.
- Files as text, for email. They can be read even if an email program changed the lines.
- A key folder, to use keys by name, with `key add`, `key list`, `key remove` and `keygen --store`. `decrypt` finds the key that fits, and shows the name of a known signer.
- Keys from environment variables, with `CRYPTICALLY_KEY` or `env:NAME`, so that credrun can supply them from a password manager.
- Patterns such as `*.txt` in place of a list of files, also on Windows.
- QR code images of encrypted files. `qr join` rebuilds the file from the images, or from the text that a QR code reader found. Images can be resized, turned by 90, 180 or 270 degrees, or mirrored. It does not read photos.
- One series of QR codes for a split file, which starts with the manifest.
- `key split` and `key join`, to keep a private key on printed sheets of QR codes, of which a chosen number rebuild it.
- SHA-256 checksums of the content, inside the file and on the screen.
- An optional passphrase for private keys, which Argon2id and AES-256-GCM then protect, and a command to change it.
- `--as`, to choose the name of a decrypted file.
- `--name`, to decrypt a file that was renamed.
- `version` and `verify`. A copy from a release checks itself.
- Signed programs for macOS, a Homebrew cask, packages for Ubuntu and Debian, and an installer for Windows.
- Ctrl-C stops everything, and leaves no unfinished files.

### Security

These problems were found in reviews before the first release, and fixed:

- A received file whose name looked like an option, such as `--key=x.txt`, could change a later command that used a pattern. Such names are refused, and an option cannot be given twice.
- A signed file could be listed in a false manifest, and then had another name with a signature that looked right. The parts of a manifest now have a binding of their own.
- `decrypt --stdout` wrote content before it had refused a wrong signature of a known signer.
- A key name that was not in the key folder could match a file in the current directory.
- A key could be reached through a link or directory that other users could change.
- With `--force`, a received file could replace a key, or an encrypted file that was still to be read.
- The names of the pictures from `key split` had a part of a checksum of the first sheet.
- A file that gocrypt made without a key was accepted if no key was named. It now needs `--unencrypted`.
- Content and file names could send control characters to a terminal.
- Decrypted content could be left on the disk if the system killed the program during `decrypt`.
- A small text file could make `qr join` use a large amount of memory.
- With `--force`, one file could replace another from the same command, or a key that was given by its name in the key folder.
- If `decrypt --force` failed, putting the old file back could replace a file that another program had just made.

### Changed

- Files have a new format. Those that gocrypt made can still be read, and so can keys from gokeygen.
- Random names have 128 random bits, and not 48.
- New RSA keys have 4096 bits, and not 2048.
- New files are readable by their owner only, and nothing is replaced without `--force`.
- GitHub Actions replaces CircleCI.

### Removed

- `-P`, which put the passphrase on the command line.
- Encoding without a key, which did not encrypt.

### Security

- The name inside an encrypted file could make gocrypt write to another directory. It is now checked.
