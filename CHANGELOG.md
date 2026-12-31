# Changelog

This project uses [semantic versioning](https://semver.org).

## Unreleased

One program, `cryptically`, replaces `gocrypt` and `gokeygen`, and the package `cryptically` replaces `filecrypto`.

### Added

- Post-quantum keys, which are the default. A configuration file or an environment variable can make RSA the default.
- Options in the POSIX and GNU style.
- Splitting, with an encrypted manifest for parts with random names.
- Optional signatures, with Ed25519 and ML-DSA-65 together. `keygen --signing`, `encrypt --sign` and `decrypt --signer`.
- Compression, and text files.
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
- `version` and `verify`. A copy from a public release checks itself.
- Ctrl-C stops everything, and leaves no unfinished files.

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
