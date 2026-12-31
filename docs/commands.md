# Commands

Options are in the POSIX and GNU style. One dash is for letters, which can be together, and two are for words: `-rzk me_public.pem` is the same as `--random --compress --key me_public.pem`. Options can be before or after the files. After `--`, everything is a file.

Commands that take several files also accept patterns such as `./*.txt`, in every shell and on Windows. Begin a pattern with `./` or a directory. Otherwise, a file whose name starts with a dash could be taken for an option. If there is a file with the name of an option, the command stops and says so.

An option can be given only once, unless it has no value.

Where a key is needed, give the path of its file, its name in the [key folder](configuration.md#the-key-folder), `-` for standard input, or `env:NAME` for an environment variable that contains the key.

Sizes are in bytes, or end in `K`, `M` or `G` for multiples of 1024.

No command replaces a file unless you use `--force`, and `keygen` never does. Ctrl-C stops any command. It leaves no unfinished files, unless you press it twice or the system ends the program by force. What is left then has a name that starts with `.cryptically-`, and you can delete it. One that starts with `.cryptically-old-` is different: it is the file that was being replaced with `--force`. If that is missing, give it its name back. The [security guide](security.md) says when it could contain decrypted content.

| Exit code | Meaning |
| --- | --- |
| 0 | It worked |
| 1 | It failed |
| 2 | The command line is wrong |
| 130 | You pressed Ctrl-C |

## Passphrases

A command that needs a passphrase takes it from the first of these that is there:

1. `--passphrase-file`, or standard input if that is `-`. A line break at the end is not part of it.
2. The environment variable `CRYPTICALLY_PASSPHRASE`.
3. You, in the terminal.

A new passphrase needs at least 12 characters.

## cryptically keygen

`cryptically keygen NAME...`

Makes `NAME_private.pem` and `NAME_public.pem` for each name, and prints their fingerprints. The private keys have no passphrase unless you ask for one with `--passphrase` or `--passphrase-file`. All of the names then have the same one.

With `--signing`, it makes `NAME_signing_private.pem` and `NAME_signing_public.pem`. These only prove who sent a file, and are not needed to encrypt or decrypt.

| Option | |
| --- | --- |
| `-t`, `--type TYPE` | `pq` for post-quantum, or `rsa` for RSA with 4096 bits. The default is in the [configuration](configuration.md), or `pq` |
| `--signing` | Make keys for signatures. They have one type, so this is not used with `--type` |
| `--passphrase` | Protect the private key with a passphrase. It comes from `CRYPTICALLY_PASSPHRASE` if that is set. Otherwise, the command asks for it |
| `-p`, `--passphrase-file FILE` | Protect the private key with the passphrase in this file |
| `--store` | Put the keys in the [key folder](configuration.md#the-key-folder), to use them by name |

## cryptically encrypt

`cryptically encrypt --key PUBLIC FILE...`

Encrypts each file, and leaves the original as it is. `-` is standard input. It prints the SHA-256 checksum of the original.

| Option | |
| --- | --- |
| `-k`, `--key FILE` | The public key of the receiver. Files are decrypted with the matching private key. Required |
| `--sign FILE` | Sign with this private key, which `keygen --signing` made. Without it, nothing in the file says who made it. [Signatures](security.md#signatures) says what a signature gives away |
| `-p`, `--passphrase-file FILE` | Read the passphrase of the signing key from a file |
| `-o`, `--output DIRECTORY` | Where to put the encrypted files |
| `-r`, `--random` | Give them random names, which are then needed to decrypt |
| `--prefix TEXT` | Start random names with this |
| `-z`, `--compress` | Make the content smaller first, with DEFLATE, the method of zip files |
| `-s`, `--split SIZE` | Split into files of at most this size |
| `-t`, `--text` | Write base64 text, to paste into a message. It is a third larger |
| `-e`, `--extension TEXT` | What names end with. The default is in the configuration, or `.encoded` |
| `-f`, `--force` | Replace files that are already there |

### Split files

With `--random`, each part has a random name, and so does a **manifest**. The manifest is encrypted too. It has the names of the parts in order, their checksums, and a secret without which the parts cannot be decrypted. All of the files look alike, so note which one is the manifest.

Without `--random`, the parts are `notes.txt-001.encoded`, `notes.txt-002.encoded` and so on. The numbers give the order, so there is no manifest. If parts of an earlier and longer split are there, remove them first.

## cryptically decrypt

`cryptically decrypt [--key PRIVATE] FILE...`

Decrypts each file, gives it its original name, and prints its checksum. For a split file, give it the manifest, or any numbered part. All of the parts have to be in the same directory. `decrypt ./*.encoded` works too.

It also reads files that `gocrypt` made.

Without `--key`, it uses `CRYPTICALLY_KEY` if that is set, or else finds the key in the [key folder](configuration.md#the-key-folder) that fits. Keys with a passphrase are tried last.

If a file is signed, and the key folder has the public key of the signer, the signature is checked and their name is shown. A wrong signature is an error. A file that is not signed, or is from an unknown signer, is still decrypted, and the output says so. Use `--signer` to refuse those.

| Option | |
| --- | --- |
| `-k`, `--key FILE` | Your private key |
| `-p`, `--passphrase-file FILE` | Read its passphrase from a file |
| `--signer FILE` | The public signing key of who you expect the file from. If they did not sign it for you, this fails and writes nothing. Without this option, only signatures from people in your key folder are checked |
| `-o`, `--output DIRECTORY` | Where to put the decrypted files |
| `-n`, `--name NAME` | The name that the encrypted file had, if it was renamed |
| `--as NAME` | The name for the decrypted file. It is needed if the original name is not safe to use, or starts with a dot, such as `.env` |
| `--unencrypted` | Read files that `gocrypt` made without a key. Anyone could have written them, so they are refused without this option |
| `-c`, `--stdout` | Write the content to standard output. In a terminal, characters that control it are shown as text, such as `\x1b`. If the exit code is not 0, do not use what it wrote, because the end could be missing |
| `--max-size SIZE` | The most that a compressed file can expand to. The default is `10G` |
| `-f`, `--force` | Replace files that are already there, but never a key or an encrypted file |

## cryptically key add

`cryptically key add FILE...`

Copies keys of any kind into the [key folder](configuration.md#the-key-folder), and shows their fingerprints. `anna_public.pem` gets the name `anna`. With a private key, its public key is added too, and the passphrase stays as it is. A key in the folder is never replaced.

| Option | |
| --- | --- |
| `-n`, `--name NAME` | The name for the key. Needed for standard input or `env:VARIABLE` |
| `-p`, `--passphrase-file FILE` | Read the passphrase of a private key from a file |

## cryptically key list

`cryptically key list`

Lists the keys in the key folder with their types and fingerprints. It never asks for a passphrase.

## cryptically key remove

`cryptically key remove NAME...`

Deletes keys from the key folder. Signing keys have names such as `me_signing`.

| Option | |
| --- | --- |
| `-f`, `--force` | Remove private keys too. Without a copy, files for them can never be decrypted |

## cryptically key show

`cryptically key show FILE...`

Shows the type and the fingerprint of public or private keys, of both kinds. Compare the fingerprint of a public key with its owner before you use it.

| Option | |
| --- | --- |
| `-p`, `--passphrase-file FILE` | Read the passphrase of a private key from a file |

## cryptically key public

`cryptically key public FILE`

Prints the public key that belongs to a private key, if you have lost it.

| Option | |
| --- | --- |
| `-p`, `--passphrase-file FILE` | Read the passphrase of the private key from a file |

## cryptically key passphrase

`cryptically key passphrase FILE`

Changes the passphrase of a private key, in place. It asks for the new one, or reads it from `--new-passphrase-file`, and never takes that from `CRYPTICALLY_PASSPHRASE`. This also replaces the weak protection of keys from `gokeygen`. Older copies of the file still open with the old passphrase.

| Option | |
| --- | --- |
| `-p`, `--passphrase-file FILE` | Read the present passphrase from a file |
| `--new-passphrase-file FILE` | Read the new passphrase from a file |
| `--no-passphrase` | Remove the passphrase |

## cryptically key split

`cryptically key split --shares NUMBER FILE`

Splits a private key into sheets of QR codes, as PNG pictures to print. Any `--needed` of the sheets rebuild it with `key join`. Fewer say nothing about the key except its size. It prints the SHA-256 checksum of the key file, to compare after the key is rebuilt.

It works for keys of every type, and for signing keys. The key file does not change, and its passphrase is not needed: a key that has one still needs it after it is rebuilt. Before it saves any picture, it reads all of them back and rebuilds the key.

A post-quantum key or a signing key has one code on each sheet. An RSA key has several, and all of the codes of a sheet have to stay together.

| Option | |
| --- | --- |
| `-s`, `--shares NUMBER` | How many sheets to make, from 2 to 255. Required |
| `-n`, `--needed NUMBER` | How many of them rebuild the key, from 2. The default is all of them |
| `-o`, `--output DIRECTORY` | Where to put the pictures |

## cryptically key join

`cryptically key join --output FILE SHEET...`

Rebuilds a private key from its sheets. Give it the PNG pictures, or text files from a QR code reader, as for [`qr join`](#cryptically-qr-join). They can be in any order. It checks that the sheets agree, and never replaces a file. It also prints the SHA-256 checksum of the key file. Compare this with the one that `key split` printed, which shows that nobody exchanged the key.

| Option | |
| --- | --- |
| `-o`, `--output FILE` | The file to make for the private key, such as `me_private.pem`. Required |

## cryptically qr make

`cryptically qr make FILE...`

Makes a PNG picture of a QR code for every 600 bytes of a file, up to about 585 KB in all. **This does not encrypt**, so use it for files that are encrypted already.

The name of the file is not in the codes or the names of the pictures, and it is needed to decrypt the file.

For a file that was split with `--random`, use `--manifest` and give the parts as files. The manifest can be among them, so `parts/*.encoded` works. The names of the parts are in the codes, and the name of the manifest is not.

| Option | |
| --- | --- |
| `-m`, `--manifest FILE` | The manifest of a split file. Makes one series of codes for the manifest and the parts, starting with the manifest |
| `-o`, `--output DIRECTORY` | Where to put the pictures |
| `-f`, `--force` | Replace files that are already there |

## cryptically qr join

`cryptically qr join --output FILE SCAN...`

Rebuilds the file from its QR codes. Give it either of these, or a mixture:

- The PNG pictures from `qr make`, such as `codes/*.png`. See [which images it reads](#which-images-it-reads).
- Text files with what a separate QR code reader found, such as `scans/*.txt`, or `-` for standard input.

The codes can be in any order and more than once, with other text between them. It says which are missing.

If the codes have a manifest, `--output` is for the manifest, and the parts go beside it with their own names. This never replaces a file, so `--force` is refused.

| Option | |
| --- | --- |
| `-o`, `--output FILE` | The file to make. Give it the name that the encrypted file had. Required |
| `-f`, `--force` | Replace a file that is already there |

### Which images it reads

| Image | `qr join` |
| --- | --- |
| A PNG image from `qr make` | Reads it |
| The same image, larger or smaller, or with a wider white margin | Reads it, if it is still sharp |
| Turned by 90, 180 or 270 degrees | Reads it |
| Mirrored | Reads it |
| Tilted by any other angle, skewed, or stretched in one direction | Needs a QR code reader |
| A photo, or a scan of a printed page | Needs a QR code reader |
| Faint, damaged or partly covered | Needs a QR code reader |
| Several codes, or anything else in the same image | Needs a QR code reader |

An image that it cannot read gives an error, and no file is made. Scan the code with a QR code reader, save the text in a file, and give that file to `qr join`.

## cryptically config

`cryptically config`

Shows the [settings](configuration.md) that apply, and where the configuration file is.

## cryptically version

`cryptically version`

Prints the version, the commit and the SHA-256 checksum of this copy of the program.

## cryptically verify

`cryptically verify [SHA256SUMS]`

Checks that this copy is the published one, against the release on GitHub that has its version. Give it the `SHA256SUMS` of that release instead if the computer has no connection, or if the repository is private.

## cryptically help

`cryptically help [COMMAND]`

Describes a command. `--help` and `-h` do the same.
