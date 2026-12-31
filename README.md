# cryptically

cryptically is a command-line program for encrypting and decrypting files, with support for post-quantum cryptography. The same code runs on macOS, Linux and Windows, and is also available as a library for Go programs.

Files are encrypted with one key and decrypted with another. The two are created together, as a pair:

- The **public key** encrypts. You can share it freely.
- The **private key** decrypts, and must be kept secret. Anyone who obtains it, along with its passphrase if it has one, can decrypt your files.

To receive encrypted files from someone, send them your public key. For files of your own, use your own public key.

## Features

- Post-quantum keys by default, with RSA as an option
- AES-256-GCM encryption, which also detects any change to an encrypted file
- Private keys protected by a passphrase
- Optional signatures, which show who encrypted a file
- Random file names, compression, and splitting into parts
- QR code images of encrypted files

## Install

### Build from source

You need Git, Make, [Go](https://go.dev/dl/) 1.27 or later, and a GitHub account with access to this private repository.

```bash
git clone https://github.com/nehemming/cryptically.git
cd cryptically
make install
```

The program is installed in Go's `bin` directory, normally `~/go/bin`. Add that directory to your `PATH` if it is not already there.

### Download a release

No version has been released yet. Once one is, the [releases page](https://github.com/nehemming/cryptically/releases) will have a ready-built program for each system. Download the one for your computer together with `SHA256SUMS`, which lists the correct checksum of each program, and save both in the same directory. Before running the program, compare it with that list.

On macOS:

```bash
shasum -a 256 --check --ignore-missing SHA256SUMS
```

On Linux:

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

On both systems, make the file executable with `chmod +x` before you run it. Apple has not signed the macOS version, so expect a warning if you downloaded it with a browser.

Other ways to check a download are described in the [security guide](docs/security.md#is-this-copy-the-real-one).

## Encrypt and decrypt a file

### 1. Create a key pair

```bash
cryptically keygen me
```

Choose a passphrase of at least 12 characters when asked. Two files then appear in the current directory:

| File | Contents |
| --- | --- |
| `me_public.pem` | The public key, to give to anyone who will encrypt files for you |
| `me_private.pem` | The private key, encrypted with your passphrase |

Back up the private key and remember the passphrase. Without both, your encrypted files cannot be recovered.

### 2. Encrypt a file

```bash
cryptically encrypt --key me_public.pem notes.txt
```

The encrypted copy is called `notes.txt.encoded`, and the original stays as it was. Only the public key is needed for this step, so other people can encrypt files for you without knowing your passphrase.

### 3. Decrypt the file

```bash
cryptically decrypt --key me_private.pem notes.txt.encoded
```

Once you enter the passphrase, `notes.txt` is restored to the current directory. An existing file with the same name is never overwritten unless you add `--force`. To save the result somewhere else, use `--output DIRECTORY`.

## File names

The name of an encrypted file is part of its encryption, so decryption fails if the file has been renamed. When that happens, supply the original name:

```bash
cryptically decrypt --key me_private.pem --name notes.txt.encoded file.dat
```

Names normally reveal what was encrypted: `notes.txt` becomes `notes.txt.encoded`. For a random name, such as `6fa7c612c5eca03bb07fe64965841c3d.encoded`, use `--random`:

```bash
cryptically encrypt --key me_public.pem --random notes.txt
```

Decrypting the file brings back the name `notes.txt`, which is stored inside in encrypted form.

Random names can also act as a second secret. Rename the encrypted file before sending it, then send the random name separately. Even with the private key, the file cannot be decrypted until that name is known. Keep a record of it, because a lost name cannot be recovered.

## Check who sent a file

Anyone with your public key can encrypt a file for you, so successful decryption does not prove who sent it. You can check in two ways.

### Compare checksums

A checksum is a value calculated from the content of a file, and changes if the content does. Both `encrypt` and `decrypt` print the SHA-256 checksum of the original. Ask the sender for theirs by another route, such as a phone call, and make sure the two match.

### Use a signature

Signing needs a separate key pair, which the sender creates once:

```bash
cryptically keygen --signing anna
```

Anna keeps `anna_signing_private.pem` secret and gives you `anna_signing_public.pem`. To send you a signed file, Anna runs:

```bash
cryptically encrypt --key me_public.pem --sign anna_signing_private.pem notes.txt
```

Give the public signing key when you decrypt:

```bash
cryptically decrypt --key me_private.pem --signer anna_signing_public.pem notes.txt.encoded
```

Unless Anna signed that file for you, decryption fails and nothing is saved.

Without a signature, an encrypted file contains nothing that identifies the sender. With one, the sender's identity stays hidden until the file is decrypted. After that, the receiver can prove to others who signed it.

### Check a public key

Someone could replace a public key on its way to you with one of their own, and then read what you encrypt with it. To guard against this, display the key's fingerprint, a short value that identifies it:

```bash
cryptically key show me_public.pem
```

Ask the owner to do the same, and compare the results by phone or in person. Public signing keys should be checked in the same way.

## Split a file

Large files can be divided into parts, here of at most 10 MB each:

```bash
cryptically encrypt --key me_public.pem --split 10M video.mp4
```

The parts are numbered: `video.mp4-001.encoded`, `video.mp4-002.encoded` and so on. Put them all in one directory, then decrypt any one of them to restore the whole file:

```bash
cryptically decrypt --key me_private.pem video.mp4-001.encoded
```

Adding `--random` gives every part a random name, which hides their order. An extra encrypted file, the manifest, records that order and is required for decryption. Look for the line marked `manifest` in the output, and pass that file to `decrypt`.

## Create QR codes

An encrypted file can be turned into QR codes, for example to carry it from a computer with no network connection. Encrypt the file first, because the codes themselves add no protection:

```bash
cryptically qr make notes.txt.encoded
```

Every 600 bytes becomes one PNG image.

Reading the images requires a separate QR code reader, as cryptically does not include one. Save the text from the reader in a file such as `scan.txt`, with the codes in any order, and rebuild the encrypted file from it:

```bash
cryptically qr join --output notes.txt.encoded scan.txt
```

Use the original name of the encrypted file here, since decryption depends on it.

## Limits

- Encrypted files look like random data, so software can tell that they are encrypted.
- The size of an encrypted file gives away the approximate size of the original.
- Originals are not deleted after encryption.
- Malware on your computer can read files before they are encrypted or after they are decrypted.

More detail is in the [security guide](docs/security.md).

## Replace gocrypt and gokeygen

cryptically replaces `gocrypt` and `gokeygen`, the two programs that this repository used to contain. Keys and encrypted files made by either one still work, but new files are always written in the new format.

| Old command | New command |
| --- | --- |
| `gokeygen -p key` | `cryptically keygen --type rsa key` |
| `gocrypt -random -prefix H -key K encode F DIR` | `cryptically encrypt --random --prefix H --key K --output DIR F` |
| `gocrypt -key K decode F DIR` | `cryptically decrypt --key K --output DIR F` |

Two features have been removed:

- `-P`, which took the passphrase as part of the command, where other programs could see it and the shell kept it in its history. Use `--passphrase-file FILE` or the environment variable `CRYPTICALLY_PASSPHRASE` instead.
- `encode` without a key, which left the content unencrypted. To read a file made that way, run `cryptically decrypt` without `--key`.

Private keys from `gokeygen` are protected with 3DES and MD5, both weak by current standards. Upgrade the protection of an old key with this command, choosing a new passphrase or entering the same one again:

```bash
cryptically key passphrase old_private.pem
```

## Use it as a Go library

Here, `data` holds the content of a public key file:

```go
key, err := cryptically.ParsePublicKey(data)
if err != nil {
	return err
}

result, err := cryptically.EncryptFile(ctx, "notes.txt", key, cryptically.EncryptOptions{})
```

For data that is not in a file, use `NewWriter` and `NewReader`. QR code images are created by a separate package, `qr`. Run `go doc -all github.com/nehemming/cryptically` for the full reference.

## Documentation

- [Commands](docs/commands.md): every command and option
- [Configuration](docs/configuration.md): changing the default settings
- [Security](docs/security.md): protections and limits
- [File format](docs/format.md): the layout of encrypted files and keys
- [Contributing](CONTRIBUTING.md): development and releases

## License

[MIT](LICENSE)
