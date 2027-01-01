# cryptically

cryptically is a command-line program for encrypting and decrypting files, with support for post-quantum cryptography. The same code runs on macOS, Linux and Windows, and is also available as a library for Go programs.

Files are encrypted with one key and decrypted with another. The two are created together, as a pair:

- The **public key** encrypts. You can share it freely.
- The **private key** decrypts, and must be kept secret. Anyone who obtains it, along with its passphrase if it has one, can decrypt your files.

To receive encrypted files from someone, send them your public key. For files of your own, use your own public key.

## Features

- Post-quantum keys by default, with RSA as an option
- AES-256-GCM encryption, which also detects any change to an encrypted file
- Optional passphrase for private keys
- Optional signatures, which show who encrypted a file
- Compression, random file names, and splitting into parts
- QR code images of encrypted files

## Install

**macOS**, with [Homebrew](https://brew.sh):

```bash
brew install --cask nehemming/tap/cryptically
```

**Ubuntu or Debian**: download the `.deb` file from the [releases page](https://github.com/nehemming/cryptically/releases/latest), and install it. On an ARM computer, use `arm64` in place of `amd64`:

```bash
sudo apt install ./cryptically-linux-amd64.deb
```

**Windows**: download `cryptically-windows-amd64.msi` from the [releases page](https://github.com/nehemming/cryptically/releases/latest), and open it. Windows may show a warning, because the installer has no publisher's signature.

**With [Go](https://go.dev/dl/)** 1.27 or later, on any of these:

```bash
go install github.com/nehemming/cryptically/cmd/cryptically@latest
```

The first time it runs, a downloaded copy checks itself against the checksums of its release, which needs an internet connection. The [security guide](docs/security.md#check-that-the-program-is-genuine) shows how to check where a download came from.

## Encrypt and decrypt a file

### 1. Create a key pair

```bash
cryptically keygen me
```

Two files appear in the current directory:

| File | Contents |
| --- | --- |
| `me_public.pem` | The public key, to give to anyone who will encrypt files for you |
| `me_private.pem` | The private key, to keep secret |

Back up the private key. Without it, your encrypted files cannot be recovered.

#### Add a passphrase

A passphrase is optional, and must have at least 12 characters. Type it when asked:

```bash
cryptically keygen --passphrase me
```

For scripts, read it from a file, or pipe it in by using `-` as the file name:

```bash
cryptically keygen --passphrase-file secret.txt me
echo "$SECRET" | cryptically keygen --passphrase-file - me
```

If the environment variable `CRYPTICALLY_PASSPHRASE` is set, `--passphrase` uses its value instead of asking.

Decrypting then needs the same passphrase. Supply it with `--passphrase-file` or `CRYPTICALLY_PASSPHRASE`, or type it when asked. Losing it has the same effect as losing the key.

### 2. Encrypt a file

```bash
cryptically encrypt --key me_public.pem notes.txt
```

The encrypted copy is called `notes.txt.encoded`, and the original stays as it was. Only the public key is needed for this step, so other people can encrypt files for you without having your private key.

### 3. Decrypt the file

```bash
cryptically decrypt --key me_private.pem notes.txt.encoded
```

The decrypted `notes.txt` is saved in the current directory. An existing file with the same name is never overwritten unless you add `--force`. To save the result in another directory that already exists, use `--output DIRECTORY`.

The [cookbook](docs/cookbook.md) has examples for many more tasks.

## Keep keys in one place

Keys can be kept in a key folder, `~/.config/cryptically/keys`, and used by name. This is optional. Create your own key there, and add the public keys that other people give you:

```bash
cryptically keygen --store me
cryptically key add anna_public.pem
```

Encrypt with a name instead of a path:

```bash
cryptically encrypt --key anna notes.txt
```

Decrypt without naming a key. The one that fits is found for you:

```bash
cryptically decrypt report.txt.encoded
```

`cryptically key list` shows what is in the folder, and `cryptically key remove anna` deletes a key from it.

A private key or its passphrase can also come from a password manager, through [credrun](https://github.com/nehemming/credrun). The [cookbook](docs/cookbook.md#keep-your-private-key-in-a-password-manager) shows how.

### Keep a private key on paper

A private key can be split into sheets of QR codes, to print and keep in different places. Here, any 3 of 5 sheets rebuild the key, and fewer reveal nothing about it:

```bash
cryptically key split --shares 5 --needed 3 --output sheets me_private.pem
```

To rebuild the key:

```bash
cryptically key join --output me_private.pem sheets/*.png
```

If the key has a passphrase, the rebuilt key needs it too. The [cookbook](docs/cookbook.md#keep-your-private-key-on-paper) explains how to print and test the sheets.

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

Signing keys can have a passphrase too, supplied in the same ways as for an encryption key:

```bash
echo "$SECRET" | cryptically keygen --signing --passphrase-file - anna
echo "$SECRET" | cryptically encrypt --key me_public.pem --sign anna_signing_private.pem --passphrase-file - notes.txt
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

## Compress a file

Text, logs and similar files can be compressed as they are encrypted:

```bash
cryptically encrypt --key me_public.pem --compress server.log
```

Decryption needs no extra option. Photos, videos and zip files are compressed already, so there is little to gain with those.

## Split a file

Large files can be divided into parts, here of at most 10 MB each:

```bash
cryptically encrypt --key me_public.pem --split 10M video.mp4
```

The parts are numbered: `video.mp4-001.encoded`, `video.mp4-002.encoded` and so on. Put them all in one directory, then decrypt any one of them to restore the whole file:

```bash
cryptically decrypt --key me_private.pem video.mp4-001.encoded
```

### The manifest

With `--random` as well, every part has a random name, and nothing shows which comes first. An extra file, called the manifest, is then created. It lists the parts in order and holds a secret needed to decrypt them. Like the parts, it is encrypted and has a random name:

```bash
cryptically encrypt --key me_public.pem --split 10M --random --output parts video.mp4
```

```text
  made      parts/d4b1001185e74ddd0028c26a3beccc12.encoded
  made      parts/4d8ba027c61c2e83484ce94696d469da.encoded
  manifest  parts/1edeaae87eb6dc83accbc0a8fa50e1a4.encoded (decrypt this one, with all of the others beside it)
```

Keep the manifest and the parts together in one directory, and decrypt the manifest to restore the original file:

```bash
cryptically decrypt --key me_private.pem parts/1edeaae87eb6dc83accbc0a8fa50e1a4.encoded
```

## Create QR codes

A small encrypted file can be turned into QR codes, to move it with a camera instead of a network. Encrypt the file first, because the codes themselves add no protection:

```bash
cryptically qr make --output codes notes.txt.encoded
```

Every 600 bytes becomes one PNG image.

To get the file back, give all of the images to `qr join`:

```bash
cryptically qr join --output notes.txt.encoded codes/*.png
```

The codes contain their own numbers, so they are put in the right order automatically. Give the output the name that the encrypted file had, since decryption depends on it.

`qr join` reads the PNG images that `qr make` creates, including resized, turned or mirrored copies, but not photos of them. For codes on paper or on another screen, scan them with a QR code reader, save the text of each code in a text file, and give those files to `qr join` instead.

If the file was split with `--random`, one series of codes can carry the manifest and all of the parts, starting with the manifest. The [cookbook](docs/cookbook.md#turn-a-split-file-into-qr-codes) shows how.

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
- `encode` without a key, which left the content unencrypted. To read a file made that way, run `cryptically decrypt --unencrypted`.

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

- [Cookbook](docs/cookbook.md): worked examples for common tasks
- [Commands](docs/commands.md): every command and option
- [Configuration](docs/configuration.md): changing the default settings
- [Security](docs/security.md): how files are protected, strengths, weaknesses and testing
- [File format](docs/format.md): the layout of encrypted files and keys
- [Contributing](CONTRIBUTING.md): development and releases

## License

[MIT](LICENSE)
