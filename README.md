# cryptically

cryptically is a command-line program that encrypts and decrypts files using post-quantum cryptography. It runs on macOS, Linux and Windows. It can also be used as a Go library.

Post-quantum cryptography is designed to resist attacks by quantum computers. A large enough quantum computer could break RSA and the other public key methods that are widely used today. No such computer is known to exist yet, but someone could copy an encrypted file now and decrypt it when one does.

By default, cryptically combines two methods: ML-KEM-768, a post-quantum method standardized by NIST, the US standards institute, as FIPS 203, and X25519, a widely used method that is not post-quantum. An attacker has to break both to decrypt a file without the private key. RSA is also available, for systems that require it.

## How it works

cryptically uses public key encryption, which works with a pair of keys. Each key is a file:

- The **public key** encrypts files. It is not secret, so you can give it to other people.
- The **private key** decrypts files that were encrypted with the matching public key. It must be kept secret. Anyone who has the private key, and its passphrase if it has one, can decrypt those files.

To receive encrypted files, you create a key pair and give the public key to the sender. To encrypt files for your own use, you use your own public key.

No outside expert has audited this program.

## Features

- Encrypts file content with AES-256-GCM, a standard cipher that also detects changes to the encrypted data.
- Creates post-quantum keys by default, or RSA keys with 4096 bits if you use `--type rsa`. RSA keys do not protect against quantum computers.
- Protects private keys with a passphrase.
- Can sign a file, so that the receiver can check who encrypted it. Signatures combine a post-quantum method, ML-DSA-65, with Ed25519.
- Can give encrypted files random names, compress them, and split them into parts.
- Can convert an encrypted file to QR codes, and rebuild the file from the scanned text.

## Install

### Build from source

You need Git, Make and [Go](https://go.dev/dl/) 1.27 or later. The repository is private, so you also need a GitHub account that has access to it.

```bash
git clone https://github.com/nehemming/cryptically.git
cd cryptically
make install
```

This builds the program and puts it in Go's `bin` directory, which is `~/go/bin` unless you changed it. To run `cryptically` without typing the full path, that directory must be in your `PATH`.

### Download a release

When a version has been released, the [releases page](https://github.com/nehemming/cryptically/releases) has a ready-built program for each system. Download the program for your computer, and the file `SHA256SUMS` from the same release, into the same directory. `SHA256SUMS` lists the correct checksum of each program. Check the program before you run it.

On macOS:

```bash
shasum -a 256 --check --ignore-missing SHA256SUMS
```

On Linux:

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

On macOS and Linux, you then need to make the file executable with `chmod +x`. The macOS program is not signed by Apple, so macOS shows a warning about it if you downloaded it with a browser.

The [security guide](docs/security.md#is-this-copy-the-real-one) describes other ways to check a download.

## Encrypt and decrypt a file

### 1. Create a key pair

```bash
cryptically keygen me
```

This asks for a new passphrase of at least 12 characters, and creates two files in the current directory:

| File | Contents |
| --- | --- |
| `me_public.pem` | The public key. Give this to people who will encrypt files for you |
| `me_private.pem` | The private key, encrypted with your passphrase. Keep this secret |

Keep a backup of the private key, and remember its passphrase. If you lose either one, files that were encrypted with the public key cannot be decrypted.

### 2. Encrypt a file

```bash
cryptically encrypt --key me_public.pem notes.txt
```

This creates `notes.txt.encoded`, and does not change `notes.txt`. It needs only the public key, so the sender does not need your private key or your passphrase.

### 3. Decrypt the file

```bash
cryptically decrypt --key me_private.pem notes.txt.encoded
```

This asks for the passphrase, and creates `notes.txt` in the current directory. If `notes.txt` already exists, the command stops with an error. To put the file in another directory, add `--output DIRECTORY`. To replace the existing file, add `--force`.

## File names

An encrypted file can be decrypted only with the name it had when it was created. The name is part of the encryption. If `notes.txt.encoded` was renamed to `file.dat`, give the original name:

```bash
cryptically decrypt --key me_private.pem --name notes.txt.encoded file.dat
```

By default, the name of the encrypted file includes the name of the original file. Use `--random` to create a random name instead:

```bash
cryptically encrypt --key me_public.pem --random notes.txt
```

This creates a file such as `6fa7c612c5eca03bb07fe64965841c3d.encoded`. The original name is stored encrypted inside it, and is restored when the file is decrypted.

A random name can add protection. If you rename the encrypted file before you send it, and send the random name separately, then someone who has the file and the private key still cannot decrypt it without the random name. If you lose the random name, you cannot decrypt the file either.

## Check who sent a file

Anyone who has your public key can encrypt a file with it. Decrypting a file successfully therefore does not tell you who sent it. There are two ways to check.

### Compare checksums

`encrypt` and `decrypt` both print the SHA-256 checksum of the original file. This is a value calculated from the content. If the content is different, the checksum is different. Ask the sender for their checksum by another route, such as a phone call, and compare it with yours.

### Use a signature

The sender creates a second key pair, which is used only for signatures:

```bash
cryptically keygen --signing anna
```

This creates `anna_signing_private.pem`, which the sender keeps secret, and `anna_signing_public.pem`, which the sender gives to you. The sender then signs the file while encrypting it:

```bash
cryptically encrypt --key me_public.pem --sign anna_signing_private.pem notes.txt
```

You decrypt it with `--signer` and the sender's public signing key:

```bash
cryptically decrypt --key me_private.pem --signer anna_signing_public.pem notes.txt.encoded
```

If the file was not signed with the matching private signing key, or was signed for a different receiver, the command fails and does not write the decrypted file.

Signatures are optional. A file without a signature contains no information about who encrypted it. In a signed file, the signature is encrypted with the content, so it can be read only by decrypting the file. Anyone who decrypts it can show the signature to other people as proof of who signed it.

### Check that a public key is genuine

If someone replaces a public key before it reaches you, files that you encrypt with it can be decrypted by them and not by the person you intended. A public signing key can be replaced in the same way. To check a key, show its fingerprint, which is a short value calculated from the key:

```bash
cryptically key show me_public.pem
```

Compare it with the fingerprint that the owner of the key sees, by another route such as a phone call.

## Split a file

This splits the encrypted file into parts of at most 10 MB:

```bash
cryptically encrypt --key me_public.pem --split 10M video.mp4
```

The parts are named `video.mp4-001.encoded`, `video.mp4-002.encoded` and so on. To decrypt them, put all of the parts in one directory and give the name of any one of them:

```bash
cryptically decrypt --key me_private.pem video.mp4-001.encoded
```

With `--random`, each part has a random name, so the names do not show the order. The command then also creates a manifest, which is an encrypted file that lists the parts in order. The parts cannot be decrypted without the manifest. The command prints which file is the manifest, and that is the file to give to `decrypt`.

## Use QR codes

QR codes can move a file to or from a computer that has no network connection. This creates one PNG image for every 600 bytes of the file:

```bash
cryptically qr make notes.txt.encoded
```

This command does not encrypt. Use it on a file that is already encrypted.

To rebuild the file, scan the images with any QR code reader and save the text to a file, such as `scan.txt`. The codes can be in any order. Then run:

```bash
cryptically qr join --output notes.txt.encoded scan.txt
```

Give the rebuilt file the same name as the encrypted file, because the name is needed to decrypt it.

## Limits

- It does not hide that a file is encrypted. Encrypted data looks random, and software can detect that.
- It does not hide the approximate size of the original file.
- It does not delete the original file after encrypting it.
- It cannot protect files on a computer that is controlled by malware.

The [security guide](docs/security.md) describes these limits, and what the program does protect against.

## Replace gocrypt and gokeygen

Earlier versions of this repository contained two programs, `gocrypt` and `gokeygen`. cryptically replaces both. It can read the keys and encrypted files that they made, but it does not create files in the old format.

| Old command | New command |
| --- | --- |
| `gokeygen -p key` | `cryptically keygen --type rsa key` |
| `gocrypt -random -prefix H -key K encode F DIR` | `cryptically encrypt --random --prefix H --key K --output DIR F` |
| `gocrypt -key K decode F DIR` | `cryptically decrypt --key K --output DIR F` |

Two features were removed:

- `-P`, which took the passphrase as part of the command. Other programs on the computer could read it, and the shell saved it in its history. Use `--passphrase-file FILE` or the environment variable `CRYPTICALLY_PASSPHRASE` instead.
- `encode` without a key, which did not encrypt the file. `cryptically decrypt` without `--key` can still read those files.

`gokeygen` protected private keys with 3DES and MD5, which are weak by current standards. This command replaces that protection. You can enter the same passphrase or a new one:

```bash
cryptically key passphrase old_private.pem
```

## Use it as a Go library

This encrypts `notes.txt`. `data` is the content of a public key file:

```go
key, err := cryptically.ParsePublicKey(data)
if err != nil {
	return err
}

result, err := cryptically.EncryptFile(ctx, "notes.txt", key, cryptically.EncryptOptions{})
```

`NewWriter` and `NewReader` encrypt and decrypt data that is not in a file. The package `qr` creates and reads the text of QR codes. For the full reference, run `go doc -all github.com/nehemming/cryptically`.

## Documentation

- [Commands](docs/commands.md): every command and option
- [Configuration](docs/configuration.md): how to change the default settings
- [Security](docs/security.md): what the program protects, how, and its limits
- [File format](docs/format.md): the exact layout of encrypted files and keys
- [Contributing](CONTRIBUTING.md): how to change and release the program

## License

[MIT](LICENSE)
