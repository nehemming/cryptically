# cryptically

**Encrypt a file so that only one person can read it, and send it without drawing attention to it.**

cryptically makes key pairs, and encrypts files with them. It is one program with no other parts to install, for macOS, Linux and Windows, and a [Go package](#use-it-in-a-go-program).

- **Post-quantum by default.** Keys combine ML-KEM-768 with X25519, so they are safe unless both are broken. RSA is there for systems that need it.
- **The name is a second secret.** An encrypted file cannot be decrypted without the name it was made with. Use a random name, rename the file, and send the name another way.
- **Every change is noticed.** AES-256-GCM protects every part of a file, and a SHA-256 checksum of the original is inside.
- **You choose whether it says who it is from.** A file says nothing about its sender, unless you sign it. Then only the receiver can see that, and check it.
- **It can be split.** Send the parts separately. With random names, nothing can be decrypted without the encrypted manifest.
- **It can become QR codes**, for a computer that has no connection.

## Start

Make a key pair. It asks for a passphrase for the private key:

```bash
cryptically keygen me
```

Give `me_public.pem` to whoever will send you files. Keep `me_private.pem`, and a copy of it: without it, nobody can decrypt your files.

They encrypt with your public key:

```bash
cryptically encrypt --key me_public.pem --random notes.txt
```

You decrypt with your private key:

```bash
cryptically decrypt --key me_private.pem 6fa7c612c5eca03bb07fe64965841c3d.encoded
```

Both of them print the SHA-256 checksum of `notes.txt`. **Compare it with the sender in another way, such as by phone.** Anyone with your public key can encrypt a file for you, so this, or a signature, is what proves that it is the sender's.

## Prove who sent it

This is optional. The sender makes a signing key once, and gives you `anna_signing_public.pem`:

```bash
cryptically keygen --signing anna
cryptically encrypt --key me_public.pem --sign anna_signing_private.pem notes.txt
```

You say who you expect it from. If Anna did not sign it for you, this fails and writes nothing:

```bash
cryptically decrypt --key me_private.pem --signer anna_signing_public.pem notes.txt.encoded
```

A signature is hidden from everyone except the receiver, who can show it to others. [Security](docs/security.md#signatures) has more about that.

## More that it can do

```bash
# Compress, and split into parts of at most 10 MB with random names
cryptically encrypt -k me_public.pem --compress --random --split 10M big.tar

# Show a secret without writing it to the disk
cryptically decrypt -k me_private.pem --stdout FILE.encoded

# Decrypt a file that was renamed
cryptically decrypt -k me_private.pem --name 6fa7c612c5eca03bb07fe64965841c3d holiday.jpg

# Make QR codes, and make the file again from the text that a QR reader found
cryptically qr make FILE.encoded
cryptically qr join --output FILE.encoded scan.txt

# Compare a key with its owner
cryptically key show me_public.pem
```

## Install

With Go 1.27 or later:

```bash
go install github.com/nehemming/cryptically/cmd/cryptically@latest
```

Or download the program for your computer from the [releases](https://github.com/nehemming/cryptically/releases), and compare it with `SHA256SUMS` from the same release:

```bash
shasum -a 256 --check --ignore-missing SHA256SUMS
```

Do this before you run it, because a program that was tampered with could say anything about itself. [Security](docs/security.md#is-this-copy-the-real-one) has more ways to check.

## From gocrypt and gokeygen

This replaces both. It reads their keys and their files, and does not write their format.

| Before | Now |
| --- | --- |
| `gokeygen -p key` | `cryptically keygen --type rsa key`, or leave out the type for a post-quantum key |
| `gocrypt -random -prefix H -key K encode F DIR` | `cryptically encrypt --random --prefix H --key K --output DIR F` |
| `gocrypt -key K decode F DIR` | `cryptically decrypt --key K --output DIR F` |
| `-P phrase` | `--passphrase-file FILE`, or `CRYPTICALLY_PASSPHRASE`. A phrase in a command is visible to other programs, and stays in the history of the shell |
| `encode` without a key | Gone, because it did not encrypt. `decrypt` without a key still reads those files |

gokeygen protected private keys with 3DES and MD5, which are weak. Replace that, with the same passphrase or a new one:

```bash
cryptically key passphrase old_private.pem
```

## Use it in a Go program

```go
key, err := cryptically.ParsePublicKey(data)
// ...
result, err := cryptically.EncryptFile(ctx, "notes.txt", key, cryptically.EncryptOptions{Random: true})
```

`NewWriter` and `NewReader` do the same for any stream, and package `qr` makes and joins QR codes. See `go doc github.com/nehemming/cryptically`.

## Read more

- [Commands](docs/commands.md)
- [Configuration](docs/configuration.md)
- [Security: what this protects, and what it cannot](docs/security.md)
- [The file format](docs/format.md)
- [Contributing](CONTRIBUTING.md)

## License

[MIT](LICENSE)
