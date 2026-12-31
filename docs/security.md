# Security

This says what cryptically protects, how, and what it cannot do. No outside expert has audited it.

## What it protects

| Someone who | can | cannot |
| --- | --- | --- |
| gets an encrypted file | see its size and its name, which has the original name in it without `--random`, and find out that cryptically made it if they look for that | read it, or see who it is for |
| has a quantum computer later | break the X25519 half of a post-quantum key, and all of an RSA key | break the ML-KEM half |
| changes a file | make it useless | change what it says without being noticed |
| gets a private key file that has a passphrase | try to guess the passphrase, slowly | use the key without it |
| gets a private key that has no passphrase, or gets the key and its passphrase | read files whose names they have | read a file whose random name they do not have |
| has your public key | **encrypt a file for you, and say it is from someone else**, unless you use `--signer` | read what others sent you |

## What it cannot do

**It does not prove who sent a file, unless it is signed and you check that.** This matters most for something like a wallet address, which an attacker would like to replace. Use [signatures](#signatures), or compare the SHA-256 checksum that `encrypt` and `decrypt` print, in another way than you sent the file.

**It does not know whose public key you have.** Someone who can replace the key on its way to you can read what you encrypt with it. Compare the fingerprint from `cryptically key show` with its owner.

**It cannot protect a computer that is under attack.** Malware that can read your files or your screen, or record your keys, gets the content before it is encrypted, or after it is decrypted. `decrypt --stdout` avoids a decrypted file on the disk, but not this. With `--signer`, it needs a temporary file until the signature is checked, which is encrypted with a key that is only in memory.

**It does not hide that a file is encrypted.** There is no text or fixed pattern in it, so a scanner that looks for known kinds of file finds nothing. But random bytes stand out to anyone who looks for them, and this program, or one like it, can recognize the mark at the start. This is not steganography.

**It does not hide the size.** The size of a file shows that of the content, to the byte unless it is compressed. With `--compress`, it also shows how well that compresses, so do not use it if an attacker can choose part of the content.

**It cannot undo a loss.** If the private key, its passphrase, or a random name that the file no longer has is lost, the file cannot be decrypted. There is no recovery method.

**It does not delete the original.** On modern disks, no program can be sure to erase a file. Use disk encryption.

## How it works

Each file has a new AES-256 key that is never used again. The public key protects a secret for it, and HKDF combines that with the name of the file.

| Purpose | Choice | Reason |
| --- | --- | --- |
| Keys, by default | HPKE with ML-KEM-768 and X25519 | Both have to be broken. ML-KEM is the NIST standard FIPS 203 |
| Keys, as an option | RSA-OAEP, SHA-256, 4096 bits | For systems that need RSA. It is not safe from quantum computers. Keys of 2048 bits and up still work |
| Content | AES-256-GCM, in chunks of 64 KiB | Each chunk is checked before any of it is used, and none can be moved, repeated or left out |
| Integrity | HMAC-SHA256 of the header, and SHA-256 of the content | A wrong key or name is noticed at once, and the checksum can be compared by people |
| Signatures, if you want them | Ed25519 and ML-DSA-65 | Both have to be forged. ML-DSA is the NIST standard FIPS 204 |
| Passphrases | Argon2id, 256 MiB, 3 passes | Each guess is slow, and needs a lot of memory |
| Random numbers | The operating system | |

All of the cryptography is from Go's standard library, except Argon2id, which is from the Go team's `golang.org/x/crypto`. None of it is written here.

### Repeated content

Encrypting the same content twice, with the same key and name, gives two different files. Each has a new random secret and salt, so nobody can encrypt a guess with your public key and compare the result with a file. Only the size can be compared.

### Changed chunks

The number of each chunk, and whether it is the last, are part of its encryption, and every file has its own key. A chunk that was changed, moved, repeated, left out or taken from another file is refused. The SHA-256 checksum at the end covers all of the content.

Someone who can decrypt a file has its content, and can encrypt a changed copy as a new file. Only a [signature](#signatures) shows that the sender did not make that copy.

### Names

A random name has 128 random bits. It is a second secret only if an attacker does not have it, and a file normally carries its own name. So rename the file, and send the name another way. The ordinary name of a file adds little, because it can be guessed.

For a split file with a manifest, the secret is inside the manifest. Send that one another way.

### Signatures

A signature is optional. Without one, nothing in a file says who made it.

With `encrypt --sign`, the signature and the fingerprint of the signer are inside the encryption. They can be read only by decrypting the file, so someone who has the file but not the private key cannot see who signed it. It is about 3.4 KB longer, or 4.6 KB as text, which is a hint to anyone who knows the size of the content.

`decrypt --signer` writes nothing unless that person signed this content, with this file name and encrypted name, for your key. So nobody can take a signed file that they received, and send it on to you as if the signer had. It does not stop someone from sending you the same signed file again later, so put a date in the content if that matters.

Before you sign, know that:

- **It cannot be taken back.** Anyone who decrypts the file can prove to others that you signed it. If you may want to deny it later, do not sign. Compare the checksum instead.
- **It connects your files.** Everyone who decrypts files with the same signer's fingerprint can see that they are from the same person. Use another signing key for each role that should stay separate.

Without `--signer`, `decrypt` says which fingerprint a signed file has in it, and that it was not checked. Anyone could have written that. Get the public signing key from its owner, and compare its fingerprint, or `--signer` proves nothing.

### Files

- A decrypted name is from the sender, so it is refused if it has a directory or invisible characters in it, or starts with a dot. Choose your own with `--as`. gocrypt did not check this, so a sender could write to any directory.
- Decrypting never replaces your private key or the encrypted files, even with `--force`. It can replace others, so do not use that for files from somebody you do not trust.
- New files are readable by you only. On Windows, they have the permissions of their directory.
- A file gets its name only once it is complete and correct. If several belong together and one fails, none is left, and files that were replaced come back.
- A compressed file can expand to 10 GB at most, unless you allow more.
- The program tells the system not to write its memory to a file if it crashes, except on Windows, where that is not usual. Go can move memory, so it is not possible to be sure that a key is erased while the program runs.

### Old files

cryptically reads what gocrypt made, and does not write it. That format is weaker: its random names have only 48 bits, and it can hold a file that is not encrypted. If you give a key, such a file is refused, because it could have replaced an encrypted one. Encrypt old files again when you can.

## The key folder

- A name is looked up in the key folder before the current directory, so a file that somebody puts beside your files cannot take the place of a stored key.
- Stored keys are not used if other users can change them or the folder.
- `key add` and `keygen` never replace a key, and `decrypt` never writes over one in the folder. `key remove` needs `--force` for a private key.
- Adding a public key does not show whose it is. Compare its fingerprint with the owner first.
- Signing always needs `--sign`. A stored key, or a key in a variable, never signs anything by itself.
- A key in an environment variable can be read by other programs that run as you, while cryptically runs. The same is true for a key file without a passphrase.

## Is this copy the real one?

`cryptically version` prints the version, the commit and the checksum of the program that is running.

A copy from a **public release** checks itself the first time it runs, against the checksums on GitHub, and stops if they differ. It sends nothing except the request for that list, and does not ask again for the same copy. On a computer without a connection, give it the list: `cryptically verify SHA256SUMS`.

A release from a private repository does not check itself, because it could not download the list. Use `cryptically verify SHA256SUMS` with the file from the release.

This finds a damaged or mixed-up download, and a program that was changed by something that does not know about the check. It cannot find a program that was rewritten to skip the check. For that, use another tool that you trust, before you run the program:

```bash
gh attestation verify cryptically-darwin-arm64 --repo nehemming/cryptically
```

This proves that the release workflow of this repository made the file. It works for public releases only.

## How it is built

- Four modules are built in, and `make deps-check` fails if there is another.
- GitHub Actions are pinned to a commit, and can read the repository only. Only the release job can write.
- Every change is tested on Linux and Windows, fuzzed, and scanned for known vulnerabilities. The scan also runs every week.

To report a problem, see the [security policy](../SECURITY.md).
