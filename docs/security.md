# Security

This guide says how cryptically protects files, where that protection ends, and how it is tested. The [file format](format.md) has the exact details for programmers.

- [Summary](#summary)
- [How a file is protected](#how-a-file-is-protected)
- [Strengths](#strengths)
- [Weaknesses](#weaknesses)
- [Known vulnerabilities](#known-vulnerabilities)
- [Attacks and defences](#attacks-and-defences)
- [Signatures](#signatures)
- [Keys](#keys)
- [How it is tested](#how-it-is-tested)
- [Check that your own files can be decrypted](#check-that-your-own-files-can-be-decrypted)
- [Check that the program is genuine](#check-that-the-program-is-genuine)

## Summary

| Question | Answer |
| --- | --- |
| Can someone read a file without the private key? | No known attack can do this, including one with a quantum computer if the key is post-quantum |
| Can someone change a file unnoticed? | No. Any change to the content, its name or its signature is refused. Only the layout of a text file, or where a file is cut into parts, can change without effect |
| Can someone tell who sent a file? | Only the receiver can, and only if it was signed |
| Can someone send you a file and pretend to be somebody else? | Yes, unless you check the signature. Your public key lets anyone encrypt a file for you |
| Can a lost key or passphrase be recovered? | No |

## How a file is protected

1. The program creates a random secret for the file. It is never used again.
2. The public key protects that secret, so that only the private key can recover it.
3. An encryption key is derived from the secret, a random salt and the name of the file.
4. The content is encrypted in chunks of 64 KiB. Each has a tag that shows any change.
5. A checksum of the whole content, and the signature if there is one, are encrypted with it.

| Purpose | Method | Standard |
| --- | --- | --- |
| Protect the secret, by default | HPKE with ML-KEM-768 and X25519 | RFC 9180, FIPS 203, RFC 7748 |
| Protect the secret, as an option | RSA-OAEP with SHA-256. New keys have 4096 bits, and existing ones need at least 2048 | RFC 8017 |
| Derive keys | HKDF-SHA256 | RFC 5869 |
| Encrypt the content | AES-256-GCM | FIPS 197, SP 800-38D |
| Check the key and the header | HMAC-SHA256 | FIPS 198-1 |
| Check the content | SHA-256 | FIPS 180-4 |
| Sign | Ed25519 and ML-DSA-65 together | RFC 8032, FIPS 204 |
| Protect a private key with a passphrase | Argon2id, 256 MiB, 3 passes | RFC 9106 |
| Split a private key into sheets | Shamir's secret sharing | Published in 1979 |

Random numbers come from the operating system. The methods come from Go's standard library, except for Argon2id, which is from the Go team's `golang.org/x/crypto`, and the secret sharing, which is about 60 lines in this project. The file format, which combines these methods, is also specific to this project.

## Strengths

- **Two methods protect each post-quantum key.** An attacker has to break both ML-KEM-768 and X25519. If a weakness is found in the newer one, the older one still protects the file.
- **Every file has its own key.** Breaking one file does not help with another.
- **The same content never encrypts to the same file.** Nobody can encrypt a guess with your public key and compare the result with a file, even for an empty file. Only the size can be compared.
- **Chunks cannot be changed, moved, repeated, removed or exchanged between files.** The number of each chunk, and whether it is the last, are part of its encryption.
- **Nothing gets its name until it is complete and correct.** An error or Ctrl-C leaves no partial file.
- **Slow passphrase guessing.** Each guess needs 256 MiB of memory and about a tenth of a second on a current laptop.
- **Few dependencies.** Four modules are built in, and the checks for every change fail if there is another.

### Why chunks do not contain a hash of the previous chunk

The number of the chunk, its tag and the checksum at the end already show every change. A chain of hashes would add nothing: whoever has the key of the file could calculate the chain again. Only a signature shows that the content is still what the sender encrypted.

## Weaknesses

**A signature is needed to prove who sent a file.** Without one, a file that decrypts correctly can be from anyone who has your public key. This matters most for payment details, such as a wallet address. Use a [signature](#signatures), or compare the SHA-256 checksum by another route.

**It cannot tell whose public key you have.** If somebody replaces a public key before it reaches you, they can read what you encrypt with it. Compare the fingerprint from `key show` with its owner.

**Loss of the private key exposes earlier files too.** Whoever gets the key can read every file that was encrypted for it, including those collected years before. There is no forward secrecy. Use a passphrase, and make a new key if one could have been copied.

**The size is visible.** The size of a file shows that of the content, to the byte unless it is compressed. With `--compress`, it also shows how well the content compresses, so do not compress if an attacker can choose part of the content.

**The use of encryption is visible.** There is no readable text in a file, and random names hide the original one. But the content is clearly random, and a program can recognize the mark at the start. That shows the type of key, and whether the file is a part of a split file. Parts that are the same size can also be recognized as a group.

**RSA files can rule out receivers.** Someone who has an RSA file and several RSA public keys can sometimes tell that it is not for one of them. Post-quantum files do not show this.

**It cannot protect a computer that an attacker controls.** Malicious software can read files before they are encrypted or after they are decrypted, and can record a passphrase. Go can also move memory, so keys cannot be reliably erased while the program runs.

**A forced end can leave decrypted content on some disks.** On the usual disks of macOS (APFS) and Linux, a file that is being decrypted has no name until it is complete, so the system deletes it if the program is killed. Windows, and disks such as exFAT USB sticks, cannot do that. There, the content is first encrypted with a random key that exists only in memory. It is written decrypted only at the end, in a file with a name that starts with `.cryptically-`. If the program is killed in that last moment, the file can remain, so delete it. This also needs free space for the content twice.

**Replacing a file leaves its name free for a moment.** With `decrypt --force`, the old file moves away just before the new one gets its name. A file that gets the name in that moment is replaced too, unless it is a key or an encrypted file. In a directory that others can write to, such as `/tmp`, another user could take the name on purpose. Then the command fails, and the message says where the old file is. So do not use `--force` there. If the program is killed in that moment, the old file remains with a name that starts with `.cryptically-old-`.

**It does not erase the original.** Modern disks can keep copies of deleted files. Use disk encryption.

**It has had no independent audit.** The reviews so far were part of its development. The known methods are standard, and the way in which they are combined has not been examined by an outside specialist.

## Known vulnerabilities

There is no known way to read a file without its key, to change one unnoticed, or to forge a signature. These smaller problems are known, and remain for the reasons given:

| Problem | Who can use it | What to do |
| --- | --- | --- |
| The original name in a file from `gocrypt` is not tied to its content, so it can be replaced | Someone who can change the file, and has your public key and the name of the file | A note is shown. Choose the name with `--as`, and encrypt the file again |
| Passphrases of keys from `gokeygen` are quick to guess: thousands of times faster than now | Someone who has the key file | A warning is shown. Run `key passphrase`, and delete old copies |
| The holder of the last sheet can choose a different key as the result, if they see the other sheets first | A dishonest holder of a sheet | Compare the checksum from `key split` with the one from `key join` |
| A protected key file can be made to contain two keys, with a passphrase for each | Whoever made the key file, who has to know both | This does not affect keys that you made |
| A signed file can be sent again later, and still looks right | Anyone who has the file | Put a date in the content if this matters |
| A long original name can fill a line of the terminal, so that its end looks like another line of the output | Whoever encrypted the file | Use `--signer` where the sender matters, and do not rely on reading `signed by` |
| The security of a private key without a passphrase is that of its file | Anyone who can read or replace the file | Use a passphrase, or keep the key in a password manager |

Problems that were found and fixed are in the [changelog](../CHANGELOG.md). To report another, see the [security policy](../SECURITY.md).

## Attacks and defences

| Attack | Defence | Tested |
| --- | --- | --- |
| Change or cut an encrypted file | Header check, chunk tags, checksum | A bit in every byte is changed, and the file is cut at every length |
| Move, repeat or remove chunks, or take them from another file | Numbered chunks, a mark on the last, one key per file | Yes |
| Swap or replace parts of a split file | The manifest has the checksum of every part | Yes |
| Use the wrong key, or rename the file | Both are part of the key derivation | Yes |
| Forge one of the two signatures | Both have to be right | Yes |
| Send a signed file on to somebody else, as if the signer had | The signature is for one receiver, one name and one file name | Yes |
| Put a signed file into a false manifest, to give it another name | Parts of a manifest have a binding that no file name can have | Yes |
| Get unchecked content into another program, with `--stdout` | Content is held back until the signature is right, if `--signer` is used or the signer is in the key folder. Other content is written as it is decrypted, so ignore it if the exit code is not 0 | Yes |
| Choose a file name that writes to another directory, or replaces a key | Such names are refused. Even with `--force`, `decrypt` never replaces a key or an encrypted file. It recognizes keys of this program, OpenSSL, SSH, PGP, PuTTY and age, and files that this program or `gocrypt` encrypted. It does not recognize files that other programs encrypted | Yes |
| Choose a file name that a later command takes for an option, such as `--key=x.txt` | Names that start with a dash are refused. A command stops if a file has the name of an option, or if an option is given twice | Yes |
| Put control characters into a name or the content, to mislead in a terminal or change the clipboard | They are refused in file names, and shown as text in a terminal | Yes |
| Put an unencrypted file from `gocrypt` in the place of an encrypted one | It is refused without `--unencrypted` | Yes |
| Make a small file that expands to fill the disk | A limit of 10 GB, which `--max-size` changes | Yes |
| Put a false key beside your files | The key folder is searched first, a missing name is not taken from another directory, and keys that other users can change are not used | Yes |
| Make a key file that takes all memory | Limits on the Argon2id settings | Yes |
| Damage QR codes | A checksum on every code and on the whole | Yes |
| Make QR codes or a manifest that use all memory or create thousands of files | Limits on their number | Yes |

## Signatures

A signature is optional. Without one, nothing in a file says who made it.

With `encrypt --sign`, the signature is inside the encryption, so that only the receiver can see who signed. It adds about 3.4 KB, or 4.6 KB as text, which is a hint to anyone who knows the size of the content.

`decrypt --signer` writes nothing unless that person signed this content, with this file name and encrypted name, for your key.

Without `--signer`, a signature from someone in your key folder is checked, and a wrong one is refused. A file from someone else, or one that is not signed, is still decrypted, and the output says so. Use `--signer` when it matters who sent the file.

Before you sign, know that:

- **It cannot be taken back.** Anyone who decrypts the file can prove to others that you signed it. If you may want to deny it later, compare checksums instead.
- **It connects your files.** Everyone who decrypts files with the same signer can see that they are from the same person. Use another signing key for each role that should stay separate.

## Keys

### Private keys

A passphrase protects a private key if its file is copied. It has no effect once the key is in use on a computer that an attacker controls.

A key in an environment variable can be read by other programs that run as you, while cryptically runs. The same is true for a key file without a passphrase.

### The key folder

- A name is looked up in the key folder first. A file in the current directory is used only if its name ends in `.pem` or `.key`, or if it is written as `./name`.
- Stored keys are not used if the permissions let other users, or a group, change them, the folder, or a link or directory on the way there. If that happens, the message names the place, and `chmod go-w` corrects it. On Windows, only the folder and the file are checked. A key that you give as a file is not checked. Access control lists, which macOS and some Linux systems can add, are not checked.
- `keygen` and the `key` commands never replace a key with another one, and `key remove` needs `--force` for a private key.
- Adding a public key does not prove whose it is. Compare its fingerprint with the owner first.
- Nothing is signed without `--sign`.

### Private keys on paper

`key split` divides a key so that fewer sheets than needed reveal nothing about its content. This does not depend on the difficulty of a calculation, so faster computers do not change it. Each sheet shows how large the key file is, the number of the sheet, how many there are and how many are needed.

- Enough holders together have the key file. A passphrase keeps them from using it.
- Printers, print queues and phones can keep copies of what they print or scan.
- The image files are as sensitive as the sheets. Delete them after printing.

### Random file names

A random name contains 128 random bits, and is needed to decrypt the file. It is a second secret only if an attacker does not have it, and a file normally carries its own name. To benefit from it, rename the file and send the name by another route.

For a split file with a manifest, that secret is inside the manifest. Send the manifest by another route.

### Files that it creates

New files can be read only by you, except public keys, which are not secret. On Windows, they have the permissions of their directory. On macOS, a directory with an access control list can give others access to new files. The program tells the system not to save its memory if it crashes, except on Windows.

## How it is tested

| Question | How it is answered |
| --- | --- |
| Can what it encrypts be decrypted? | Files of many sizes, around every boundary between chunks, are encrypted and decrypted with every option, and compared |
| Does it do what this documentation says? | A separate program, written from the [file format](format.md) in Python with OpenSSL, decrypts 164 files of every kind. It has no code from this project (`make independent`) |
| Will files still open after an update? | Sample files from the first version of the format are decrypted in every test run |
| Is every change noticed? | A bit in each byte of a file is changed in turn, and the file is cut at every length |
| Can a damaged or hostile file crash it? | Fuzzing feeds random changes to the readers of files, keys, QR codes, sheets and images |
| Is a split key right? | Every combination of up to 6 sheets is tried. Sheets from a separate program are joined, and the values on a sheet are checked to be even |
| Does the documentation work? | Every option is compared with the commands guide |
| Is a dependency vulnerable? | Known vulnerabilities are looked up on every change, and every week |

`make check` runs all of this. Tests cover more than 95% of the code, and a change that lowers this fails.

Tests cannot prove that there is no mistake. They show that the program does what is described here, and that the attacks above fail.

## Check that your own files can be decrypted

Encrypting needs only the public key, so the program cannot test the result by itself. Before you delete an original, decrypt the file and compare the checksum with the one that `encrypt` printed:

```bash
cryptically decrypt --key me_private.pem --stdout notes.txt.encoded > /dev/null
```

Both commands print a line that starts with `sha256`. If the values are the same, the content is identical.

Do this with the copy of the private key that you will rely on later, such as the one in a password manager or on paper. Keep at least two copies of the key.

## Check that the program is genuine

`cryptically version` prints the version, the commit and the checksum of the program that is running.

A copy from a release checks itself the first time it runs, against the checksums on GitHub, and stops if they differ. Only `version`, `verify` and `help` work before that. It sends nothing except the request for that list, and remembers the result. On a computer without a connection, give it the list: `cryptically verify SHA256SUMS`.

This finds a damaged or mixed-up download. It cannot find a program that was rewritten to skip the check. For that, use another tool that you trust, before you run the program:

```bash
gh attestation verify cryptically-darwin-arm64 --repo nehemming/cryptically \
  --signer-workflow nehemming/cryptically/.github/workflows/release.yml --source-ref refs/tags/v1.0.0
```

Use the version that you downloaded in place of `v1.0.0`. This proves that the release workflow of this repository made the file from that version.

Releases are built on GitHub. The build has no access to secrets, and cannot write to the repository. The macOS programs are signed with a certificate from Apple, and Apple checks them for malware. The Windows programs and the installer have no publisher's signature, so Windows warns about them.
