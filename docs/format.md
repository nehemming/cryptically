# The file format

This is format 1, for anyone who writes another program for it. Numbers are big-endian. `|` joins bytes, and `\0` is a zero byte.

## An encrypted file

```text
salt 16 | mark 16 | encapsulated secret | MAC 32 | chunk | chunk | ...
```

- **salt** is random.
- **mark** is the first 16 bytes of `SHA-256("cryptically/v1 mark\0" | form | "\0" | salt)`. The form is `mlkem768-x25519`, `rsa-oaep-sha256` or `part`. It says what the file is, without the same bytes at the start of every file.
- **encapsulated secret** depends on the form:
  - `mlkem768-x25519`: the 1120 bytes that HPKE (RFC 9180) makes with the KEM MLKEM768-X25519 (X-Wing), HKDF-SHA256 and the export-only AEAD. The HPKE info is the *binding*. The secret is the 32 bytes that it exports for the context `cryptically/v1`.
  - `rsa-oaep-sha256`: a random secret of 32 bytes, encrypted with RSA-OAEP, SHA-256 and the label `cryptically/v1`. It is as long as the modulus.
- The **binding** is `"cryptically/v1\0" | form | "\0" | name`, where the name is that of the file without its last extension.
- HKDF-SHA256 makes 64 bytes from the secret, the salt, and the binding as its info. The first 32 are the key for the MAC, and the others are the key for the content.
- **MAC** is HMAC-SHA256 of everything before it.

Each **chunk** is 65,536 bytes of content, encrypted with AES-256-GCM, and a tag of 16 bytes. Only the last can be shorter, and none is empty. The nonce is 3 zero bytes, the number of the chunk from 0 in 8 bytes, and then 1 for the last chunk or 0 for the others.

The chunks together have this in them:

```text
kind 1 | compression 1 | length of the file name 2 | file name | content | SHA-256 of the content 32
```

The kind is 0 for a file, 1 for a manifest and 2 for a signed file. The compression is 0 for none and 1 for DEFLATE (RFC 1951). The checksum is of the content before it is compressed.

In a signed file, this follows the checksum:

```text
digest of the signing key 32 | Ed25519 signature 64 | ML-DSA-65 signature 3309
```

Both signatures are of this message, and both have to be right. ML-DSA (FIPS 204) has the context `cryptically/v1 signature`.

```text
"cryptically/v1 signature\0" | digest of the signing key 32 | digest of the receiver's public key 32 |
SHA-256 of the name in the binding 32 | SHA-256 of the file name 32 | SHA-256 of the content 32
```

A digest of a key is what its fingerprint shows. A manifest is never signed. The file that its parts make can be, and then the name in the binding is the one from the manifest.

A reader that was told whose signature to expect must refuse a file of kind 0. A reader that was not must not say that a signature is right.

A reader must refuse a file name that could lead to another directory. The sender chose it.

## Text

A file can be base64 with padding, in lines of 64 characters. Nothing says so, except that the start only makes sense when it is decoded. A reader leaves out spaces, tabs, line ends, `>`, non-breaking spaces and byte order marks, because email can add them. It refuses other characters, anything after the padding, and a last character with unused bits that are not zero.

## Split files

Each part is a header and a slice of an encrypted file:

```text
salt 16 | mark 16 | slice
```

Without a manifest, the names end in `-001`, `-002` and so on before the extension, and the name in the binding is what comes before that.

A manifest is an encrypted file of its own, with this JSON as its content:

```json
{
  "version": 2,
  "boundName": "a random name, only for these parts",
  "parts": [{"name": "FILE.encoded", "size": 1048576, "sha256": "..."}]
}
```

For the file that the parts make, the name in the binding is `"manifest\0" | boundName`. A file name cannot have a zero byte, so no other file can be listed as a part.

The size and the checksum are of the part as it was made. If a part is text and they do not match, a reader decodes it, encodes it again in lines of 64 characters that each end in a line feed, and compares that.

In version 1 of the manifest, the name in the binding is `boundName` alone. A reader must refuse a signed file there, because an attacker could list a file that was signed under its own name.

## Key files

All of them are PEM.

| Type of block | Content |
| --- | --- |
| `PUBLIC KEY` | RSA, as PKIX |
| `PRIVATE KEY` | RSA, as PKCS #8. Files from gokeygen have PKCS #1 here, and can have the old PEM encryption |
| `CRYPTICALLY PQ PUBLIC KEY` | The public key of HPKE, 1216 bytes |
| `CRYPTICALLY PQ PRIVATE KEY` | The private key of HPKE, a seed of 32 bytes |
| `CRYPTICALLY SIGNING PUBLIC KEY` | The public key of Ed25519, 32 bytes, and then that of ML-DSA-65, 1952 bytes |
| `CRYPTICALLY SIGNING PRIVATE KEY` | The seed of Ed25519, 32 bytes, and then that of ML-DSA-65, 32 bytes |
| `CRYPTICALLY PROTECTED PRIVATE KEY` | Another PEM block, encrypted with a passphrase |

A protected key is a header, and then the ciphertext of AES-256-GCM, which has the header as its additional data:

```text
version 1 | passes 4 | memory in KiB 4 | threads 1 | salt 16 | nonce 12 | ciphertext
```

The version is 1. Argon2id makes the key of 32 bytes from the passphrase, the salt and those settings. New keys use 3 passes, 256 MiB and 4 threads.

A fingerprint is `SHA256:` and then the base64 of `SHA-256(form | "\0" | key)`. The key is the public key of HPKE, or an RSA key as PKCS #1. For a signing key, the form is `mldsa65-ed25519`, and the key is what is in its public key file.

## QR codes

Each code has this text in it, in the alphanumeric mode:

```text
CRYPTQ1:ID:NUMBER:TOTAL:DATA:CHECK
```

- **ID** is the first 16 bytes of the SHA-256 of the file.
- **NUMBER** is from 1 to **TOTAL**, which is at most 999.
- **DATA** is at most 600 bytes of the file.
- **CHECK** is the first 5 bytes of the SHA-256 of all of the text before it, with the last colon.

ID, DATA and CHECK are base32 without padding. The expression `CRYPTQ1:[A-Z2-7]{26}:\d{1,3}:\d{1,3}:[A-Z2-7]{2,960}:[A-Z2-7]{8}` finds the codes, even if nothing separates them.

A manifest and its parts are one series of codes, which starts with `CRYPTS1` in place of `CRYPTQ1`. It carries this instead of a file, with the largest byte of each number first:

| Size | Content |
| --- | --- |
| 2 | Number of parts |
| 4 | Size of the manifest |
| | The manifest |
| 2, then the name | Size and name of a part |
| 4, then the part | Size and content of a part |

The last two rows repeat for every part.

### Sheets of a private key

Each sheet of a private key is a series of codes that starts with `CRYPTK1`. It carries this:

| Size | Content |
| --- | --- |
| 16 | A random name for the set. All sheets of a set have the same one |
| 1 | Number of sheets that are needed, from 2 |
| 1 | Number of sheets in all |
| 1 | Number of this sheet, from 1 |
| | The share |

The shares are from Shamir's secret sharing. The secret is the SHA-256 of the key file, and then the key file. Each byte of it is the constant term of a separate polynomial, whose other coefficients are random bytes. There is one term for each sheet that is needed. The share has the values of the polynomials at the number of the sheet, in the field of AES: 256 elements, with the polynomial `x^8 + x^4 + x^3 + x + 1`.

A reader must compare the SHA-256 after it joins the shares. This shows a mistake, and not a dishonest holder: one who sees the other shares can choose the result.
