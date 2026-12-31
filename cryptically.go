// Package cryptically encrypts files with a public key, decrypts them with the matching private key,
// and creates and reads those keys.
//
// There are two types of key. [PostQuantum] is the default, and combines ML-KEM-768 with X25519, so
// that it is safe unless both are broken. [RSA] is there for systems that need it. In both cases the
// key pair protects a new symmetric key for each file, and AES-256-GCM encrypts the content with it.
//
// # Files
//
// [EncryptFile] and [DecryptFile] do what the cryptically program does. They name the files, can split
// one into parts, and replace nothing unless told to:
//
//	result, err := cryptically.EncryptFile(ctx, "wallet.txt", public, cryptically.EncryptOptions{Random: true})
//
// # Streams
//
// [NewWriter] and [NewReader] encrypt and decrypt any stream. What a [Reader] returns is authentic, but
// it is complete only once Read returns [io.EOF].
//
// # The name is part of the key
//
// Every encrypted file is bound to its name, and cannot be decrypted without that. A random name is
// therefore a second secret, if it is sent in another way than the file.
//
// # Who sent it
//
// Anyone who has a public key can encrypt a file with it. A file that decrypts has not been changed
// since it was encrypted, but this does not say who encrypted it. For that, the sender signs the file
// with a [SigningKey], and the receiver gives the [VerifyingKey] of the sender that they expect.
package cryptically

import "errors"

var (
	// ErrKey reports content that a key and name do not decrypt. It is not possible to tell which of
	// them is wrong, or whether the start of the file was changed.
	ErrKey = errors.New("cannot decrypt: this is not the right key, or the file was renamed or changed")
	// ErrDamaged reports content that was changed or cut short after it was encrypted.
	ErrDamaged = errors.New("the file is damaged or incomplete")
	// ErrFormat reports a file that is not an encrypted one.
	ErrFormat = errors.New("not an encrypted file")
	// ErrKeyFormat reports a file that is not a key, or not of the kind that is needed.
	ErrKeyFormat = errors.New("not a usable key")
	// ErrKeyType reports a type of key that is not supported.
	ErrKeyType = errors.New("unknown type of key")
	// ErrPassphraseRequired reports a protected private key that was read without a passphrase.
	ErrPassphraseRequired = errors.New("the private key needs its passphrase")
	// ErrPassphrase reports a passphrase that does not open a private key.
	ErrPassphrase = errors.New("wrong passphrase, or a damaged key file")
	// ErrWeakPassphrase reports a new passphrase that is too short.
	ErrWeakPassphrase = errors.New("the passphrase is too short")
	// ErrFileName reports a name that is not safe to use for a file.
	ErrFileName = errors.New("unsafe file name")
	// ErrPart reports a part of a split file that was given in place of its manifest.
	ErrPart = errors.New("this is one part of a split file, so decrypt its manifest instead")
	// ErrMissingPart reports a split file that does not have all of its parts.
	ErrMissingPart = errors.New("a part of the split file is missing")
	// ErrNotEncrypted reports a file that gocrypt made without a key. Anyone could have written it.
	ErrNotEncrypted = errors.New("gocrypt made it without a key, so anyone could have written it")
	// ErrUnsigned reports a file without a signature, when one was expected.
	ErrUnsigned = errors.New("the file is not signed")
	// ErrSignature reports a file that the expected sender did not sign for this receiver and name.
	ErrSignature = errors.New("the file is not from the expected signer")
	// ErrOlderPart reports a numbered part that is left from another time.
	ErrOlderPart = errors.New("there is an older part")
	// ErrInUse reports decrypted content that would replace a file that is needed.
	ErrInUse = errors.New("refusing to replace a file that is in use")
	// ErrPrecious reports decrypted content that would replace a file which could be the only copy.
	ErrPrecious = errors.New("refusing to replace a private key or an encrypted file")
	// ErrManifest reports a manifest that was given to [NewReader], which cannot open other files.
	ErrManifest = errors.New("this is the manifest of a split file")
	// ErrTooLarge reports content that expands to more than the limit.
	ErrTooLarge = errors.New("the content is larger than the limit")
	// ErrOptions reports options that make no sense.
	ErrOptions = errors.New("invalid option")
)
