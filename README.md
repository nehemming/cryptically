# Cryptically
This is a light weight collection of public key cryptography command line tools and packages written in GO to encrypt files into text files.   

## Getting Started
The commands can be installed using the commands below:-

> go install github.com/nehemming/cryptically/gokeygen@master
> go install github.com/nehemming/cryptically/gocrypto@master

## How does it work?

The tool set uses public key encryption to encode files into  *privacy enhanced mail* formatted text files.

* gokeygen - creates public private key pairs.
* gocrypt  - encodes or decodes files into opaque text files.

### gokeygen
Creates RSA public private key pairs.  

> gokeygen keyPairName(s)

The private key can be protected with a password.
 * -p reads the passphrase from stdin
 * -P phrase allows it to be passed on the command line (less secure as will remain in bash history etc.)

#### gokeygen Example

> gokeygen -P secret key

This creates key_private.pem and key_public.pem with a passphrase of "secret"

### gocrypt
Encodes and decodes files.

 * Can be used to encode a file into plain text blocks without any key (low security)
 * Can be used to encrypt and decrypt a file(s) using a public / private key pair.
 * The -random switch renames the file with a random name.  This hides the original file name.
 * Files must be decrypted with the filename output by the encoder - if the file is renamed it will not decrypt.
 * Encrypted files by default get the extension ".encoded" this can be chnaged with the -ext option.  Beaware it will silently overwitre the source file if they have the same extension and direcotry.
 * The -P option can be used to pass in the private decryption passphrase on the command line.

> gocrypt [options] decode|encode files directory

#### gocrypt Example

> gocrypt -random -prefix H -key key_public.pem encode plaintext.txt .

Creates something like 

HAB239845DFE.encoded

To decode

> gocrypt -P secret -key key_public.pem decode HAB239845DFE.encoded .

## License

This repository is offered under a MIT license.

it also imports github.com/howeyc/gopass which has its own license.  

## Contribution
If any flaws, security holes or spelling mistakes are spotted we would be very happy to accept help fixing. 


## Disclaimer
THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

