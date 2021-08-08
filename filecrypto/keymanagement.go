/*

Copyright (c) 2018 Neil Hemming

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

*/

package filecrypto

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/ioutil"
	"os"
	"strings"

	"github.com/howeyc/gopass"
)

// privateKeyPrefix is the text in the private key header
// publicKeyPrefix is the public key header identifer
const (
	privateKeyPrefix = "PRIVATE KEY"
	publicKeyPrefix  = "PUBLIC KEY"
)

// Checks to see if the PEM block is a public or private key
func isPublicKey(block *pem.Block) (bool, error) {

	s := block.Type
	if strings.HasPrefix(s, privateKeyPrefix) {
		return false, nil
	} else if strings.HasPrefix(s, publicKeyPrefix) {
		return true, nil
	}

	// fall through return an unknown key error
	return false, errors.New("Unknown key format")
}

//LoadEncryptionKey loadsthe encryption key from a PEM file
func LoadEncryptionKey(keyFilePath string, passPhrase string) (key EncryptionKey, err error) {

	//If there is no key file return an empty key block, this isnt an error
	if keyFilePath == "" {
		return key, err
	}

	//Read in the file
	data, err := ioutil.ReadFile(keyFilePath)
	if err != nil {
		return key, err
	}

	// Use pem package to decode the file blob, ignore the remaining file content
	block, _ := pem.Decode(data)

	// test to see if this is a a public or private key
	isPublic, err := isPublicKey(block)
	if err != nil {
		return key, err
	}

	if isPublic {
		// Public key is in x509 format and can be parsed into the rsa key
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return key, err
		}

		// Perform the type conversion
		key.publicKey = pub.(*rsa.PublicKey)

	} else {

		// Private key, check to to see if is encrypted
		var blockBytes []byte

		if x509.IsEncryptedPEMBlock(block) {

			// If no pass phrase was collected askfor one now
			if passPhrase == "" {
				password, err := gopass.GetPasswdPrompt("Passphrase? ", false, os.Stdin, os.Stdout)
				if err != nil {
					return key, err
				}

				// Passphrrase
				passPhrase = string(password)
			}

			// decode the PEM block
			blockBytes, err = x509.DecryptPEMBlock(block, []byte(passPhrase))
			if err != nil {
				return key, err
			}

		} else {
			blockBytes = block.Bytes
		}

		// We are dealing with a private key block
		priv, err := x509.ParsePKCS1PrivateKey(blockBytes)
		if err != nil {
			return key, err
		}

		key.privateKey = priv
	}

	return key, err
}
