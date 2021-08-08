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
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/ioutil"
	"path/filepath"
)

// EncryptionKey used to store RSA key pairs
type EncryptionKey struct {
	publicKey  *rsa.PublicKey
	privateKey *rsa.PrivateKey
}

// File format seperators, footer and header
const (
	metaPemBlock  = "META"
	bodyPemBlock  = "BODY"
	fileNameBlock = "FILE"

	pnkBlockSize = 60
)

// GenerateRandomName generates a random file name
func GenerateRandomName(prefix string, randomSize int) (fileName string, err error) {

	//Allocate a pnk block and ensure it is wiped at the end of this call
	buf := make([]byte, randomSize)
	defer io.ReadFull(rand.Reader, buf)

	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return fileName, err
	}

	return prefix + hex.EncodeToString(buf), nil
}

// DecryptBuffer decrypts a block encoded originally wth encryptBuffer
// The meta data contains the RSA code AES key detail block
// The param name is the original name value of the block, this prevents reuse of a block
func DecryptBuffer(buf []byte, key EncryptionKey, name string, meta []byte) (data []byte, err error) {

	//Check first the encryption key passed has a private key, if not we will return and assume it is
	//a plain text block
	if key.privateKey == nil {

		if meta == nil {
			return buf, err
		}

		return data, errors.New("Missing encryption key")
	}

	//Initialism the random numbere generator
	rng := rand.Reader
	label := []byte(name)

	// Decode the meta block into the pnk block
	pnk, err := rsa.DecryptOAEP(sha256.New(), rng, key.privateKey, meta, label)
	if len(pnk) != pnkBlockSize {
		return buf, fmt.Errorf("Error meta buffer is %d long", len(pnk))
	}

	//ensure pnk is wiped at the end of the call
	defer io.ReadFull(rand.Reader, pnk)

	//Slice the block up
	aesKey := pnk[0:32]
	nonce := pnk[48:]

	// Create a new cypher block
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return buf, err
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return buf, err
	}

	// Decrypt the main data buffer passed in using the key from the meta block
	data, err = aesgcm.Open(nil, nonce, buf, nil)

	return data, err
}

// EncryptBuffer encrypts the buf block using the encryption key and name passed in.
// The return from encryptBuffer is 2 cypher blocks
// The meta block contains the data needed to decode the data block
func EncryptBuffer(buf []byte, key EncryptionKey, name string) (meta []byte, data []byte, err error) {

	// If there is no encyption key we will just assume plain text is required
	if key.publicKey == nil {
		//Note buf returned in this case
		return meta, buf, err
	}

	// Create a source of randomness
	rng := rand.Reader
	label := []byte(name)

	//Allocate a pnk block and ensure it is wiped at the end of this call
	pnk := make([]byte, pnkBlockSize)
	defer io.ReadFull(rand.Reader, pnk)

	if _, err := io.ReadFull(rand.Reader, pnk); err != nil {
		return meta, buf, err
	}

	//Slice up the pnk and encode as the meta block
	aesKey := pnk[0:32]
	nonce := pnk[48:]
	meta, err = rsa.EncryptOAEP(sha256.New(), rng, key.publicKey, pnk, label)

	// create the AES cypher
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return meta, buf, err
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return meta, buf, err
	}

	// Encode the buffer using the pnk that is preserved in the meta block.
	data = aesgcm.Seal(nil, nonce, buf, nil)

	return meta, data, err
}

//DecodeArchiveName decodes an archive name back ito a filename
func DecodeArchiveName(archiveName string, key EncryptionKey, name string) (fileName string, err error) {

	//No key passed in assume plaintext
	if key.privateKey == nil {
		return archiveName, err
	}

	// Prepare crypto logic
	rng := rand.Reader
	label := []byte(name)

	//Get the cypher text from the b64 string
	cyphertext, err := base64.StdEncoding.DecodeString(archiveName)
	if err != nil {
		return archiveName, err
	}

	// decode the body from the cypher text
	body, err := rsa.DecryptOAEP(sha256.New(), rng, key.privateKey, cyphertext, label)
	if err != nil {
		return archiveName, err
	}

	// return the filename
	fileName = string(body)

	return fileName, err
}

// EncodeArchiveName encodes a filename into an archive name
func EncodeArchiveName(fileName string, key EncryptionKey, name string) (archiveName string, err error) {

	//Get the file name from a path
	_, archiveName = filepath.Split(fileName)

	// no key use plaintext name
	if key.publicKey == nil {
		return archiveName, err
	}

	if len(archiveName) > 100 {
		return "", fmt.Errorf("File name is too long (%d), reduce to under 100 characters", len(archiveName))
	}

	//Prepare the cypher
	rng := rand.Reader
	label := []byte(name)
	body := []byte(archiveName)
	cyphertext, err := rsa.EncryptOAEP(sha256.New(), rng, key.publicKey, body, label)
	if err != nil {
		return "", err
	}

	// get the archive name
	archiveName = base64.StdEncoding.EncodeToString(cyphertext)

	return archiveName, err
}

//CreateEncodedFile creates a encoded file using the encryption keys the externalFileName is the
// external file name into which the archive will be saved.  This name must match for decoding
func CreateEncodedFile(fileName string, key EncryptionKey, externalFileName string) (
	output string, err error) {

	// Also get the archive name, this is the real name of the file, less path
	archiveName, err := EncodeArchiveName(fileName, key, externalFileName)
	if err != nil {
		return output, err
	}

	// Load the file
	data, err := ioutil.ReadFile(fileName)
	if err != nil {
		return output, err
	}

	// Encode the blocks of the file
	meta, data, err := EncryptBuffer(data, key, externalFileName)
	if err != nil {
		return output, err
	}

	if meta != nil {
		output = string(pem.EncodeToMemory(&pem.Block{
			Type:  metaPemBlock,
			Bytes: meta}))
	}

	output = output + string(pem.EncodeToMemory(&pem.Block{
		Type:  fileNameBlock,
		Bytes: []byte(archiveName)})) +
		string(pem.EncodeToMemory(&pem.Block{
			Type:  bodyPemBlock,
			Bytes: data}))

	return output, nil
}

// ReadEncodedFile reads an encoded file and return its decoded file blob and archive filename
func ReadEncodedFile(fileName string, key EncryptionKey) (outputName string, data []byte, err error) {

	//Read in the encoded file
	buf, err := ioutil.ReadFile(fileName)
	if err != nil {
		return outputName, data, err
	}

	//Get the base part the filename.  This must match the originally encoded name
	_, name, _ := SplitFilePath(fileName)

	//Get the first block
	block, rest := pem.Decode(buf)

	//check to see we have a block
	if block == nil {
		return outputName, data, fmt.Errorf("Error %s - no data found", fileName)
	}

	//Slice up the file into blocks
	var meta []byte

	//Have we a meta block
	if block.Type == metaPemBlock {
		meta = block.Bytes

		//Get next block
		block, rest = pem.Decode(rest)

		//Check we have another block
		if block == nil {
			return outputName, data, fmt.Errorf("Error %s - parse filename error", fileName)
		}
	}

	// Next block must be a name block
	if block.Type != fileNameBlock {
		return outputName, data, fmt.Errorf("Error %s - parse error expected %s block and got %s",
			fileName, fileNameBlock, block.Type)
	}

	//Decode block into file name
	outputName, err = DecodeArchiveName(string(block.Bytes), key, name)
	if err != nil {
		return outputName, data, err
	}

	//Get next block
	block, _ = pem.Decode(rest)

	// Check we have data
	if block == nil {
		return outputName, data, fmt.Errorf("Error %s - parse body error", fileName)
	}

	// Check this is a body block
	if block.Type != bodyPemBlock {
		return outputName, data, fmt.Errorf("Error %s - parse error expected %s block and got %s",
			fileName, bodyPemBlock, block.Type)
	}

	// Decode the data blcok using the meta data and the file base name
	data, err = DecryptBuffer(block.Bytes, key, name, meta)
	if err != nil {
		return outputName, data, err
	}

	// Return the archival file name and decoded data black
	return outputName, data, err
}
