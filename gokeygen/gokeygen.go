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

// main package
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/howeyc/gopass"
)

// commandLine collects all the command line arguments into one structure
type commandLine struct {
	programName   string
	keyPairNames  []string
	usePassphrase bool
	passPhrase    string
}

// VERSION of the file
var VERSION = "1.0"

// Key type names
const (
	privateKeyType = "PRIVATE KEY"
	publicKeyType  = "PUBLIC KEY"
)

// main entry point
func main() {
	// Parse the command line
	cmdLine, err := parseCommandLine()

	// Setup the error function
	errorFunc := func(err error) {
		fmt.Printf("%s: %s\n", cmdLine.programName, err)
		os.Exit(1)
	}

	if err != nil {
		errorFunc(err)
	}

	// loop through the arguments, each one generates a key pair
	for _, keyPairName := range cmdLine.keyPairNames {

		passPhrase, err := checkForPassphrase(&cmdLine)
		if err != nil {
			errorFunc(err)
		}

		// Generate a key pair
		key, err := generateKey()
		if err != nil {
			errorFunc(err)
		}

		// Save the key pair to disk
		err = saveKeyPair(keyPairName, key, passPhrase)
		if err != nil {
			errorFunc(err)
		}
	}
}

// checkForPassphrase returns the passphrase to use for the key generation
func checkForPassphrase(cmdLine *commandLine) (passPhrase string, err error) {
	// See if there is a pass phrase, either from the command line or input from stdin
	if cmdLine.passPhrase != "" {
		passPhrase = cmdLine.passPhrase
	} else if cmdLine.usePassphrase {

		// get a passphrase
		password, err := gopass.GetPasswdPrompt("Passphrase? ", false, os.Stdin, os.Stdout)
		if err != nil {
			return "", err
		}

		pp1 := string(password)

		if pp1 == "" {
			return "", err
		}

		// Verify the passphrase
		password, err = gopass.GetPasswdPrompt("Confim? ", false, os.Stdin, os.Stdout)
		if err != nil {
			return "", err
		}

		pp2 := string(password)

		if pp1 != pp2 {
			return "", fmt.Errorf("Passwords do not match")
		}

		passPhrase = pp1
	}

	return
}

// saveKeyPair saves the newly generated key pair
func saveKeyPair(keyPairName string, key *rsa.PrivateKey, passPhrase string) (err error) {
	err = savePrivateKey(keyPairName+"_private.pem", key, passPhrase)
	if err != nil {
		return err
	}
	err = savePublicKey(keyPairName+"_public.pem", key.PublicKey)
	if err != nil {
		return err
	}
	return nil
}

// parse Command line parses the command line
func parseCommandLine() (cmdLine commandLine, err error) {
	programName := filepath.Base(os.Args[0])
	programName = strings.TrimSuffix(programName, filepath.Ext(programName))

	// Modify the usage to be more application specfic
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage of %s (Version %s):\n\t{<keyPairNames>}\n", programName, VERSION)
		flag.PrintDefaults()
	}

	flag.BoolVar(&cmdLine.usePassphrase, "p", false, "Use a passphrase for the private key, from stdio ")
	flag.StringVar(&cmdLine.passPhrase, "P", "", "encryption passphrase to use")

	// Create a command line object
	cmdLine = commandLine{programName: programName}

	// parse the command line
	flag.Parse()

	// remaining args are the key apirs
	cmdLine.keyPairNames = flag.Args()

	// display usage
	if len(cmdLine.keyPairNames) < 1 {
		flag.Usage()
		os.Exit(2)
	}

	return
}

// generateKey generates the RSA key pair
func generateKey() (key *rsa.PrivateKey, err error) {
	reader := rand.Reader
	bitSize := 2048

	key, err = rsa.GenerateKey(reader, bitSize)

	return
}

// Save PEM key saves the PEM key to disk
func savePrivateKey(fileName string, key *rsa.PrivateKey, passPhrase string) (err error) {
	// create the file
	outFile, err := os.Create(fileName)
	if err != nil {
		return err
	}
	defer outFile.Close()

	var privateKey *pem.Block

	// If there is a pass phrase we want to encrypt the private key with 3DES.
	// This prevents the private key being used freely
	if passPhrase == "" {
		privateKey = &pem.Block{
			Type:  privateKeyType,
			Bytes: x509.MarshalPKCS1PrivateKey(key),
		}
	} else {

		// Encrption choosen
		rng := rand.Reader

		privateKey, err = x509.EncryptPEMBlock(rng, privateKeyType,
			x509.MarshalPKCS1PrivateKey(key), []byte(passPhrase), x509.PEMCipher3DES)
		if err != nil {
			return err
		}
	}

	// Save the block to the open file.
	err = pem.Encode(outFile, privateKey)
	if err != nil {
		return err
	}
	return nil
}

// savePublicKey saves the public key part of the key pair.
func savePublicKey(fileName string, pubkey rsa.PublicKey) (err error) {
	// Extrack the data
	encodedKey, err := x509.MarshalPKIXPublicKey(&pubkey)
	if err != nil {
		return err
	}

	// Encode into aPEM block
	pemkey := &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: encodedKey,
	}

	// Create save file
	pemfile, err := os.Create(fileName)
	if err != nil {
		return err
	}
	defer pemfile.Close()

	// Output the public key
	err = pem.Encode(pemfile, pemkey)
	if err != nil {
		return err
	}
	return nil
}
