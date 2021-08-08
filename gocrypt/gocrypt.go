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

// Main encoder package
package main

import (
	"errors"
	"flag"
	"fmt"
	"io/ioutil"
	"os"
	"path/filepath"
	"strings"

	"github.com/nehemming/cryptically/filecrypto"
)

// VERSION of the application
var (
	// VERSION of the file
	VERSION = "1.0"
)

// codingOptions stores the file naming options collected from the command line
type codingOptions struct {
	generateExternalFileName  bool
	externalFilenamPrefix     string
	externalFileNameExtension string
}

// Command Line parameter structure
type commandLine struct {
	programName string
	action      string
	fileNames   []string
	directory   string
	keyFilePath string
	passPhrase  string
	options     codingOptions
}

// Application main entry point.
func main() {
	// Get the command line settings
	cmdLine, err := parseCommandLine(os.Args)

	// Setup the error function
	errorFunc := func(err error) {
		fmt.Printf("%s: %s\n", cmdLine.programName, err)
		os.Exit(1)
	}

	// Check for a command line error
	if err != nil {
		errorFunc(err)
	}

	// Load the keys (if any are needed)
	encystKey, err := filecrypto.LoadEncryptionKey(cmdLine.keyFilePath, cmdLine.passPhrase)
	if err != nil {
		errorFunc(err)
	}

	// Select the Encoder actions
	var action func(string, string, filecrypto.EncryptionKey, *codingOptions) error

	if cmdLine.action == "encode" {
		action = encodeFile
	} else {
		action = decodeFile
	}

	// Invoke the action for each item
	for _, fileName := range cmdLine.fileNames {

		err := action(fileName, cmdLine.directory, encystKey, &cmdLine.options)
		if err != nil {
			errorFunc(err)
		}
	}
}

// decodeFile decodes a file specified by fileName that has been encoded.
// The decoded file will be copied to the directory specified.
// The encoded file can be encrypted using the supplied private key.
func decodeFile(
	fileName string, outputDirectory string, key filecrypto.EncryptionKey, options *codingOptions) (
	err error) {

	// Get tge file contents
	outputFileName, data, err := filecrypto.ReadEncodedFile(fileName, key)
	if err != nil {
		return err
	}

	// Form the output filepath
	outPath := filepath.Join(outputDirectory, outputFileName)

	// Save the file.
	err = ioutil.WriteFile(outPath, data, 0644)
	if err != nil {
		return err
	}

	// Success
	return nil
}

// encodeFile Encodes the passed fileName file using the encryption key pair
// The program will save the file to the supplied directory
// If the options argument is passed nonempty its members are used to name the
// output file name.
func encodeFile(fileName string, directory string,
	key filecrypto.EncryptionKey, options *codingOptions) (
	err error) {

	// Get the base name of the file, this is the preserved encryption name
	// A encysted file will only decode if it has the same basename
	// Therefore renaming a file will prevent deception even with the keys

	// Get the files base name
	_, externalFileName, _ := filecrypto.SplitFilePath(fileName)
	extension := ".encoded"
	if options != nil {
		// Encode
		if options.generateExternalFileName {
			externalFileName, err = filecrypto.GenerateRandomName(options.externalFilenamPrefix, 6)
			if err != nil {
				return err
			}
		}

		if options.externalFileNameExtension != "" {
			extension = "." + strings.TrimPrefix(options.externalFileNameExtension, ".")
		}
	}

	// do the cyptography and packing
	output, err := filecrypto.CreateEncodedFile(fileName, key, externalFileName)
	if err != nil {
		return err
	}

	// Create an output filename
	outPath := filepath.Join(directory, externalFileName+extension)

	// Save the file
	err = ioutil.WriteFile(outPath, []byte(output), 0644)
	if err != nil {
		return err
	}

	// Success
	return nil
}

// parseCommandLine parses the program arguments that have been supplied in args.
// a commandLine structure or error will be returned.
// If a usage output is needed the program will exit from this function
func parseCommandLine(args []string) (commandLine, error) {
	// Get the program name
	programName := filepath.Base(os.Args[0])
	programName = strings.TrimSuffix(programName, filepath.Ext(programName))

	// Modify the usage to be more application specific
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage of %s (Version %s):\n\t[options] encode | decode {files} directory\n", programName, VERSION)
		flag.PrintDefaults()
	}

	cmdLine := commandLine{programName: programName}

	// Set up command line flags
	flag.StringVar(&cmdLine.keyFilePath, "key", "", "encryption key file to use ")
	flag.StringVar(&cmdLine.passPhrase, "P", "", "encryption passphrase to use")
	flag.StringVar(&cmdLine.options.externalFilenamPrefix, "prefix", "", "prefix to generated filename")
	flag.StringVar(&cmdLine.options.externalFileNameExtension, "ext", ".encoded", "Encoded file extension")
	flag.BoolVar(&cmdLine.options.generateExternalFileName, "random", false, "Generate a random name")

	flag.Parse()

	args = flag.Args()

	// No argumets provided output the usage.
	if len(args) < 1 {
		flag.Usage()
		os.Exit(2)
	}

	// get the action
	cmdLine.action = args[0]

	if cmdLine.action != "encode" && cmdLine.action != "decode" {
		return cmdLine, fmt.Errorf("Error \"%s\" - Unknown action", cmdLine.action)
	}

	// count remaining arguments
	argLen := len(args) - 1

	if argLen < 2 {
		return cmdLine, errors.New("Too few arguments specified must continue with {files} directory")
	}

	cmdLine.fileNames = args[1:argLen]

	// Check there are files
	if len(cmdLine.fileNames) < 1 {
		return cmdLine, errors.New("Too few files specified must be in and out")
	}

	// itterate through arguments
	for i, fileName := range cmdLine.fileNames {
		fileInfo, err := os.Stat(fileName)
		if err != nil {
			return cmdLine, fmt.Errorf("Error file %d \"%s\" - %s", i, fileName, err)
		}

		if !fileInfo.Mode().IsRegular() {
			return cmdLine, fmt.Errorf("Error file %d \"%s\" - file mode %s", i, fileName, fileInfo.Mode())
		}
	}

	// select the directory
	cmdLine.directory = args[len(args)-1]

	// Get the directory specified.
	dirInfo, err := os.Stat(cmdLine.directory)
	if err != nil {
		return cmdLine, fmt.Errorf("Error directory \"%s\" - %s", cmdLine.directory, err)
	}

	// check the directory is a real directory
	if !dirInfo.Mode().IsDir() {
		return cmdLine, fmt.Errorf("Error \"%s\" - is not a directory", cmdLine.directory)
	}

	// return command line options
	return cmdLine, nil
}
