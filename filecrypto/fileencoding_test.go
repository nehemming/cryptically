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
	"bytes"
	"testing"
)

//TestBufferEncodeAndDecode Test of the encode and decode buffer round trip
func TestBufferEncodeAndDecodeNoKeys(t *testing.T) {

	// First test is without a key par

	buf := []byte("Hello this is a test of the buffer encode and decode")
	key := *new(EncryptionKey)
	name := ""

	meta, data, err := EncryptBuffer(buf, key, name)
	if err != nil {
		t.Error(err)
	}

	if data == nil {
		t.Error("meta is data nil")
	}

	if meta != nil {
		t.Error("meta is not nil")
	}

	output, err := DecryptBuffer(data, key, name, meta)
	if err != nil {
		t.Error(err)
	}

	if bytes.Compare(buf, output) != 0 {
		t.Error("Compare fail")
	}
}

func TestBufferEncodeAndDecode(t *testing.T) {

	// Load a key
	publicKey, err := LoadEncryptionKey("./testdata/open_public.key", "")
	if err != nil {
		t.Errorf("Error on open public test %s", err)
		t.Fail()
	}

	privateKey, err := LoadEncryptionKey("./testdata/open_private.key", "")
	if err != nil {
		t.Errorf("Error on open private test %s", err)
		t.Fail()
	}

	badkey := *new(EncryptionKey)

	wrongKey, err := LoadEncryptionKey("./testdata/safe_private.key", "safe")
	if err != nil {
		t.Errorf("Error on open private test %s", err)
		t.Fail()
	}

	buf := []byte("Hello this is a test of the buffer encode and decode")

	name := ""

	meta, data, err := EncryptBuffer(buf, publicKey, name)
	if err != nil {
		t.Error(err)
	}

	if data == nil {
		t.Error("meta is data nil")
	}

	if meta == nil {
		t.Error("meta is not nil")
	}

	output, err := DecryptBuffer(data, privateKey, name, meta)
	if err != nil {
		t.Error(err)
	}

	if bytes.Compare(buf, output) != 0 {
		t.Error("Compare fail")
	}

	output2, err := DecryptBuffer(data, badkey, name, meta)
	if err == nil {
		t.Error("did not fail with a  name")
	}

	if bytes.Compare(buf, output2) == 0 {
		t.Error("Crypto fail")
	}

	output3, err := DecryptBuffer(data, wrongKey, name, meta)
	if err == nil {
		t.Error("did not fail with a  name")
	}

	if bytes.Compare(buf, output3) == 0 {
		t.Error("Crypto fail")
	}
}

func TestBufferEncodeAndDecodeName(t *testing.T) {

	// Load a key
	publicKey, err := LoadEncryptionKey("./testdata/open_public.key", "")
	if err != nil {
		t.Errorf("Error on open public test %s", err)
		t.Fail()
	}

	privateKey, err := LoadEncryptionKey("./testdata/open_private.key", "")
	if err != nil {
		t.Errorf("Error on open private test %s", err)
		t.Fail()
	}

	buf := []byte("Hello this is a test of the buffer encode and decode")

	name := "secret"

	meta, data, err := EncryptBuffer(buf, publicKey, name)
	if err != nil {
		t.Error(err)
	}

	if data == nil {
		t.Error("meta is data nil")
	}

	if meta == nil {
		t.Error("meta is not nil")
	}

	output, err := DecryptBuffer(data, privateKey, name, meta)
	if err != nil {
		t.Error(err)
	}

	if bytes.Compare(buf, output) != 0 {
		t.Error("Compare fail")
	}

	output2, err := DecryptBuffer(data, privateKey, "bad", meta)
	if err == nil {
		t.Error("did not fail with a bad name")
	}

	if bytes.Compare(buf, output2) == 0 {
		t.Error("Crypto fail")
	}
}

func TestArchiveNameRoundTripNoKeys(t *testing.T) {

	fileName := "secret file name"
	key := *new(EncryptionKey)
	name := ""

	archiveName, err := EncodeArchiveName(fileName, key, name)
	if err != nil {
		t.Error(err)
	}

	if archiveName != fileName {
		t.Error("Filename mismatch")
	}

	output, err := DecodeArchiveName(archiveName, key, name)
	if err != nil {
		t.Error(err)
	}

	if output != fileName {
		t.Error("Compare fail")
	}

}

func TestArchiveNameRoundTrip(t *testing.T) {

	// Load a key
	publicKey, err := LoadEncryptionKey("./testdata/open_public.key", "")
	if err != nil {
		t.Errorf("Error on open public test %s", err)
		t.Fail()
	}

	privateKey, err := LoadEncryptionKey("./testdata/open_private.key", "")
	if err != nil {
		t.Errorf("Error on open private test %s", err)
		t.Fail()
	}

	badKey := *new(EncryptionKey)

	wrongKey, err := LoadEncryptionKey("./testdata/safe_private.key", "safe")
	if err != nil {
		t.Errorf("Error on open private test %s", err)
		t.Fail()
	}

	fileName := "secret file name"
	name := ""

	longFileName := "this is a long filename tat should cause an error to be raised when itis passed to the archive file function"

	_, err = EncodeArchiveName(longFileName, publicKey, name)
	if err == nil {
		t.Error("Long file name error ")
	}

	archiveName, err := EncodeArchiveName(fileName, publicKey, name)
	if err != nil {
		t.Error(err)
	}

	if archiveName == fileName {
		t.Error("Filename mismatch")
	}

	output, err := DecodeArchiveName(archiveName, privateKey, name)
	if err != nil {
		t.Error(err)
	}

	if output != fileName {
		t.Error("Compare fail")
	}

	output2, err := DecodeArchiveName(archiveName, wrongKey, name)
	if err == nil {
		t.Error("did not fail with a  name")
	}

	if output2 == fileName {
		t.Error("Compare fail")
	}

	output3, _ := DecodeArchiveName(archiveName, badKey, name)

	if output3 == fileName {
		t.Error("Compare fail")
	}
}
