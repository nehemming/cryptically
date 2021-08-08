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
	"encoding/pem"
	"testing"
)

// TestIGenerateRandomName creates a new file name
func TestIGenerateRandomName(t *testing.T) {

	result, err := GenerateRandomName("hello", 6)
	if err != nil {
		t.Errorf("Random error %s", err)
		t.Fail()
	}

	if len(result) != 17 {
		t.Errorf("Random error %s", result)
		t.Fail()
	}

}

//TestIsPublicKey Test of isPublicKey
func TestIsPublicKey(t *testing.T) {

	publicBlock := pem.Block{Type: publicKeyPrefix}
	privateBlock := pem.Block{Type: privateKeyPrefix}

	if x, _ := isPublicKey(&publicBlock); x == false {
		t.Fail()
	}
	if x, _ := isPublicKey(&privateBlock); x == true {
		t.Fail()
	}
}

// TestLoadEncyptionKey tests the loading of keys
func TestLoadEncyptionKey(t *testing.T) {

	b, err := LoadEncryptionKey("./testdata/open_public.key", "")
	if err != nil {
		t.Errorf("Error on open public test %s", err)
		t.Fail()
	}

	if b.publicKey == nil {
		t.Fail()
	}

	if b.privateKey != nil {
		t.Fail()
	}

	b, err = LoadEncryptionKey("./testdata/open_private.key", "")
	if err != nil {
		t.Errorf("Error on open private test %s", err)
		t.Fail()
	}

	if b.publicKey != nil {
		t.Fail()
	}

	if b.privateKey == nil {
		t.Fail()
	}

	b, err = LoadEncryptionKey("./testdata/safe_private.key", "safe")
	if err != nil {
		t.Errorf("Error on safe private test %s", err)
		t.Fail()
	}

	if b.publicKey != nil {
		t.Fail()
	}

	if b.privateKey == nil {
		t.Fail()
	}

	b, err = LoadEncryptionKey("./testdata/safe_private.key", "fail")
	if err == nil {
		t.Fail()
	}

	if b.publicKey != nil {
		t.Fail()
	}

	if b.privateKey != nil {
		t.Fail()
	}

}
