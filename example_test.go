package cryptically_test

import (
	"bytes"
	"fmt"
	"io"
	"log"

	"github.com/nehemming/cryptically"
)

func ExampleNewWriter() {
	key, err := cryptically.GenerateKey(cryptically.PostQuantum)
	if err != nil {
		log.Fatal(err)
	}

	var encrypted bytes.Buffer

	writer, err := cryptically.NewWriter(&encrypted, key.Public(), cryptically.WriterOptions{BoundName: "message 1", FileName: "hello.txt"})
	if err != nil {
		log.Fatal(err)
	}

	if _, err = io.WriteString(writer, "hello"); err != nil {
		log.Fatal(err)
	}

	if err = writer.Close(); err != nil {
		log.Fatal(err)
	}

	reader, err := cryptically.NewReader(&encrypted, key, cryptically.ReaderOptions{BoundName: "message 1"})
	if err != nil {
		log.Fatal(err)
	}

	// ReadAll returns an error unless all of it is there and unchanged.
	content, err := io.ReadAll(reader)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("%s: %s\n", reader.FileName(), content)
	// Output: hello.txt: hello
}
