package cryptically

import (
	"bufio"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
)

// spool holds content back until it is checked. It is a temporary file, encrypted with a key that is
// only in memory. If the system ends this process and the file is left, nobody can read it.
type spool struct {
	*chunkWriter

	file  *os.File
	named bool // it still has to be removed
}

func newSpool(directory string) (*spool, error) {
	key := make([]byte, secretSize)
	_, _ = rand.Read(key) // never fails

	defer clear(key)

	sealer, err := newGCM(key)
	if err != nil {
		return nil, err
	}

	file, err := os.CreateTemp(directory, ".cryptically-")
	if err != nil {
		return nil, fmt.Errorf("make temporary file: %w", err)
	}

	// Where the system allows it, the file has no name from here on, and cannot be left behind.
	// Windows only allows it once the file is closed.
	named := os.Remove(file.Name()) != nil

	s := &spool{file: file, named: named, chunkWriter: &chunkWriter{to: file, sealer: sealer, buffer: make([]byte, 0, chunkSize+tagSize)}}

	// A chunk cannot be empty, and the content can.
	if _, err = s.Write([]byte{0}); err != nil {
		s.close()

		return nil, err
	}

	return s, nil
}

// copyTo ends the spool, and writes what is in it.
func (s *spool) copyTo(ctx context.Context, to io.Writer) error {
	if err := s.seal(true); err != nil {
		return err
	}

	if _, err := s.file.Seek(0, io.SeekStart); err != nil {
		return wrap("read temporary file", err)
	}

	from := &chunkReader{from: bufio.NewReaderSize(s.file, chunkSize+tagSize+1), opener: s.sealer}
	if err := readAll(from, make([]byte, 1), ErrDamaged); err != nil {
		return err
	}

	return copyAll(ctx, to, from)
}

func (s *spool) close() {
	_ = s.file.Close()

	if s.named {
		_ = os.Remove(s.file.Name())
	}
}
