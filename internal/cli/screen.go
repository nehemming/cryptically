package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/term"
)

// screen shows decrypted content in a terminal. Whoever encrypted the content chose it, and a terminal
// obeys some characters: they can hide or replace text, or change the clipboard. So it shows those as
// text. If the output is a file or another program, that gets the content as it is.
type screen struct {
	to       io.Writer
	terminal bool
	rest     []byte // the start of a character, or a carriage return
}

func newScreen(to io.Writer) *screen {
	file, ok := to.(*os.File)

	return &screen{to: to, terminal: ok && term.IsTerminal(int(file.Fd()))}
}

func (s *screen) Write(data []byte) (int, error) {
	if !s.terminal {
		return s.to.Write(data) //nolint:wrapcheck // this only passes it on
	}

	var shown strings.Builder

	text := append(s.rest, data...) //nolint:gocritic // it is replaced below

	for len(text) > 0 && utf8.FullRune(text) && (text[0] != '\r' || len(text) > 1) {
		r, size := utf8.DecodeRune(text)

		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&shown, `\x%02x`, text[0])
		case r == '\r' && text[1] == '\n':
			// Windows ends lines like this.
		case r == '\t' || isJoiner(r) || unicode.Is(unicode.Zs, r):
			shown.WriteRune(r)
		default:
			shown.WriteString(printable(string(r)))
		}

		text = text[size:]
	}

	s.rest = append([]byte(nil), text...)

	if _, err := io.WriteString(s.to, shown.String()); err != nil {
		return 0, err //nolint:wrapcheck // this only passes it on
	}

	return len(data), nil
}

// end shows what was held back.
func (s *screen) end() {
	for _, next := range s.rest {
		_, _ = fmt.Fprintf(s.to, `\x%02x`, next)
	}

	s.rest = nil
}

// isJoiner reports two invisible characters that some languages and emoji need.
func isJoiner(r rune) bool { return r == '\u200c' || r == '\u200d' }
