package cli

import (
	"strings"
	"testing"
)

func TestScreen(t *testing.T) {
	const text = "a\x1b]52;c;eA==\a\r\nb\rc\t\u202e\u009b1m é 日本 \xff👩‍🔬\u00a0\n\r"

	for name, test := range map[string]struct {
		terminal bool
		want     string
	}{
		"terminal": {true, `a\x1b]52;c;eA==\a` + "\nb" + `\rc` + "\t" + `\u202e\u009b1m` + " é 日本 " + `\xff` + "👩‍🔬\u00a0\n" + `\x0d`},
		"pipe":     {false, text},
	} {
		// The end of a write can be in the middle of a character.
		for _, size := range []int{1, 2, 3, 5, len(text)} {
			var out strings.Builder

			shown := &screen{to: &out, terminal: test.terminal}

			for rest := text; rest != ""; {
				count := min(size, len(rest))
				if written, err := shown.Write([]byte(rest[:count])); written != count || err != nil {
					t.Fatal(written, err)
				}

				rest = rest[count:]
			}

			shown.end()

			if out.String() != test.want {
				t.Errorf("%s, %d bytes: got %q, want %q", name, size, out.String(), test.want)
			}
		}
	}
}
