package paths_test

import (
	"path/filepath"
	"testing"

	"github.com/nehemming/cryptically/internal/paths"
)

func TestPaths(t *testing.T) {
	home, other := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	for _, test := range []struct{ variable, want string }{
		{"", filepath.Join(home, ".config", "cryptically", "f")},
		{"relative", filepath.Join(home, ".config", "cryptically", "f")}, // the standard says to ignore it
		{other, filepath.Join(other, "cryptically", "f")},
	} {
		t.Setenv("XDG_CONFIG_HOME", test.variable)

		if got, err := paths.Config("f"); got != test.want || err != nil {
			t.Errorf("%q: got %s, %v", test.variable, got, err)
		}
	}

	t.Setenv("XDG_STATE_HOME", "")

	if got, err := paths.State("f"); got != filepath.Join(home, ".local", "state", "cryptically", "f") || err != nil {
		t.Errorf("got %s, %v", got, err)
	}

	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")

	if got, err := paths.State("f"); err == nil {
		t.Errorf("without a home: got %s", got)
	}
}
