// Package paths says where cryptically keeps its own files.
package paths

import (
	"fmt"
	"os"
	"path/filepath"
)

// Config returns the path of a file that the user writes.
func Config(name string) (string, error) {
	return find("XDG_CONFIG_HOME", ".config", name)
}

// State returns the path of a file that cryptically writes for itself.
func State(name string) (string, error) {
	return find("XDG_STATE_HOME", filepath.Join(".local", "state"), name)
}

// find returns the path of a file. The XDG variable
// overrides the directory in the user's home.
func find(variable, directory, name string) (string, error) {
	base := os.Getenv(variable)
	if !filepath.IsAbs(base) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("find home directory: %w", err)
		}

		base = filepath.Join(home, directory)
	}

	return filepath.Join(base, "cryptically", name), nil
}
