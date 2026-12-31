package config_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nehemming/cryptically"
	"github.com/nehemming/cryptically/internal/config"
)

func TestLoad(t *testing.T) {
	for name, test := range map[string]struct {
		file, keyType, extension string
		want                     config.Config
		err                      error
	}{
		"defaults":         {"", "", "", config.Config{KeyType: "pq", Extension: ".encoded"}, nil},
		"file":             {`{"keyType": "rsa", "extension": ".dat"}`, "", "", config.Config{KeyType: "rsa", Extension: ".dat"}, nil},
		"environment wins": {`{"keyType": "rsa"}`, "pq", ".x", config.Config{KeyType: "pq", Extension: ".x"}, nil},
		"unknown type":     {`{"keyType": "des"}`, "", "", config.Config{}, cryptically.ErrKeyType},
		"unknown variable": {"", "des", "", config.Config{}, cryptically.ErrKeyType},
		"unknown setting":  {`{"keytypes": "rsa"}`, "", "", config.Config{}, config.ErrConfig},
		"two":              {`{} {}`, "", "", config.Config{}, config.ErrConfig},
		"not JSON":         {`keyType: rsa`, "", "", config.Config{}, config.ErrConfig},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("XDG_CONFIG_HOME", home)
			t.Setenv(config.PathVariable, "")
			t.Setenv(config.KeysVariable, "")
			t.Setenv(config.KeyTypeVariable, test.keyType)
			t.Setenv(config.ExtensionVariable, test.extension)

			if test.file != "" {
				path := filepath.Join(home, "cryptically", "config.json")
				if err := errors.Join(os.Mkdir(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(test.file), 0o600)); err != nil {
					t.Fatal(err)
				}
			}

			if test.err == nil {
				test.want.Keys = filepath.Join(home, "cryptically", "keys")
			}

			if got, err := config.Load(); got != test.want || !errors.Is(err, test.err) {
				t.Errorf("got %+v, %v", got, err)
			}
		})
	}
}

func TestNamedFileHasToExist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "none")
	t.Setenv(config.PathVariable, path)

	if got, err := config.Path(); got != path || err != nil {
		t.Errorf("got %s, %v", got, err)
	}

	if _, err := config.Load(); !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "configuration") {
		t.Errorf("got %v", err)
	}
}
