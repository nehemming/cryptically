// Package config reads the settings that apply when no option on the command line says otherwise.
package config

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/nehemming/cryptically"
	"github.com/nehemming/cryptically/internal/paths"
	"github.com/nehemming/cryptically/internal/privatefile"
)

// These environment variables win over the configuration file.
const (
	PathVariable      = "CRYPTICALLY_CONFIG"
	KeyTypeVariable   = "CRYPTICALLY_KEY_TYPE"
	ExtensionVariable = "CRYPTICALLY_EXTENSION"
	KeysVariable      = "CRYPTICALLY_KEYS"
)

// ErrConfig reports a mistake in the configuration file.
var ErrConfig = errors.New("the configuration file is not valid")

// Config has the settings.
type Config struct {
	// KeyType is the type of new keys: "pq" or "rsa".
	KeyType string `json:"keyType,omitempty"`
	// Extension is what the names of encrypted files end with.
	Extension string `json:"extension,omitempty"`
	// Keys is the path of the key folder.
	Keys string `json:"keys,omitempty"`
}

// Path returns where the configuration file is, or would be.
func Path() (string, error) {
	if path := os.Getenv(PathVariable); path != "" {
		return path, nil
	}

	path, err := paths.Config("config.json")
	if err != nil {
		return "", fmt.Errorf("find configuration: %w", err)
	}

	return path, nil
}

// Load returns the settings from the environment, the file and the defaults, in that order. The file
// does not have to exist, unless the environment names it.
func Load() (Config, error) {
	path, err := Path()
	if err != nil {
		return Config{}, err
	}

	var file Config

	// Someone who can change this file could make new keys weaker.
	data, err := privatefile.Read(path)

	switch {
	case errors.Is(err, fs.ErrNotExist) && os.Getenv(PathVariable) == "":
	case err != nil:
		return Config{}, fmt.Errorf("configuration: %w", err)
	default:
		if file, err = parse(data); err != nil {
			return Config{}, fmt.Errorf("%w: %s: %w", ErrConfig, path, err)
		}
	}

	keys, err := paths.Config("keys")
	if err != nil {
		return Config{}, fmt.Errorf("find key folder: %w", err)
	}

	found := Config{
		KeyType:   cmp.Or(os.Getenv(KeyTypeVariable), file.KeyType, cryptically.PostQuantum.String()),
		Extension: cmp.Or(os.Getenv(ExtensionVariable), file.Extension, cryptically.DefaultExtension),
		Keys:      cmp.Or(os.Getenv(KeysVariable), file.Keys, keys),
	}

	if _, err := cryptically.ParseKeyType(found.KeyType); err != nil {
		return Config{}, fmt.Errorf("configuration: %w", err)
	}

	// Otherwise, this would be another folder in each directory.
	if !filepath.IsAbs(found.Keys) {
		return Config{}, fmt.Errorf("%w: the path of the key folder has to be complete: %s", ErrConfig, found.Keys)
	}

	return found, nil
}

func parse(data []byte) (Config, error) {
	var found Config

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&found); err != nil {
		return Config{}, fmt.Errorf("read JSON: %w", err)
	}

	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("%w: something follows the settings", ErrConfig)
	}

	return found, nil
}
