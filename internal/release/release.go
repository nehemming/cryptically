// Package release compares a copy of cryptically with the checksums published for its version.
package release

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/nehemming/cryptically/internal/atomicfile"
	"github.com/nehemming/cryptically/internal/privatefile"
)

const (
	// URL is where cryptically's releases are published.
	URL = "https://github.com/nehemming/cryptically/releases"
	// ChecksumFile is the file in each release that lists the checksum of every program.
	ChecksumFile = "SHA256SUMS"

	timeout = 15 * time.Second
	maxSize = 64 << 10
)

var (
	// ErrNotRelease reports a version that is not the version of a release.
	ErrNotRelease = errors.New("not a released version")
	// ErrUnavailable reports that the published checksum could not be read.
	ErrUnavailable = errors.New("cannot get the published checksum")
	// ErrMismatch reports a program that is not the published one.
	ErrMismatch = errors.New("THIS COPY IS NOT THE PUBLISHED ONE")
)

// versionTag matches the tags that releases have, such as v1.2.3 and v1.2.3-rc.1.
var versionTag = regexp.MustCompile(`^v\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$`)

// FileName returns the name that the program for a system and processor has in a release.
func FileName(system, arch string) string {
	name := "cryptically-" + system + "-" + arch
	if system == "windows" {
		name += ".exe"
	}

	return name
}

// Checksum returns the SHA-256 checksum of a file, in hexadecimal.
func Checksum(path string) (string, error) {
	file, err := os.Open(path) //nolint:gosec // cryptically's own program file
	if err != nil {
		return "", fmt.Errorf("open program: %w", err)
	}

	defer func() { _ = file.Close() }()

	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", fmt.Errorf("read program: %w", err)
	}

	return hex.EncodeToString(hash.Sum(nil)), nil
}

// Verify checks that the published checksum of a file is this one. The releases URL is
// normally [URL].
func Verify(ctx context.Context, releases, version, name, checksum string) error {
	if !versionTag.MatchString(version) {
		return fmt.Errorf("%w: %s", ErrNotRelease, version)
	}

	published, err := fetch(ctx, releases+"/download/"+version+"/"+ChecksumFile)
	if err != nil {
		return err
	}

	return Compare(published, version, name, checksum)
}

// Compare checks that a list of checksums has this one for a file.
func Compare(list, version, name, checksum string) error {
	for line := range strings.Lines(list) {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[1] != name {
			continue
		}

		if fields[0] != checksum {
			return fmt.Errorf("%w: %s %s has checksum %s, but this copy has %s",
				ErrMismatch, name, version, fields[0], checksum)
		}

		return nil
	}

	return fmt.Errorf("%w: %s %s does not list %s", ErrUnavailable, ChecksumFile, version, name)
}

// Copy identifies a copy of cryptically.
type Copy struct {
	Version  string `json:"version"`
	Name     string `json:"name"`
	Checksum string `json:"checksum"`
}

// Require returns an error unless a copy is the published one. It asks GitHub only the first
// time that it sees a copy, and then records the answer in a file.
func Require(ctx context.Context, releases, record string, this Copy) error {
	var known Copy
	if data, err := privatefile.Read(record); err == nil && json.Unmarshal(data, &known) == nil && known == this {
		return nil
	}

	if err := Verify(ctx, releases, this.Version, this.Name, this.Checksum); err != nil {
		return err
	}

	return Record(record, this)
}

// Record makes [Require] accept a copy that was checked in another way.
func Record(record string, this Copy) error {
	data, err := json.Marshal(this)
	if err != nil {
		return fmt.Errorf("record the check: %w", err)
	}

	if err := atomicfile.Write(record, data); err != nil {
		return fmt.Errorf("record the check: %w", err)
	}

	return nil
}

func fetch(ctx context.Context, url string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnavailable, err)
	}

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnavailable, err)
	}

	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: %s: %s", ErrUnavailable, url, response.Status)
	}

	data, err := io.ReadAll(io.LimitReader(response.Body, maxSize))
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnavailable, err)
	}

	return string(data), nil
}
