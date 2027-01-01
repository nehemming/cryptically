package release_test

import (
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/nehemming/cryptically/internal/release"
)

func TestChecksum(t *testing.T) {
	path := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(path, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}

	// The published test value for SHA-256.
	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got, err := release.Checksum(path); err != nil || got != want {
		t.Errorf("got %q, %v", got, err)
	}

	if _, err := release.Checksum(path + "x"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: got %v", err)
	}

	if _, err := release.Checksum(t.TempDir()); err == nil {
		t.Error("directory: got no error")
	}
}

func TestVerify(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/download/v1.2.3/SHA256SUMS":
			_, _ = w.Write([]byte("aaa  cryptically-darwin-amd64\nbbb  cryptically-darwin-arm64\n"))
		case "/download/v1.2.4/SHA256SUMS":
			w.Header().Set("Content-Length", "100") // more than it sends
			_, _ = w.Write([]byte("aaa"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	for name, test := range map[string]struct {
		url, version, file, checksum string
		want                         error
	}{
		"same":         {server.URL, "v1.2.3", release.FileName("darwin", "arm64"), "bbb", nil},
		"different":    {server.URL, "v1.2.3", release.FileName("darwin", "arm64"), "aaa", release.ErrMismatch},
		"not listed":   {server.URL, "v1.2.3", release.FileName("darwin", "riscv"), "aaa", release.ErrUnavailable},
		"cut short":    {server.URL, "v1.2.4", release.FileName("darwin", "arm64"), "aaa", release.ErrUnavailable},
		"no release":   {server.URL, "v9.9.9-rc.1", release.FileName("darwin", "arm64"), "aaa", release.ErrUnavailable},
		"own build":    {server.URL, "(devel)", release.FileName("darwin", "arm64"), "aaa", release.ErrNotRelease},
		"path in name": {server.URL, "v1.2.3/../v1.2.2", release.FileName("darwin", "arm64"), "aaa", release.ErrNotRelease},
		"bad address":  {"http://[", "v1.2.3", release.FileName("darwin", "arm64"), "aaa", release.ErrUnavailable},
		"no server":    {"http://127.0.0.1:1", "v1.2.3", release.FileName("darwin", "arm64"), "aaa", release.ErrUnavailable},
	} {
		if err := release.Verify(t.Context(), test.url, test.version, test.file, test.checksum); !errors.Is(err, test.want) {
			t.Errorf("%s: got %v, want %v", name, err, test.want)
		}
	}
}

func TestFileName(t *testing.T) {
	for want, got := range map[string]string{
		"cryptically-linux-amd64":       release.FileName("linux", "amd64"),
		"cryptically-windows-arm64.exe": release.FileName("windows", "arm64"),
	} {
		if got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}

func TestRequire(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++

		_, _ = w.Write([]byte("aaa  cryptically\n"))
	}))
	defer server.Close()

	record := filepath.Join(t.TempDir(), "state", "checked.json")
	good := release.Copy{Version: "v1.2.3", Name: "cryptically", Checksum: "aaa"}
	changed, updated := good, good
	changed.Checksum, updated.Version = "bbb", "v1.2.4"

	for i, step := range []struct {
		copy     release.Copy
		requests int
		want     error
	}{
		{changed, 1, release.ErrMismatch}, // and that is not recorded
		{changed, 2, release.ErrMismatch},
		{good, 3, nil},
		{good, 3, nil}, // from the record
		{changed, 4, release.ErrMismatch},
		{good, 4, nil},
		{updated, 5, nil},
	} {
		if err := release.Require(t.Context(), server.URL, record, step.copy); !errors.Is(err, step.want) || requests != step.requests {
			t.Errorf("step %d: got %v after %d requests", i, err, requests)
		}
	}

	// A record that others can change, or that is damaged, is not used.
	if err := os.WriteFile(record, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := release.Require(t.Context(), server.URL, record, good); err != nil || requests != 6 {
		t.Errorf("damaged record: got %v after %d requests", err, requests)
	}

	if err := release.Require(t.Context(), server.URL, filepath.Join(record, "x"), good); err == nil {
		t.Error("cannot record: got no error")
	}
}
