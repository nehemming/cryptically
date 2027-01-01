package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"

	"github.com/nehemming/cryptically/internal/paths"
	"github.com/nehemming/cryptically/internal/release"
)

// version shows which build this is.
func (a *App) version(_ context.Context, args []string) error {
	if _, err := a.parse(newFlags("version"), args, 0, 0); err != nil {
		return err
	}

	this, err := a.self()
	if err != nil {
		return err
	}

	a.print(fmt.Sprintf("cryptically %s\ncommit  %s\nsha256  %s\nbuilt   %s %s/%s\n",
		a.Version, a.Commit, this.Checksum, runtime.Version(), runtime.GOOS, runtime.GOARCH))

	return nil
}

// verify compares this copy with the release that has its version. The list of checksums is from
// GitHub, or from a file for a computer that cannot connect or a repository that is private.
func (a *App) verify(ctx context.Context, args []string) error {
	args, err := a.parse(newFlags("verify"), args, 0, 1)
	if err != nil {
		return err
	}

	this, err := a.self()
	if err != nil {
		return err
	}

	if len(args) == 0 {
		err = release.Verify(ctx, a.Releases, this.Version, this.Name, this.Checksum)
	} else {
		err = verifyWith(args[0], this)
	}

	if err != nil {
		return fmt.Errorf("verify: %w", err)
	}

	a.print("This copy is the published one: " + this.Name + " " + this.Version + "\n")

	return nil
}

func verifyWith(path string, this release.Copy) error {
	list, err := os.ReadFile(path) //nolint:gosec // the user names the file
	if err != nil {
		return fmt.Errorf("read checksums: %w", err)
	}

	if err = release.Compare(string(list), this.Version, this.Name, this.Checksum); err != nil {
		return err
	}

	record, err := checkRecord()
	if err != nil {
		return err
	}

	return release.Record(record, this)
}

// requireRelease stops a released copy that is not the published one. A copy that was not built for
// a public release has nothing to compare with, so it is not checked.
func (a *App) requireRelease(ctx context.Context) error {
	if !a.Official {
		return nil
	}

	this, err := a.self()
	if err != nil {
		return err
	}

	record, err := checkRecord()
	if err != nil {
		return err
	}

	err = release.Require(ctx, a.Releases, record, this)
	if errors.Is(err, release.ErrUnavailable) {
		return fmt.Errorf("%w (the first time a version runs, it checks itself: connect to the internet, "+
			"or give SHA256SUMS of the release to: cryptically verify)", err)
	} else if err != nil {
		return fmt.Errorf("check this copy: %w", err)
	}

	return nil
}

func (a *App) self() (release.Copy, error) {
	path, err := os.Executable()
	if err != nil {
		return release.Copy{}, fmt.Errorf("find cryptically: %w", err)
	}

	checksum, err := release.Checksum(path)
	if err != nil {
		return release.Copy{}, fmt.Errorf("calculate checksum: %w", err)
	}

	return release.Copy{Version: a.Version, Name: release.FileName(runtime.GOOS, runtime.GOARCH), Checksum: checksum}, nil
}

func checkRecord() (string, error) {
	path, err := paths.State("checked.json")
	if err != nil {
		return "", fmt.Errorf("check this copy: %w", err)
	}

	return path, nil
}
