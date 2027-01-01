// Package atomicfile creates files so that they appear only when all of them are complete. If work
// fails or is canceled, it leaves nothing behind.
package atomicfile

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	// Private is for files that only their owner can read and change.
	Private fs.FileMode = 0o600
	// Public is for files that everyone can read.
	Public fs.FileMode = 0o644
)

// backupPrefix starts the name of a file that is being replaced. If this process is ended at that moment,
// it can be the only copy, so the name differs from that of unfinished files.
const backupPrefix = ".cryptically-old-"

// ErrExists reports a file that is already there.
var ErrExists = errors.New("the file already exists")

// ErrKept reports a replaced file that could not have its name again, because another program took it.
var ErrKept = errors.New("the old file could not be put back, and is now")

// Group is some files in one directory that belong together.
type Group struct {
	// CheckOld looks at each file that is being replaced, just before that. With an error, it stays.
	CheckOld func(path string) error

	root      *os.Root
	overwrite bool
	files     []*File
}

// Open returns a group for the files of a directory, which has to exist. Without overwrite, it is an
// error to create a file that is already there. The caller must call Close.
func Open(directory string, overwrite bool) (*Group, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, fmt.Errorf("open directory: %w", err)
	}

	return &Group{root: root, overwrite: overwrite}, nil
}

// File is a new file. It has another name until its group is committed.
type File struct {
	file      *os.File
	name      string
	temporary string
	// backups are other names of the files that this one replaced, the latest last. There can be more than
	// one if another program made a file with the same name at the same moment.
	backups []string
	// isMoved is set if a backup is the only name of its file.
	isMoved     bool
	isCommitted bool
	// directory is set if the file has no name yet. It stays open until it gets one.
	directory *os.File
}

// Create starts a file. The caller must close it before Commit.
func (g *Group) Create(name string, mode fs.FileMode) (*File, error) {
	if _, err := g.root.Lstat(name); err == nil && !g.overwrite {
		return nil, fmt.Errorf("%w: %s", ErrExists, g.Path(name))
	}

	temporary := temporaryName()

	file, err := g.root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return nil, fmt.Errorf("create temporary file: %w", err)
	}

	next := &File{file: file, name: name, temporary: temporary}
	g.files = append(g.files, next)

	return next, nil
}

// CreateHidden is like Create, for content that must not be left behind if the system ends this process
// at once. Not every file system can do that, so see [File.IsHidden].
func (g *Group) CreateHidden(name string, mode fs.FileMode) (*File, error) {
	// What names the file later does not check this, as the root does for others.
	if name == "." || name != filepath.Base(name) || !filepath.IsLocal(name) {
		return nil, fmt.Errorf("create file: %w: %s", fs.ErrInvalid, name)
	}

	if _, err := g.root.Lstat(name); err == nil && !g.overwrite {
		return nil, fmt.Errorf("%w: %s", ErrExists, g.Path(name))
	}

	directory, err := g.root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open directory: %w", err)
	}

	file, err := g.openHidden(directory, mode)
	if err != nil {
		_ = directory.Close()

		return g.Create(name, mode)
	}

	next := &File{file: file, name: name, directory: directory}
	g.files = append(g.files, next)

	return next, nil
}

// openHidden first tries all of it with an empty file. It would be too late to find out at the end that
// the file cannot have a name.
func (g *Group) openHidden(directory *os.File, mode fs.FileMode) (*os.File, error) {
	trial, err := openHidden(g.root, directory, mode)
	if err != nil {
		return nil, err
	}

	name := temporaryName()
	err = nameHidden(directory, trial, name)
	_ = trial.Close()

	if err != nil {
		return nil, err
	}

	if err := g.root.Remove(name); err != nil {
		return nil, fmt.Errorf("remove file: %w", err)
	}

	return openHidden(g.root, directory, mode)
}

// IsHidden reports whether the file has no name yet. If this process ends, nothing is left of it.
func (f *File) IsHidden() bool { return f.directory != nil }

// Path returns where a file of the group is.
func (g *Group) Path(name string) string { return filepath.Join(g.root.Name(), name) }

// Write writes to the file.
func (f *File) Write(data []byte) (int, error) {
	return f.file.Write(data) //nolint:wrapcheck // the error names the file already
}

// Close makes sure that the content is on the disk.
func (f *File) Close() error {
	if f.IsHidden() {
		// Without a name, closing it would delete it.
		if err := f.file.Sync(); err != nil {
			return fmt.Errorf("finish file: %w", err)
		}

		return nil
	}

	if err := errors.Join(f.file.Sync(), f.file.Close()); err != nil {
		return fmt.Errorf("finish file: %w", err)
	}

	return nil
}

// Commit gives every file its name. If one cannot have it, none has, and what they replaced is put back.
func (g *Group) Commit() error {
	for _, next := range g.files {
		if err := g.commit(next); err != nil {
			for _, one := range g.files {
				if undoErr := g.undo(one); undoErr != nil {
					err = fmt.Errorf("%w; %w", err, undoErr)
				}
			}

			return err
		}
	}

	for _, next := range g.files {
		for _, backup := range next.backups {
			_ = g.root.Remove(backup)
		}

		next.release()
	}

	g.files = nil

	return nil
}

func (g *Group) commit(next *File) error {
	if next.IsHidden() {
		if g.overwrite {
			return g.replace(next)
		}

		return g.reveal(next)
	}

	if g.overwrite {
		if err := g.backUp(next, false); err != nil {
			return err
		}
	} else if err := g.root.Link(next.temporary, next.name); err == nil {
		// A link never replaces a file, so nothing that appeared since Create is lost.
		next.isCommitted = true

		if err := g.root.Remove(next.temporary); err != nil {
			return fmt.Errorf("name file: %w", err)
		}

		next.temporary = ""

		return nil
	} else {
		// Some file systems have no links.
		if err := g.claim(next.name); err != nil {
			return err
		}

		next.isCommitted = true
	}

	if err := g.root.Rename(next.temporary, next.name); err != nil {
		return fmt.Errorf("name file: %w", err)
	}

	next.isCommitted, next.temporary = true, ""

	return nil
}

// replace gives a hidden file the name of another file. A temporary name would leave the content behind if
// this process ended here, so the other file has to move first. If a new one appears, that moves too.
func (g *Group) replace(next *File) error {
	const tries = 20

	for try := 1; ; try++ {
		if err := g.backUp(next, true); err != nil {
			return err
		}

		if err := g.reveal(next); !errors.Is(err, ErrExists) || try == tries {
			return err
		}
	}
}

// reveal gives a hidden file its name in one step. It never replaces a file.
func (g *Group) reveal(next *File) error {
	err := nameHidden(next.directory, next.file, next.name)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%w: %s", ErrExists, g.Path(next.name))
	} else if err != nil {
		return fmt.Errorf("name file: %w", err)
	}

	next.isCommitted = true

	return nil
}

// release closes what a hidden file kept open.
func (f *File) release() {
	if f.IsHidden() {
		_ = f.file.Close()
		_ = f.directory.Close()
	}
}

// backUp gives the file that will be replaced a second name, or only that one if it has to move.
func (g *Group) backUp(next *File, move bool) error {
	info, err := g.root.Lstat(next.name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("find file: %w", err)
	}

	if info.IsDir() {
		return fmt.Errorf("%w, and is a directory: %s", ErrExists, g.Path(next.name))
	}

	backup := backupPrefix + rand.Text()

	// With a link, there is a file with the right name at every moment. Not all file systems have them.
	if move || g.root.Link(next.name, backup) != nil {
		if err := g.root.Rename(next.name, backup); errors.Is(err, fs.ErrNotExist) {
			return nil // another program has just moved it
		} else if err != nil {
			return fmt.Errorf("keep the old file: %w", err)
		}

		next.isMoved = true
	}

	next.backups = append(next.backups, backup)

	if g.CheckOld != nil {
		return g.CheckOld(g.Path(backup))
	}

	return nil
}

// undo takes the name from a file again, and puts back what it replaced. If that is more than one file, only
// the latest can have the name. The others are kept, and the error says where they are.
func (g *Group) undo(next *File) error {
	backups := next.backups
	next.backups = nil

	if next.isCommitted {
		next.isCommitted = false

		if len(backups) == 0 {
			_ = g.root.Remove(next.name)

			return nil
		}

		// This replaces the new file, so that the name is never free.
		last := len(backups) - 1
		if g.root.Rename(backups[last], next.name) == nil {
			backups = backups[:last]
		}
	} else if !next.isMoved {
		// The old file still has its name.
		for _, backup := range backups {
			_ = g.root.Remove(backup)
		}

		return nil
	}

	var kept []string

	for _, backup := range slices.Backward(backups) {
		if g.putBack(backup, next.name) != nil {
			kept = append(kept, g.Path(backup))
		}
	}

	if len(kept) > 0 {
		return fmt.Errorf("%w: %s", ErrKept, strings.Join(kept, ", "))
	}

	return nil
}

// putBack gives a file its old name. Another program can have taken that, and must not lose its file.
func (g *Group) putBack(backup, name string) error {
	if err := g.root.Link(backup, name); err == nil {
		_ = g.root.Remove(backup)

		return nil
	}

	// Some file systems have no links.
	if err := g.claim(name); err != nil {
		return err
	}

	return g.root.Rename(backup, name) //nolint:wrapcheck // the caller only needs to know that it failed
}

// claim takes a name with an empty file, and fails if it is taken.
func (g *Group) claim(name string) error {
	file, err := g.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, Private)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%w: %s", ErrExists, g.Path(name))
	} else if err != nil {
		return fmt.Errorf("create file: %w", err)
	}

	_ = file.Close() // it is empty

	return nil
}

func temporaryName() string { return ".cryptically-" + rand.Text() }

// Close removes every file that was not committed.
func (g *Group) Close() {
	for _, next := range g.files {
		_ = next.file.Close() // it is usually closed already
		next.release()

		if next.temporary != "" {
			_ = g.root.Remove(next.temporary)
		}
	}

	g.files = nil
	_ = g.root.Close()
}

// Write replaces one private file, and creates its directory if needed.
func Write(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create directory: %w", err)
	}

	return Create(path, data, Private, true)
}

// Create makes one file with this content.
func Create(path string, data []byte, mode fs.FileMode, overwrite bool) error {
	group, err := Open(filepath.Dir(path), overwrite)
	if err != nil {
		return err
	}

	defer group.Close()

	file, err := group.Create(filepath.Base(path), mode)
	if err != nil {
		return err
	}

	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}

	if err := file.Close(); err != nil {
		return err
	}

	return group.Commit()
}
