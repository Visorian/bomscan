package rootfs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"
	"sync/atomic"
)

// FS interprets absolute image symlinks relative to Root, never the host root.
type FS struct {
	Root *os.Root
	dir  string
	// remapped, when set, makes unpacking give every entry to root and count the changes.
	remapped *atomic.Int64
}

func Open(directory string) (*FS, error) {
	r, err := os.OpenRoot(directory)
	if err != nil {
		return nil, fmt.Errorf("open image root: %w", err)
	}
	return &FS{Root: r, dir: directory}, nil
}

func (f *FS) Close() error { return f.Root.Close() }

// Resolve returns a root-relative path and permits a missing final component.
// os.Root still confines the eventual operation if a path changes concurrently.
func (f *FS) Resolve(name string, followFinal bool) (string, error) {
	remaining := components(name)
	var resolved []string
	links := 0
	for len(remaining) > 0 {
		part := remaining[0]
		remaining = remaining[1:]
		candidate := path.Join(append(resolved, part)...)
		if len(remaining) == 0 && !followFinal {
			return candidate, nil
		}
		info, err := f.Root.Lstat(candidate)
		if errors.Is(err, fs.ErrNotExist) {
			return path.Join(append(append(resolved, part), remaining...)...), nil
		}
		if err != nil {
			return "", fmt.Errorf("resolve %q: %w", name, err)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			resolved = append(resolved, part)
			continue
		}
		links++
		if links > 40 {
			return "", fmt.Errorf("resolve %q: too many symbolic links", name)
		}
		target, err := f.Root.Readlink(candidate)
		if err != nil {
			return "", fmt.Errorf("read image symlink %q: %w", candidate, err)
		}
		if strings.HasPrefix(target, "/") {
			resolved = nil
		}
		combined := append(append(append([]string{}, resolved...), target), remaining...)
		remaining = components(path.Join(combined...))
		resolved = nil
	}
	if len(resolved) == 0 {
		return ".", nil
	}
	return path.Join(resolved...), nil
}

func (f *FS) MkdirAll(name string, mode os.FileMode) error {
	resolved, err := f.Resolve(name, true)
	if err != nil {
		return err
	}
	return f.Root.MkdirAll(resolved, mode.Perm())
}

// MkdirAllExact creates missing directories along name inside the root and sets
// exact permissions on newly created directories regardless of process umask,
// leaving any pre-existing ancestor directories untouched.
func (f *FS) MkdirAllExact(name string, mode os.FileMode) error {
	resolved, err := f.Resolve(name, true)
	if err != nil {
		return err
	}
	if resolved == "." || resolved == "" {
		return nil
	}
	perm := mode.Perm()
	parts := strings.Split(resolved, "/")
	cur := ""
	for _, part := range parts {
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		info, statErr := f.Root.Stat(cur)
		if statErr == nil {
			if !info.IsDir() {
				return fmt.Errorf("mkdir %s: not a directory", cur)
			}
			continue
		}
		if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
		if err := f.Root.Mkdir(cur, perm); err != nil {
			return err
		}
		if err := f.Root.Chmod(cur, perm); err != nil {
			return err
		}
	}
	return nil
}

func components(name string) []string {
	cleaned := strings.TrimPrefix(path.Clean("/"+name), "/")
	if cleaned == "" || cleaned == "." {
		return nil
	}
	return strings.Split(cleaned, "/")
}

func archivePath(name string) (string, error) {
	if strings.HasPrefix(name, "/") || strings.ContainsRune(name, '\x00') {
		return "", fmt.Errorf("invalid absolute archive path %q", name)
	}
	for _, part := range strings.Split(name, "/") {
		if part == ".." {
			return "", fmt.Errorf("archive path traverses its root: %q", name)
		}
	}
	return path.Clean(name), nil
}

func removeExisting(f *FS, name string, directory bool) error {
	info, err := f.Root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if directory && info.IsDir() {
		return nil
	}
	return f.Root.RemoveAll(name)
}
