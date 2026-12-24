package rootfs

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

// Merge copies the tree at source over the one at destination, as an overlay
// would show source above it. It never follows a symlink in either tree and
// shares no inode with source, so changing the result leaves source as it is.
// Nothing else may write to the trees meanwhile.
func Merge(ctx context.Context, source, destination string) error {
	from, err := Open(source)
	if err != nil {
		return err
	}
	defer from.Close()
	to, err := Open(destination)
	if err != nil {
		return err
	}
	defer to.Close()

	type directory struct {
		name  string
		info  fs.FileInfo
		attrs map[string]string
	}
	var directories []directory
	var hardlinks []hardlinkJob
	links := make(map[fileIdentity]string)
	buf := make([]byte, 4096)
	err = copyRegularFiles(ctx, from, to, min(runtime.NumCPU(), 8), func(submit submitCopy) error {
		return filepath.WalkDir(source, func(full string, item fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			name, err := filepath.Rel(source, full)
			if err != nil {
				return err
			}
			info, err := item.Info()
			if err != nil {
				return err
			}
			if err := removeExisting(to, name, info.IsDir()); err != nil {
				return err
			}
			if previous, ok := firstLink(links, info, name); ok && !info.IsDir() {
				hardlinks = append(hardlinks, hardlinkJob{source: previous, dest: name})
				return nil
			}
			var attrs map[string]string
			if info.IsDir() || info.Mode().IsRegular() {
				if attrs, _, err = xattrs(full, &buf); err != nil {
					return fmt.Errorf("read attributes of %q: %w", name, err)
				}
				// The label is the worker's policy, not part of the image.
				delete(attrs, "security.selinux")
			}
			switch info.Mode().Type() {
			case fs.ModeDir:
				if err := to.Root.Mkdir(name, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
					return err
				}
				directories = append(directories, directory{name, info, attrs})
				return nil
			case 0:
				return submit(regCopyJob{from: name, name: name, info: info, xattrs: attrs, opts: CopyOptions{UID: -1, GID: -1}})
			case fs.ModeSymlink:
				target, err := from.Root.Readlink(name)
				if err != nil {
					return err
				}
				if err := to.Root.Symlink(target, name); err != nil {
					return err
				}
				uid, gid := ownership(info)
				return to.Root.Lchown(name, uid, gid)
			case fs.ModeNamedPipe, fs.ModeSocket:
				if err := makeNode(to, name, info); err != nil {
					return fmt.Errorf("copy %q: %w", name, err)
				}
				return copyMetadata(to, name, info, CopyOptions{UID: -1, GID: -1})
			default:
				return fmt.Errorf("copy %q: unsupported file mode %s", name, info.Mode())
			}
		})
	})
	if err != nil {
		return err
	}
	for _, link := range hardlinks {
		if err := to.Root.Link(link.source, link.dest); err != nil {
			return err
		}
	}
	// Children first, since a parent can lose the permission to reach them.
	for i := len(directories) - 1; i >= 0; i-- {
		d := directories[i]
		out, err := to.Root.Open(d.name)
		if err != nil {
			return err
		}
		uid, gid := ownership(d.info)
		err = applyFDMetadata(out, uid, gid, d.info.Mode(), d.info.ModTime(), d.attrs)
		if err := errors.Join(err, out.Close()); err != nil {
			return fmt.Errorf("copy metadata of %q: %w", d.name, err)
		}
	}
	return nil
}

// makeNode creates an empty named pipe or socket like the one info describes.
func makeNode(to *FS, name string, info fs.FileInfo) error {
	parent, err := to.Root.Open(filepath.Dir(name))
	if err != nil {
		return err
	}
	kind := uint32(unix.S_IFIFO)
	if info.Mode()&fs.ModeSocket != 0 {
		kind = unix.S_IFSOCK
	}
	return errors.Join(unix.Mknodat(int(parent.Fd()), filepath.Base(name), kind|0o600, 0), parent.Close())
}

// openWithoutSymlinks is openCopyFile for kernels without openat2. It opens one
// component at a time and refuses a symlink in any of them.
func openWithoutSymlinks(root *os.File, name string, flags, mode uint64) (int, error) {
	parts := strings.Split(name, "/")
	parent := int(root.Fd())
	defer func() {
		if parent != int(root.Fd()) {
			unix.Close(parent)
		}
	}()
	for i, part := range parts {
		if part == "" || part == ".." {
			return -1, unix.EXDEV
		}
		if i == len(parts)-1 {
			break
		}
		next, err := unix.Openat(parent, part, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return -1, err
		}
		if parent != int(root.Fd()) {
			unix.Close(parent)
		}
		parent = next
	}
	return unix.Openat(parent, parts[len(parts)-1], int(flags)|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(mode))
}
