package rootfs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestMergeKeepsTheTreeAndLeavesTheSourceAlone(t *testing.T) {
	source, destination, outside := t.TempDir(), t.TempDir(), t.TempDir()
	stamp := time.Unix(1700000000, 0)
	at := func(name string) string { return filepath.Join(source, name) }
	err := errors.Join(
		os.Mkdir(at("dir"), 0o755),
		os.WriteFile(at("dir/file"), []byte("new"), 0o644),
		os.Link(at("dir/file"), at("link")),
		os.Symlink("/etc/passwd", at("absolute")),
		os.WriteFile(at("plain"), []byte("plain"), 0o644),
		os.Mkdir(at("shared"), 0o755),
		unix.Mkfifo(at("pipe"), 0o640),
		unix.Mknod(at("socket"), unix.S_IFSOCK|0o600, 0),
		os.Chmod(at("dir/file"), 0o750|fs.ModeSetuid),
		os.Chtimes(at("dir/file"), stamp, stamp),
		os.Chmod(at("dir"), 0o711),
		os.Chtimes(at("dir"), stamp, stamp),
		// The destination has other types at the same names, and files to keep.
		os.Symlink(outside, filepath.Join(destination, "dir")),
		os.Symlink(filepath.Join(outside, "target"), filepath.Join(destination, "plain")),
		os.Mkdir(filepath.Join(destination, "link"), 0o755),
		os.Mkdir(filepath.Join(destination, "shared"), 0o700),
		os.WriteFile(filepath.Join(destination, "shared/kept"), []byte("kept"), 0o600),
	)
	if err != nil {
		t.Fatal(err)
	}
	attributes := unix.Setxattr(at("dir/file"), "user.note", []byte("value"), 0) == nil
	if err := Merge(t.Context(), source, destination); err != nil {
		t.Fatal(err)
	}
	inode := func(name string) uint64 {
		t.Helper()
		info, err := os.Lstat(name)
		if err != nil {
			t.Fatal(err)
		}
		return info.Sys().(*syscall.Stat_t).Ino
	}
	for name, mode := range map[string]fs.FileMode{
		"dir": fs.ModeDir | 0o711, "dir/file": fs.ModeSetuid | 0o750, "link": fs.ModeSetuid | 0o750, "plain": 0o644,
		"pipe": fs.ModeNamedPipe | 0o640, "socket": fs.ModeSocket | 0o600, "shared": fs.ModeDir | 0o755, "shared/kept": 0o600,
	} {
		info, err := os.Lstat(filepath.Join(destination, name))
		if err != nil || info.Mode() != mode {
			t.Errorf("%s: %v, %v; want %s", name, info, err, mode)
		} else if (name == "dir" || name == "dir/file") && !info.ModTime().Equal(stamp) {
			t.Errorf("%s was modified at %s", name, info.ModTime())
		}
	}
	if target, err := os.Readlink(filepath.Join(destination, "absolute")); err != nil || target != "/etc/passwd" {
		t.Errorf("absolute symlink: %q, %v", target, err)
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Errorf("wrote through a symlink: %v, %v", entries, err)
	}
	copied := inode(filepath.Join(destination, "dir/file"))
	if copied != inode(filepath.Join(destination, "link")) || copied == inode(at("dir/file")) {
		t.Error("hard links must join the copies, not the source")
	}
	if attributes {
		value := make([]byte, 16)
		if n, err := unix.Getxattr(filepath.Join(destination, "dir/file"), "user.note", value); err != nil || string(value[:n]) != "value" {
			t.Errorf("attribute: %q, %v", value[:max(n, 0)], err)
		}
	}
}

func TestOpenWithoutSymlinksMatchesOpenat2(t *testing.T) {
	directory := t.TempDir()
	if err := errors.Join(
		os.MkdirAll(filepath.Join(directory, "a/b"), 0o755),
		os.WriteFile(filepath.Join(directory, "a/b/file"), nil, 0o644),
		os.Symlink("a", filepath.Join(directory, "parent")),
		os.Symlink("a/b/file", filepath.Join(directory, "final")),
	); err != nil {
		t.Fatal(err)
	}
	root, err := os.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, name := range []string{"a/b/file", "parent/b/file", "final", "../" + filepath.Base(directory) + "/a/b/file", "/etc/passwd", "a/missing", "a/b/file/below"} {
		reference, want := unix.Openat2(int(root.Fd()), name, &unix.OpenHow{Flags: unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS})
		if errors.Is(want, unix.ENOSYS) {
			t.Skip("no openat2 to compare with")
		}
		if want == nil {
			unix.Close(reference)
		}
		fd, err := openWithoutSymlinks(root, name, unix.O_RDONLY, 0)
		if err == nil {
			unix.Close(fd)
		}
		// Both refuse a symlink, but a parent gives ENOTDIR here and ELOOP there.
		if (err == nil) != (want == nil) || errors.Is(err, unix.ENOENT) != errors.Is(want, unix.ENOENT) {
			t.Errorf("%s: %v, openat2 gives %v", name, err, want)
		}
	}
}
