package provenance

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/rootfs"
	"golang.org/x/sys/unix"
)

func TestLookupWithoutOpenat2FindsTheSameFiles(t *testing.T) {
	directory := t.TempDir()
	if err := errors.Join(
		os.MkdirAll(filepath.Join(directory, "usr/lib"), 0o755),
		os.WriteFile(filepath.Join(directory, "usr/lib/tool"), []byte("tool"), 0o755),
		os.Symlink("/usr/lib", filepath.Join(directory, "lib")),
		os.Symlink("../../../../usr", filepath.Join(directory, "up")),
		os.Symlink("/usr/lib/tool", filepath.Join(directory, "usr/tool")),
	); err != nil {
		t.Fatal(err)
	}
	root, err := rootfs.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	handle, err := os.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Close()
	if _, err := unix.Openat2(int(handle.Fd()), ".", &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_IN_ROOT}); errors.Is(err, unix.ENOSYS) {
		t.Skip("no openat2 to compare with")
	}
	for _, name := range []string{"usr/lib/tool", "lib/tool", "up/lib/tool", "usr/tool", "lib/missing", "missing/tool", "usr/lib/tool/below"} {
		want, wantErr := statImagePath(root, handle, name)
		got, err := lstatImagePath(root, name)
		if (err == nil) != (wantErr == nil) || errors.Is(err, fs.ErrNotExist) != errors.Is(wantErr, fs.ErrNotExist) || got.Mode != want.Mode || got.Size != want.Size {
			t.Errorf("%s: mode %o, size %d, %v; openat2 gives %o, %d, %v", name, got.Mode, got.Size, err, want.Mode, want.Size, wantErr)
		}
	}
}
