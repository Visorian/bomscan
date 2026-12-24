package provenance

import (
	"errors"
	"os"
	"path"
	"syscall"

	"github.com/Visorian/bomscan/engine/internal/rootfs"
	"golang.org/x/sys/unix"
)

// statImagePath does not follow a symlink at name itself. Without openat2, only the
// mode and size are set.
func statImagePath(root *rootfs.FS, directory *os.File, name string) (unix.Stat_t, error) {
	fd, err := unix.Openat2(int(directory.Fd()), path.Clean(name), &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	})
	if errors.Is(err, unix.ENOSYS) {
		return lstatImagePath(root, name)
	}
	if err != nil {
		return unix.Stat_t{}, err
	}
	var stat unix.Stat_t
	err = unix.Fstat(fd, &stat)
	return stat, errors.Join(err, unix.Close(fd))
}

func lstatImagePath(root *rootfs.FS, name string) (unix.Stat_t, error) {
	resolved, err := root.Resolve(name, false)
	if err != nil {
		return unix.Stat_t{}, err
	}
	info, err := root.Root.Lstat(resolved)
	if err != nil {
		return unix.Stat_t{}, err
	}
	stat := info.Sys().(*syscall.Stat_t)
	return unix.Stat_t{Mode: stat.Mode, Size: stat.Size}, nil
}
