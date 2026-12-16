package provenance

import (
	"errors"
	"os"
	"path"

	"golang.org/x/sys/unix"
)

func statImagePath(directory *os.File, name string) (unix.Stat_t, error) {
	fd, err := unix.Openat2(int(directory.Fd()), path.Clean(name), &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return unix.Stat_t{}, err
	}
	var stat unix.Stat_t
	err = unix.Fstat(fd, &stat)
	return stat, errors.Join(err, unix.Close(fd))
}
