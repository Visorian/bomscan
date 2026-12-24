package kernel

import (
	"bufio"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"syscall"

	"github.com/Visorian/bomscan/engine/internal/errcode"
	"golang.org/x/sys/unix"
)

// IDMap selects how the worker's user namespace gets its user and group IDs.
type IDMap string

const (
	// MapHelpers maps the caller's subordinate IDs with newuidmap and newgidmap.
	MapHelpers IDMap = "helpers"
	// MapDirect maps every ID of the caller's own namespace and needs its capabilities.
	MapDirect IDMap = "direct"
	// MapSingle maps only the caller to root and needs no privileges.
	MapSingle IDMap = "single"
)

// Network selects what a RUN command can reach.
type Network string

const (
	// NetworkHost shares the engine's network namespace.
	NetworkHost Network = "host"
	// NetworkNone gives each RUN its own namespace with only a loopback interface.
	NetworkNone Network = "none"
)

// Layers selects how a build puts the changes of each instruction above the ones before.
type Layers string

const (
	// LayersOverlay mounts them with overlayfs through the mount API of Linux 5.2 and newer.
	LayersOverlay Layers = "overlay"
	// LayersCopy gives each instruction its own full copy of the filesystem. It needs only
	// mount(2), so it also works where a sandbox such as gVisor lacks the newer calls.
	LayersCopy Layers = "copy"
)

func unavailable(format string, args ...any) error {
	return &errcode.Error{Code: errcode.WorkerUnavailable, Err: fmt.Errorf(format, args...)}
}

// idMaps returns the maps the engine writes itself for MapDirect and MapSingle.
// The kernel reports every refused map as EPERM, so check each requirement first.
func idMaps(mode IDMap) (uids, gids []syscall.SysProcIDMap, err error) {
	uid, gid := os.Geteuid(), os.Getegid()
	var needed []int
	if mode == MapSingle {
		uids = []syscall.SysProcIDMap{{HostID: uid, Size: 1}}
		gids = []syscall.SysProcIDMap{{HostID: gid, Size: 1}}
	} else {
		if uids, err = directMap("/proc/self/uid_map", uid); err != nil {
			return nil, nil, err
		}
		if gids, err = directMap("/proc/self/gid_map", gid); err != nil {
			return nil, nil, err
		}
		setgroups, err := os.ReadFile("/proc/self/setgroups")
		if err != nil {
			return nil, nil, err
		}
		if strings.TrimSpace(string(setgroups)) == "deny" {
			return nil, nil, errors.New("the current user namespace denies setgroups")
		}
		needed = append(needed, unix.CAP_SETUID, unix.CAP_SETGID)
	}
	if slices.ContainsFunc(uids, func(m syscall.SysProcIDMap) bool { return m.HostID == 0 }) {
		// Linux 5.12 and newer: file capabilities set by a mapped root would
		// otherwise be valid for the parent's root too.
		needed = append(needed, unix.CAP_SETFCAP)
	}
	missing, err := missingCapabilities(needed)
	if err != nil {
		return nil, nil, err
	}
	if len(missing) == 0 {
		return uids, gids, nil
	}
	if mode == MapSingle {
		return nil, nil, errors.New("mapping UID 0 needs CAP_SETFCAP, or start the engine as another user")
	}
	return nil, nil, fmt.Errorf("missing %s", strings.Join(missing, ", "))
}

func missingCapabilities(needed []int) ([]string, error) {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&header, &data[0]); err != nil {
		return nil, fmt.Errorf("read capabilities: %w", err)
	}
	names := map[int]string{
		unix.CAP_SETUID: "CAP_SETUID", unix.CAP_SETGID: "CAP_SETGID", unix.CAP_SETFCAP: "CAP_SETFCAP",
	}
	var missing []string
	for _, capability := range needed {
		if data[capability/32].Effective&(1<<(capability%32)) == 0 {
			missing = append(missing, names[capability])
		}
	}
	return missing, nil
}

// directMap maps own to root and the other IDs in file, a map of the current
// namespace, to the IDs from 1 up. Root then owns what the caller can read,
// such as the build cache, and stays identical when the caller is root.
func directMap(file string, own int) ([]syscall.SysProcIDMap, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	maps := []syscall.SysProcIDMap{{HostID: own, Size: 1}}
	next := 1
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var first, parent, count int
		if _, err := fmt.Sscan(scanner.Text(), &first, &parent, &count); err != nil {
			return nil, fmt.Errorf("read %s: %w", file, err)
		}
		end := first + count
		for _, part := range [][2]int{{first, min(own, end)}, {max(own+1, first), end}} {
			// The kernel reserves the highest ID.
			if size := min(part[1]-part[0], math.MaxUint32-next); size > 0 {
				maps = append(maps, syscall.SysProcIDMap{ContainerID: next, HostID: part[0], Size: size})
				next += size
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(maps) == 1 {
		return nil, fmt.Errorf("the current user namespace maps only one ID in %s, but this mode needs a range", file)
	}
	return maps, nil
}

// raiseLoopback brings up the only interface of a new network namespace.
func raiseLoopback() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	loopback, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	// gVisor starts with the interface up and has no call to change it.
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, loopback); err != nil {
		return err
	}
	if loopback.Uint16()&unix.IFF_UP != 0 {
		return nil
	}
	loopback.SetUint16(unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, loopback)
}

// RestrictMount adds flags such as MS_RDONLY to the mount at target, but not to
// mounts below it. It uses mount(2) and confirms the result.
func RestrictMount(target string, flags uintptr) error {
	// statfs reports these with the values that mount takes. Dropping one that
	// another user namespace set would fail.
	const kept = unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC
	var before, after unix.Statfs_t
	if err := unix.Statfs(target, &before); err != nil {
		return err
	}
	flags |= uintptr(before.Flags) & kept
	if err := unix.Mount("", target, "", unix.MS_REMOUNT|unix.MS_BIND|flags, ""); err != nil {
		return err
	}
	if err := unix.Statfs(target, &after); err != nil {
		return err
	}
	if missing := flags &^ uintptr(after.Flags); missing != 0 {
		return fmt.Errorf("the kernel ignored mount flags %#x", missing)
	}
	return nil
}
