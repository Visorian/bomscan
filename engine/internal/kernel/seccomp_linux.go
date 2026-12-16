package kernel

import (
	"errors"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

func nativeAuditArch() (uint32, bool) {
	switch runtime.GOARCH {
	case "amd64":
		return unix.AUDIT_ARCH_X86_64, true
	case "arm64":
		return unix.AUDIT_ARCH_AARCH64, true
	default:
		return 0, false
	}
}

// installNoopSyncFilter installs a minimal seccomp-BPF filter on the calling
// OS thread (requires PR_SET_NO_NEW_PRIVS already set) that short-circuits
// durability sync syscalls (fsync, fdatasync, sync, syncfs, sync_file_range)
// to return 0 immediately. Build snapshots are disposable until published, so
// suppressing dpkg/sqlite/pnpm sync storms inside RUN saves substantial disk
// latency with zero observable behavioral change.
func installNoopSyncFilter() error {
	arch, ok := nativeAuditArch()
	if !ok {
		return nil
	}
	filter := [...]unix.SockFilter{
		// [0] Load seccomp_data.arch (offset 4)
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 4},
		// [1] If native arch, jump to [3]; else fall through to [2] (ALLOW)
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, Jf: 0, K: arch},
		// [2] Non-native arch: allow unmodified
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
		// [3] Load seccomp_data.nr (offset 0)
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		// [4..8] Match durability sync syscalls -> jump to [10]
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 5, Jf: 0, K: unix.SYS_FSYNC},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 4, Jf: 0, K: unix.SYS_FDATASYNC},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 3, Jf: 0, K: unix.SYS_SYNC},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 2, Jf: 0, K: unix.SYS_SYNCFS},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, Jf: 0, K: unix.SYS_SYNC_FILE_RANGE},
		// [9] Default: allow
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
		// [10] Short-circuit sync syscalls with return value 0
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | 0},
	}
	prog := unix.SockFprog{
		Len:    uint16(len(filter)),
		Filter: &filter[0],
	}
	err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&prog)), 0, 0)
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
		return nil
	}
	return err
}
