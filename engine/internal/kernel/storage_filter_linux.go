package kernel

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/unix"
)

// refusedCloneFlags create a namespace or a process that whoever accounts for storage can't follow.
// CLONE_NEWTIME shares its bit with the exit signal of clone and therefore only works with unshare
// and clone3, which are refused.
const refusedCloneFlags = unix.CLONE_UNTRACED | unix.CLONE_NEWNS | unix.CLONE_NEWCGROUP | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC |
	unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNET

// installStorageFilter keeps a RUN from getting storage that does not count toward the build's
// filesystem: other mounts, which a user namespace would allow, and files or messages that live
// only in the kernel. It also refuses asynchronous calls, which report a full filesystem later than
// the call that caused it. Unlike the sync filter it is mandatory.
func installStorageFilter() error {
	arch, ok := nativeAuditArch()
	if !ok {
		return errors.New("unsupported architecture")
	}
	load := func(offset uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offset}
	}
	jump := func(op uint16, value uint32, yes, no uint8) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_K | op, K: value, Jt: yes, Jf: no}
	}
	refuse := func(errno unix.Errno) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(errno)}
	}
	filter := []unix.SockFilter{
		// Another architecture, or x32, has other numbers, so it gets no calls at all.
		load(4),
		jump(unix.BPF_JEQ, arch, 1, 0),
		refuse(unix.ENOSYS),
		load(0),
		jump(unix.BPF_JGE, 0x40000000, 0, 1),
		refuse(unix.ENOSYS),
	}
	for _, group := range []struct {
		errno unix.Errno
		calls []uint32
	}{
		// ENOSYS makes callers use what older kernels have, such as clone instead of clone3.
		{unix.ENOSYS, []uint32{
			unix.SYS_CLONE3, unix.SYS_IO_SETUP, unix.SYS_IO_SUBMIT,
			unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
			unix.SYS_MEMFD_CREATE, unix.SYS_MEMFD_SECRET, unix.SYS_SHMGET, unix.SYS_MSGGET, unix.SYS_MQ_OPEN,
		}},
		{unix.EPERM, []uint32{
			unix.SYS_UNSHARE, unix.SYS_SETNS, unix.SYS_PIVOT_ROOT, unix.SYS_MOUNT, unix.SYS_UMOUNT2,
			unix.SYS_FSOPEN, unix.SYS_FSCONFIG, unix.SYS_FSMOUNT, unix.SYS_FSPICK, unix.SYS_OPEN_TREE,
			unix.SYS_MOVE_MOUNT, unix.SYS_MOUNT_SETATTR,
			unix.SYS_BPF, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY, unix.SYS_KEYCTL,
		}},
	} {
		for _, call := range group.calls {
			filter = append(filter, jump(unix.BPF_JEQ, call, 0, 1), refuse(group.errno))
		}
	}
	filter = append(filter,
		jump(unix.BPF_JEQ, unix.SYS_CLONE, 0, 3),
		load(16), // The lower half of the flags.
		jump(unix.BPF_JSET, refusedCloneFlags, 0, 1),
		refuse(unix.EPERM),
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	)
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	return unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&program)), 0, 0)
}
