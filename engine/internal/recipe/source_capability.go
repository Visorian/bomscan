package recipe

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
)

// Linux UAPI capability numbers, in order from linux/capability.h. The Wasm
// build can't import Linux-only syscall constants.
var capabilityNames = []string{
	"chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid",
	"setpcap", "linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw",
	"ipc_lock", "ipc_owner", "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct",
	"sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time", "sys_tty_config", "mknod",
	"lease", "audit_write", "audit_control", "setfcap", "mac_override", "mac_admin", "syslog",
	"wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore",
}

// FileCapability returns the security.capability bytes visible inside the
// native build's user namespace. No privilege is applied to a real file.
func (rt *SourceRuntime) FileCapability() (string, error) {
	name, flags, ok := strings.Cut(rt.Capability, "=")
	n := slices.Index(capabilityNames, strings.TrimPrefix(name, "cap_"))
	if !ok || n < 0 || !capability.MatchString(rt.Capability) || !strings.ContainsAny(flags, "pi") {
		return "", fmt.Errorf("unsupported file capability %q", rt.Capability)
	}
	// vfs_cap_data revision 2 has a flags word and two pairs of
	// little-endian permitted and inheritable masks.
	var data [20]byte
	const revision = 0x02000000
	magic := uint32(revision)
	if strings.Contains(flags, "e") {
		magic |= 1
	}
	binary.LittleEndian.PutUint32(data[:], magic)
	offset := 4 + 8*(n/32)
	bit := uint32(1) << (n % 32)
	if strings.Contains(flags, "p") {
		binary.LittleEndian.PutUint32(data[offset:], bit)
	}
	if strings.Contains(flags, "i") {
		binary.LittleEndian.PutUint32(data[offset+4:], bit)
	}
	return string(data[:]), nil
}
