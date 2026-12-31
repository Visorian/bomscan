package build

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/kernel"
	"golang.org/x/sys/unix"
)

// inheritedFD is a descriptor of the workspace that the engine's caller left open.
const inheritedFD = 100

// TestMain lets the test binary be the worker, the RUN child and the command that
// RUN starts, which all need a process of their own.
func TestMain(m *testing.M) {
	if len(os.Args) < 2 {
		os.Exit(m.Run())
	}
	var err error
	switch os.Args[1] {
	case "__mapped":
		if err = kernel.InitMapped(); err != nil {
			break
		}
		if len(os.Args) > 3 {
			err = runCopyReuse(os.Args[2], kernel.Layers(os.Args[3]))
		} else {
			err = runProbe(os.Args[2])
		}
	case "__worker":
		err = kernel.InitWorker()
	case "__run":
		err = kernel.ExecRun()
	case "__probe":
		err = probe(os.Args[2])
	default:
		os.Exit(m.Run())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func runProbe(workspace string) error {
	ctx := context.Background()
	root, err := mountLayers(ctx, kernel.LayersCopy, workspace, []string{filepath.Join(workspace, "lower")}, filepath.Join(workspace, "upper"))
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return errors.Join(err, unmount(root))
	}
	spec := kernel.RunSpec{
		Root:       root,
		WorkingDir: fmt.Sprintf("/proc/self/fd/%d", inheritedFD),
		Args:       []string{"/probe", "__probe", workspace},
		Mounts: []kernel.Mount{
			{Source: self, Target: "/probe", ReadOnly: true},
			{Source: filepath.Join(workspace, "input"), Target: "/input", ReadOnly: true},
		},
		SingleID: true,
		Network:  kernel.NetworkNone,
		Layers:   kernel.LayersCopy,
	}
	if err := kernel.Run(ctx, spec, io.Discard); err == nil {
		return errors.Join(errors.New("RUN starts in a directory of the engine's caller"), unmount(root))
	}
	spec.WorkingDir = "/"
	return errors.Join(kernel.Run(ctx, spec, os.Stderr), unmount(root))
}

// probe reports each protection of RUN that is missing where it runs.
func probe(workspace string) error {
	var missing []error
	expect := func(ok bool, format string, args ...any) {
		if !ok {
			missing = append(missing, fmt.Errorf(format, args...))
		}
	}
	expect(os.Getpid() == 1, "runs as PID %d", os.Getpid())
	_, err := os.Lstat(workspace)
	expect(errors.Is(err, os.ErrNotExist), "sees the worker's files: %v", err)
	_, err = unix.FcntlInt(inheritedFD, unix.F_GETFD, 0)
	expect(errors.Is(err, unix.EBADF), "inherits a descriptor of the engine's caller: %v", err)
	for _, name := range []string{"/input/file", "/probe", "/etc/resolv.conf"} {
		var stat unix.Statfs_t
		err := unix.Statfs(name, &stat)
		expect(err == nil && stat.Flags&unix.MS_RDONLY != 0, "%s has mount flags %#x, %v", name, stat.Flags, err)
	}
	err = os.WriteFile("/input/file", nil, 0o644)
	expect(errors.Is(err, unix.EROFS), "writes to an input: %v", err)
	var stat unix.Statfs_t
	err = unix.Statfs("/", &stat)
	expect(err == nil && stat.Flags&unix.MS_NOSUID != 0 && stat.Flags&unix.MS_NODEV != 0, "root mount flags %#x, %v", stat.Flags, err)
	err = unix.Mount("", "/input", "", unix.MS_REMOUNT|unix.MS_BIND, "")
	expect(errors.Is(err, unix.EPERM), "remounts an input: %v", err)
	err = unix.Chroot("/input")
	expect(errors.Is(err, unix.EPERM), "changes the root: %v", err)
	set, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	expect(set == 1, "can gain privileges: %v", err)
	interfaces, err := net.Interfaces()
	expect(err == nil && len(interfaces) == 1 && interfaces[0].Flags&(net.FlagLoopback|net.FlagUp) == net.FlagLoopback|net.FlagUp, "interfaces %v, %v", interfaces, err)
	missing = append(missing, os.WriteFile("/below", []byte("changed"), 0o644), os.WriteFile("/created", nil, 0o644))
	return errors.Join(missing...)
}

func TestCopiedLayersKeepRunIsolated(t *testing.T) {
	if os.Getenv("BOMSCAN_E2E_SYFT") == "" {
		t.Skip("enable native executor checks with BOMSCAN_E2E_SYFT")
	}
	workspace := t.TempDir()
	for _, name := range []string{"lower", "upper", "input"} {
		if err := os.Mkdir(filepath.Join(workspace, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"lower/below", "input/file"} {
		if err := os.WriteFile(filepath.Join(workspace, name), []byte("original"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	directory, err := os.Open(workspace)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	if err := unix.Dup3(int(directory.Fd()), inheritedFD, 0); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(inheritedFD)
	var logs bytes.Buffer
	if err := kernel.Enter(t.Context(), kernel.MapSingle, []string{workspace}, nil, io.Discard, &logs); err != nil {
		t.Fatalf("%v\n%s", err, &logs)
	}
	for name, want := range map[string]string{"lower/below": "original", "upper/below": "changed", "upper/created": ""} {
		if data, err := os.ReadFile(filepath.Join(workspace, name)); err != nil || string(data) != want {
			t.Errorf("%s: %q, %v; want %q", name, data, err, want)
		}
	}
	if _, err := os.Lstat(filepath.Join(workspace, "lower/created")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("RUN wrote to the layer below: %v", err)
	}
}
