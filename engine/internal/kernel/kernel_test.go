package kernel

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestUserIDsUsesImagePrimaryGroup(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "etc"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("fixture:x:10001:10002::/home/fixture:/bin/sh\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/group"), []byte("fixture-group:x:10003:\n"), 0644); err != nil {
		t.Fatal(err)
	}
	for user, group := range map[string]int{
		"10001": 10002, "fixture": 10002, "fixture:fixture-group": 10003, "10001:10003": 10003,
	} {
		uid, gid, err := UserIDs(root, user)
		if err != nil || uid != 10001 || gid != group {
			t.Fatalf("image USER %s = %d:%d, %v; want 10001:%d", user, uid, gid, err, group)
		}
	}
	for _, user := range []string{"missing", "fixture:missing"} {
		if _, _, err := UserIDs(root, user); err == nil {
			t.Fatalf("resolved missing image identity: %s", user)
		}
	}
}

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "__worker":
			if err := InitWorker(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		case "__engine":
			// Stands in for the outer engine process that the test kills.
			if err := Enter(context.Background(), IDMap(os.Args[2]), os.Args[3:], nil, os.Stdout, os.Stderr); err != nil {
				os.Exit(1)
			}
			os.Exit(0)
		case "__sleep":
			time.Sleep(time.Hour)
			os.Exit(0)
		case "__mapped":
			if err := InitMapped(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			if len(os.Args) > 2 && os.Args[2] == "sleep" {
				// A child without its own parent-death signal, like a RUN that changed users.
				child := exec.Command(os.Args[0], "__sleep")
				if err := child.Start(); err != nil {
					os.Exit(1)
				}
				fmt.Println("ready")
				time.Sleep(time.Hour)
				os.Exit(0)
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			// The real RUN subprocess exits before consuming its spec. The producer
			// must observe the closed pipe even when the JSON exceeds pipe capacity.
			if err := Run(ctx, RunSpec{Env: []string{"PAD=" + strings.Repeat("x", 1<<20)}}, io.Discard); err == nil {
				os.Exit(1)
			}
			os.Exit(0)
		case "__run":
			os.Exit(7)
		case "__seccomp_check":
			runtime.LockOSThread()
			if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
				fmt.Fprintf(os.Stderr, "no_new_privs: %v\n", err)
				os.Exit(2)
			}
			if err := installNoopSyncFilter(); err != nil {
				fmt.Fprintf(os.Stderr, "seccomp: %v\n", err)
				os.Exit(3)
			}
			if err := unix.Fsync(-1); err != nil {
				fmt.Fprintf(os.Stderr, "fsync(-1) = %v, want nil\n", err)
				os.Exit(4)
			}
			if err := unix.Fdatasync(-1); err != nil {
				fmt.Fprintf(os.Stderr, "fdatasync(-1) = %v, want nil\n", err)
				os.Exit(5)
			}
			if err := unix.Syncfs(-1); err != nil {
				fmt.Fprintf(os.Stderr, "syncfs(-1) = %v, want nil\n", err)
				os.Exit(6)
			}
			if err := unix.Close(-1); err != unix.EBADF {
				fmt.Fprintf(os.Stderr, "close(-1) = %v, want EBADF\n", err)
				os.Exit(7)
			}
			os.Exit(0)
		case "__storage_filter_check":
			if err := checkStorageFilter(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func checkStorageFilter() error {
	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	if err := installStorageFilter(); err != nil {
		return err
	}
	// Each call has invalid arguments, so it fails with another error if the filter lets it through.
	const invalid = ^uintptr(0)
	var failed []error
	for name, call := range map[string]struct {
		number uintptr
		want   unix.Errno
	}{
		"clone3": {unix.SYS_CLONE3, unix.ENOSYS}, "io_setup": {unix.SYS_IO_SETUP, unix.ENOSYS}, "io_submit": {unix.SYS_IO_SUBMIT, unix.ENOSYS},
		"io_uring_setup": {unix.SYS_IO_URING_SETUP, unix.ENOSYS}, "io_uring_enter": {unix.SYS_IO_URING_ENTER, unix.ENOSYS},
		"io_uring_register": {unix.SYS_IO_URING_REGISTER, unix.ENOSYS}, "memfd_create": {unix.SYS_MEMFD_CREATE, unix.ENOSYS},
		"memfd_secret": {unix.SYS_MEMFD_SECRET, unix.ENOSYS}, "shmget": {unix.SYS_SHMGET, unix.ENOSYS}, "msgget": {unix.SYS_MSGGET, unix.ENOSYS},
		"mq_open": {unix.SYS_MQ_OPEN, unix.ENOSYS}, "x32 call": {0x40000000 + unix.SYS_CLOSE, unix.ENOSYS},
		"unshare": {unix.SYS_UNSHARE, unix.EPERM}, "setns": {unix.SYS_SETNS, unix.EPERM}, "pivot_root": {unix.SYS_PIVOT_ROOT, unix.EPERM},
		"mount": {unix.SYS_MOUNT, unix.EPERM}, "umount2": {unix.SYS_UMOUNT2, unix.EPERM}, "fsopen": {unix.SYS_FSOPEN, unix.EPERM},
		"fsconfig": {unix.SYS_FSCONFIG, unix.EPERM}, "fsmount": {unix.SYS_FSMOUNT, unix.EPERM}, "fspick": {unix.SYS_FSPICK, unix.EPERM},
		"open_tree": {unix.SYS_OPEN_TREE, unix.EPERM}, "move_mount": {unix.SYS_MOVE_MOUNT, unix.EPERM},
		"mount_setattr": {unix.SYS_MOUNT_SETATTR, unix.EPERM}, "bpf": {unix.SYS_BPF, unix.EPERM}, "add_key": {unix.SYS_ADD_KEY, unix.EPERM},
		"request_key": {unix.SYS_REQUEST_KEY, unix.EPERM}, "keyctl": {unix.SYS_KEYCTL, unix.EPERM}, "close": {unix.SYS_CLOSE, unix.EBADF},
	} {
		if _, _, errno := unix.Syscall6(call.number, invalid, invalid, invalid, invalid, invalid, invalid); errno != call.want {
			failed = append(failed, fmt.Errorf("%s = %v, want %v", name, errno, call.want))
		}
	}
	for _, flags := range []uintptr{0, unix.CLONE_UNTRACED, unix.CLONE_NEWUSER, unix.CLONE_NEWUSER | unix.CLONE_NEWNS} {
		child := exec.Command(os.Args[0], "-test.run=^$")
		child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: flags}
		if err := child.Run(); flags == 0 && err != nil || flags != 0 && !errors.Is(err, unix.EPERM) {
			failed = append(failed, fmt.Errorf("child with clone flags %#x: %v", flags, err))
		}
	}
	return errors.Join(failed...)
}

func TestStorageFilter(t *testing.T) {
	if _, ok := nativeAuditArch(); !ok {
		t.Skip("unsupported architecture")
	}
	if out, err := exec.Command(os.Args[0], "__storage_filter_check").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestNoopSyncSeccompFilter(t *testing.T) {
	if _, ok := nativeAuditArch(); !ok {
		t.Skip("unsupported architecture")
	}
	cmd := exec.Command(os.Args[0], "__seccomp_check")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("seccomp check failed: %v\n%s", err, out)
	}
}

func TestExitedRunReleasesLargeSpecWriter(t *testing.T) {
	if os.Getenv("BOMSCAN_E2E_SYFT") == "" {
		t.Skip("enable native executor checks with BOMSCAN_E2E_SYFT")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var logs bytes.Buffer
	start := time.Now()
	if err := Enter(ctx, MapHelpers, []string{"pipe-exit"}, nil, io.Discard, &logs); err != nil {
		t.Fatalf("worker did not release the spec writer: %v\n%s", err, &logs)
	}
	if time.Since(start) >= 4*time.Second {
		t.Fatal("exited child left the spec producer blocked")
	}
}

func TestKilledEngineTerminatesWorker(t *testing.T) {
	if os.Getenv("BOMSCAN_E2E_SYFT") == "" {
		t.Skip("enable native executor checks with BOMSCAN_E2E_SYFT")
	}
	for _, idMap := range []IDMap{MapHelpers, MapSingle} {
		t.Run(string(idMap), func(t *testing.T) { killEngine(t, idMap) })
	}
}

// The worker has no parent-death signal until InitMapped arms it. An engine that
// dies earlier has closed the barrier.
func TestWorkerStopsWithoutItsEngine(t *testing.T) {
	for entry, want := range map[string]string{
		"__worker": "wait for UID mapping: unexpected EOF",
		"__mapped": "engine process exited before the builder started",
	} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], entry, "sleep")
		cmd.ExtraFiles = []*os.File{r}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		output, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(output), want) {
			t.Errorf("%s: %v, want %q in:\n%s", entry, err, want, output)
		}
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	}
}

func killEngine(t *testing.T, idMap IDMap) {
	engine := exec.Command(os.Args[0], "__engine", string(idMap), "sleep")
	stdout, err := engine.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	engine.Stderr = os.Stderr
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	ready := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(stdout).ReadString('\n')
		if err == nil && line != "ready\n" {
			err = fmt.Errorf("worker printed %q", line)
		}
		ready <- err
	}()
	select {
	case err := <-ready:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("worker did not start")
	}
	worker := childrenOf(t, engine.Process.Pid)
	if len(worker) != 1 {
		t.Fatalf("engine children = %v", worker)
	}
	descendants := append(worker, childrenOf(t, worker[0])...)
	if len(descendants) != 2 {
		t.Fatalf("worker children = %v", descendants[1:])
	}
	if err := engine.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = engine.Wait()
	deadline := time.Now().Add(10 * time.Second)
	for _, pid := range descendants {
		for alive(pid) {
			if time.Now().After(deadline) {
				_ = syscall.Kill(worker[0], syscall.SIGKILL)
				t.Fatalf("process %d outlived the killed engine", pid)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

func childrenOf(t *testing.T, parent int) []int {
	t.Helper()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	var children []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "stat"))
		if err != nil {
			continue
		}
		// The command name may contain spaces; fields after its closing parenthesis are fixed.
		fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
		if len(fields) > 1 && fields[1] == strconv.Itoa(parent) {
			children = append(children, pid)
		}
	}
	return children
}

// alive treats a zombie as gone: its parent, not the kernel, still has to reap it.
func alive(pid int) bool {
	stat, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return false
	}
	fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
	return len(fields) > 0 && fields[0] != "Z"
}
