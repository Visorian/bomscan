package kernel

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Visorian/bomscan/engine/internal/rootfs"
	"golang.org/x/sys/unix"
)

// ParentEnv names the PID of the process that started the engine, such as the bomscan server.
const ParentEnv = "BOMSCAN_ENGINE_PARENT"

// ForkLock protects writable descriptors on mounts about to become read-only.
// Evidence writers hold a read lock from open through close. syscall.ForkLock
// misses the pidfd probe that Go runs before the first fork/exec.
var ForkLock sync.RWMutex

// Start keeps the worker's children from inheriting evidence writers, even
// briefly before exec closes descriptors marked close-on-exec.
func Start(cmd *exec.Cmd) error {
	ForkLock.Lock()
	defer ForkLock.Unlock()
	return cmd.Start()
}

// WatchParent ends the engine with SIGTERM when the process that started it dies, even by SIGKILL,
// so the engine stops its build and removes its scratch as on a requested stop. The worker and
// every RUN are bound to the engine by their own parent-death signal. With ParentEnv set, an
// engine whose parent died before the signal was armed has been reparented and exits.
func WatchParent() error {
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGTERM), 0, 0, 0); err != nil {
		return fmt.Errorf("set parent-death signal: %w", err)
	}
	if parent := os.Getenv(ParentEnv); parent != "" && parent != strconv.Itoa(os.Getppid()) {
		return errors.New("the process that started the engine has exited")
	}
	return nil
}

// Enter runs the builder as namespace root, with image UIDs mapped to subordinate IDs.
func Enter(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	defer w.Close()
	cmd := exec.CommandContext(ctx, executable, append([]string{"__worker"}, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.ExtraFiles = stdin, stdout, stderr, []*os.File{r}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 15 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNS | unix.CLONE_NEWPID | unix.CLONE_NEWIPC | unix.CLONE_NEWUTS,
		Pdeathsig:  syscall.SIGKILL,
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start rootless builder: %w", err)
	}
	mapErr := mapIDs(ctx, cmd.Process.Pid)
	if mapErr == nil {
		_, mapErr = w.Write([]byte{1})
	}
	if mapErr != nil {
		killErr := cmd.Process.Kill()
		waitErr := cmd.Wait()
		return errors.Join(mapErr, killErr, waitErr)
	}
	return cmd.Wait()
}

func mapIDs(ctx context.Context, pid int) error {
	current, err := user.Current()
	if err != nil {
		return err
	}
	for _, mapping := range []struct{ file, helper, id string }{
		{"/etc/subuid", "newuidmap", strconv.Itoa(os.Getuid())},
		{"/etc/subgid", "newgidmap", strconv.Itoa(os.Getgid())},
	} {
		f, err := os.Open(mapping.file)
		if err != nil {
			return fmt.Errorf("read subordinate IDs: %w", err)
		}
		scanner := bufio.NewScanner(f)
		var start, count string
		for scanner.Scan() {
			parts := strings.Split(scanner.Text(), ":")
			if len(parts) == 3 && (parts[0] == current.Username || parts[0] == current.Uid) {
				start, count = parts[1], parts[2]
				break
			}
		}
		readErr := scanner.Err()
		closeErr := f.Close()
		if err := errors.Join(readErr, closeErr); err != nil {
			return err
		}
		if start == "" {
			return fmt.Errorf("no subordinate IDs for %s in %s", current.Username, mapping.file)
		}
		command := exec.CommandContext(ctx, mapping.helper, strconv.Itoa(pid), "0", mapping.id, "1", "1", start, count)
		if output, err := command.CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %w: %s", mapping.helper, err, strings.TrimSpace(string(output)))
		}
	}
	return nil
}

// barrierFD is the read end of a pipe whose only writer is the engine process that
// started the worker. The worker keeps it open across its re-exec to detect a dead engine.
const barrierFD = 3

func InitWorker() error {
	var ready [1]byte
	for {
		n, err := unix.Read(barrierFD, ready[:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("wait for UID mapping: %w", err)
		}
		if n != 1 {
			return fmt.Errorf("wait for UID mapping: %w", io.ErrUnexpectedEOF)
		}
		break
	}
	// The first exec ran before the IDs were mapped and therefore dropped namespace
	// capabilities. Exec again as mapped uid 0 before mounting the build filesystems.
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	return unix.Exec(executable, append([]string{executable, "__mapped"}, os.Args[2:]...), os.Environ())
}

func InitMapped() error {
	// Gaining namespace capabilities in the re-exec cleared the parent-death signal.
	// The worker is init of the build PID namespace, so its death ends every RUN.
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGKILL), 0, 0, 0); err != nil {
		return fmt.Errorf("set parent-death signal: %w", err)
	}
	// The engine may have died before the signal was armed; then its pipe end is closed.
	poll := []unix.PollFd{{Fd: barrierFD}}
	_, pollErr := unix.Poll(poll, 0)
	if err := errors.Join(pollErr, unix.Close(barrierFD)); err != nil {
		return fmt.Errorf("check engine process: %w", err)
	}
	if poll[0].Revents&(unix.POLLHUP|unix.POLLERR) != 0 {
		return errors.New("engine process exited before the builder started")
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make build mounts private: %w", err)
	}
	if err := unix.Sethostname([]byte("bomscan")); err != nil {
		return fmt.Errorf("set build hostname: %w", err)
	}
	return nil
}

type Mount struct {
	Source   string // Empty for a tmpfs.
	Target   string
	ReadOnly bool
	Size     int64 // Limits a tmpfs. Zero keeps the kernel's default.
}

type RunSpec struct {
	Root       string
	WorkingDir string
	Args       []string
	Env        []string
	User       string
	Mounts     []Mount
	StrictSync bool
}

func Run(ctx context.Context, spec RunSpec, stderr io.Writer) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	defer w.Close()
	data, err := json.Marshal(spec)
	if err != nil {
		return err
	}
	// The spec is small, but use a writer goroutine so a pipe's capacity cannot deadlock Start.
	cmd := exec.CommandContext(ctx, executable, "__run")
	cmd.ExtraFiles, cmd.Stdout, cmd.Stderr = []*os.File{r}, stderr, stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWNS | unix.CLONE_NEWPID | unix.CLONE_NEWIPC | unix.CLONE_NEWUTS,
		Pdeathsig:  syscall.SIGKILL,
	}
	if err := Start(cmd); err != nil {
		return err
	}
	// Only the child reads this pipe. Closing our copy lets a cancelled child
	// release a writer whose spec exceeds the pipe buffer.
	if err := r.Close(); err != nil {
		return errors.Join(err, cmd.Process.Kill(), cmd.Wait())
	}
	written := make(chan error, 1)
	go func() {
		_, writeErr := w.Write(data)
		written <- errors.Join(writeErr, w.Close())
	}()
	waitErr := cmd.Wait()
	return errors.Join(waitErr, <-written)
}

// ExecRun is called only in the disposable RUN child, before replacing it with image userspace.
func ExecRun() error {
	f := os.NewFile(3, "run-spec")
	var spec RunSpec
	err := json.NewDecoder(f).Decode(&spec)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if len(spec.Args) == 0 {
		return fmt.Errorf("empty RUN command")
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return err
	}
	fs, err := rootfs.Open(spec.Root)
	if err != nil {
		return err
	}
	defer fs.Close()
	target := func(name string, directory bool) (string, error) {
		rel, err := fs.Resolve(name, true)
		if err != nil {
			return "", err
		}
		if directory {
			err = fs.Root.MkdirAll(rel, 0755)
		} else {
			if err = fs.Root.MkdirAll(path.Dir(rel), 0755); err == nil {
				var file *os.File
				file, err = fs.Root.OpenFile(rel, os.O_CREATE|os.O_WRONLY, 0644)
				if err == nil {
					err = file.Close()
				}
			}
		}
		return filepath.Join(spec.Root, rel), err
	}
	proc, err := target("/proc", true)
	if err != nil {
		return err
	}
	if err := unix.Mount("proc", proc, "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("mount /proc: %w", err)
	}
	dev, err := target("/dev", true)
	if err != nil {
		return err
	}
	if err := unix.Mount("tmpfs", dev, "tmpfs", unix.MS_NOSUID, "mode=755,size=16m"); err != nil {
		return fmt.Errorf("mount /dev: %w", err)
	}
	for _, name := range []string{"null", "zero", "random", "urandom"} {
		dest := filepath.Join(dev, name)
		file, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY, 0666)
		if err != nil {
			return err
		}
		if err := file.Close(); err != nil {
			return err
		}
		if err := unix.Mount("/dev/"+name, dest, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind /dev/%s: %w", name, err)
		}
	}
	for name, link := range map[string]string{"fd": "/proc/self/fd", "stdin": "/proc/self/fd/0", "stdout": "/proc/self/fd/1", "stderr": "/proc/self/fd/2"} {
		if err := os.Symlink(link, filepath.Join(dev, name)); err != nil {
			return err
		}
	}
	pts := filepath.Join(dev, "pts")
	if err := os.Mkdir(pts, 0755); err != nil {
		return err
	}
	if err := unix.Mount("devpts", pts, "devpts", unix.MS_NOSUID|unix.MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620"); err != nil {
		return fmt.Errorf("mount /dev/pts: %w", err)
	}
	if err := os.Symlink("pts/ptmx", filepath.Join(dev, "ptmx")); err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(dev, "shm"), 0777|os.ModeSticky); err != nil {
		return err
	}
	// Mount parents first, so a mount at /app does not hide one at /app/cache.
	slices.SortStableFunc(spec.Mounts, func(a, b Mount) int { return strings.Compare(a.Target, b.Target) })
	for _, m := range spec.Mounts {
		if m.Source == "" {
			dest, err := target(m.Target, true)
			if err != nil {
				return err
			}
			flags, options := uintptr(unix.MS_NOSUID|unix.MS_NODEV), ""
			if m.ReadOnly {
				flags |= unix.MS_RDONLY
			}
			if m.Size > 0 { // size=0 leaves no space at all.
				options = fmt.Sprintf("size=%d", m.Size)
			}
			if err := unix.Mount("tmpfs", dest, "tmpfs", flags, options); err != nil {
				return fmt.Errorf("mount tmpfs at %s: %w", m.Target, err)
			}
			continue
		}
		info, err := os.Stat(m.Source)
		if err != nil {
			return err
		}
		dest, err := target(m.Target, info.IsDir())
		if err != nil {
			return err
		}
		if err := unix.Mount(m.Source, dest, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			return err
		}
		if m.ReadOnly {
			// Recursive mount_setattr also protects nested mounts in the source.
			if err := unix.MountSetattr(unix.AT_FDCWD, dest, unix.AT_RECURSIVE,
				&unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY | unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV}); err != nil {
				return err
			}
		}
	}
	resolv, err := target("/etc/resolv.conf", false)
	if err != nil {
		return err
	}
	if err := unix.Mount("/etc/resolv.conf", resolv, "", unix.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind /etc/resolv.conf: %w", err)
	}
	// Use mount_setattr rather than MS_REMOUNT so locked flags (nosuid/nodev/noexec) on
	// systemd-resolved's /run mount stay intact inside unprivileged user namespaces.
	if err := unix.MountSetattr(unix.AT_FDCWD, resolv, 0,
		&unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY | unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV | unix.MOUNT_ATTR_NOEXEC}); err != nil {
		return fmt.Errorf("make /etc/resolv.conf read-only: %w", err)
	}
	uid, gid, home, err := userIdentity(fs, spec.User)
	if err != nil {
		return err
	}
	hasHome := false
	for _, entry := range spec.Env {
		if strings.HasPrefix(entry, "HOME=") {
			hasHome = true
			break
		}
	}
	if !hasHome {
		if home == "" {
			home = "/"
		}
		spec.Env = append(spec.Env, "HOME="+home)
	}
	if err := fs.Close(); err != nil {
		return err
	}
	runtime.LockOSThread()
	// Pivot into spec.Root and detach the old root so cloned mounts from
	// concurrent sibling targets/stages are immediately released.
	if err := os.Chdir(spec.Root); err != nil {
		return err
	}
	if err := unix.PivotRoot(".", "."); err != nil {
		if chErr := unix.Chroot(spec.Root); chErr != nil {
			return fmt.Errorf("pivot_root: %w (chroot fallback: %v)", err, chErr)
		}
	} else if err := unix.Unmount(".", unix.MNT_DETACH); err != nil {
		return fmt.Errorf("detach old root: %w", err)
	}
	if err := os.Chdir("/"); err != nil {
		return err
	}
	if err := os.Chdir(spec.WorkingDir); err != nil {
		return err
	}
	// Image commands must not be able to remount read-only inputs or enter another
	// root. Keep only the capabilities ordinary package installation requires.
	allowed := map[int]bool{
		unix.CAP_CHOWN: true, unix.CAP_DAC_OVERRIDE: true, unix.CAP_FOWNER: true,
		unix.CAP_FSETID: true, unix.CAP_SETGID: true, unix.CAP_SETUID: true,
		unix.CAP_SETFCAP: true,
	}
	for capability := 0; capability <= unix.CAP_LAST_CAP; capability++ {
		if !allowed[capability] {
			if err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(capability), 0, 0, 0); err != nil {
				return fmt.Errorf("drop image capability %d: %w", capability, err)
			}
		}
	}
	if err := unix.Setgroups([]int{}); err != nil {
		return fmt.Errorf("drop supplementary groups: %w", err)
	}
	if err := unix.Setgid(gid); err != nil {
		return err
	}
	if err := unix.Setuid(uid); err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	if !spec.StrictSync {
		if err := installNoopSyncFilter(); err != nil {
			return fmt.Errorf("install sync filter: %w", err)
		}
	}
	for _, value := range spec.Env {
		key, value, found := strings.Cut(value, "=")
		if found {
			if err := os.Setenv(key, value); err != nil {
				return err
			}
		}
	}
	executablePath := spec.Args[0]
	if !strings.Contains(executablePath, "/") {
		executablePath, err = exec.LookPath(executablePath)
		if err != nil {
			return err
		}
	}
	return unix.Exec(executablePath, spec.Args, spec.Env)
}

func UserIDs(root, value string) (int, int, error) {
	if value == "" {
		return 0, 0, nil
	}
	f, err := rootfs.Open(root)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	uid, gid, _, err := userIdentity(f, value)
	return uid, gid, err
}

func userIdentity(f *rootfs.FS, value string) (int, int, string, error) {
	lookup := func(part, file string, index int) (int, []string, error) {
		n, numericErr := strconv.Atoi(part)
		numeric := numericErr == nil && n >= 0
		if numeric && file == "/etc/group" {
			return n, nil, nil
		}
		rel, err := f.Resolve(file, true)
		if err != nil {
			return 0, nil, err
		}
		data, err := f.Root.ReadFile(rel)
		if errors.Is(err, os.ErrNotExist) && numeric {
			return n, nil, nil
		}
		if err != nil {
			return 0, nil, err
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) > index {
				id, err := strconv.Atoi(fields[index])
				if fields[0] == part || (numeric && err == nil && id == n) {
					return id, fields, err
				}
			}
		}
		if numeric {
			return n, nil, nil
		}
		return 0, nil, fmt.Errorf("image user or group %q not found", part)
	}
	if value == "" {
		_, fields, err := lookup("0", "/etc/passwd", 2)
		if err != nil {
			return 0, 0, "/", nil
		}
		home := "/"
		if len(fields) >= 7 && fields[5] != "" {
			home = fields[5]
		}
		return 0, 0, home, nil
	}
	uidPart, gidPart, hasGroup := strings.Cut(value, ":")
	uid, fields, err := lookup(uidPart, "/etc/passwd", 2)
	if err != nil {
		return 0, 0, "", err
	}
	gid := 0
	if len(fields) > 3 {
		gid, err = strconv.Atoi(fields[3])
		if err != nil {
			return 0, 0, "", err
		}
	}
	home := "/"
	if len(fields) >= 7 {
		home = fields[5]
	}
	if hasGroup {
		gid, _, err = lookup(gidPart, "/etc/group", 2)
	}
	return uid, gid, home, err
}
