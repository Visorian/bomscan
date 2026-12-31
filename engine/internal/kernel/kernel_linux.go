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

	"github.com/Visorian/bomscan/engine/internal/errcode"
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
// so the engine stops its build and removes its scratch as on a requested stop. The worker arms
// its own parent-death signal in InitMapped, and its death ends every RUN. With ParentEnv set, an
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

// Enter runs the builder as namespace root, with image IDs mapped as idMap says.
func Enter(ctx context.Context, idMap IDMap, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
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
	// Pdeathsig must stay unset with CLONE_NEWPID. Go's child then sees parent PID 0, takes
	// its parent for dead and kills itself. Linux ignores that for a namespace's init, gVisor
	// does not. The worker instead waits on the barrier and arms the signal in InitMapped.
	attributes := &syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNS | unix.CLONE_NEWPID | unix.CLONE_NEWIPC | unix.CLONE_NEWUTS,
	}
	entry := "__worker"
	selfMapped := idMap == MapDirect || idMap == MapSingle
	if selfMapped {
		// Go writes these maps before the worker's exec, which then keeps its
		// capabilities. Under no_new_privs a second exec could not regain them.
		entry = "__mapped"
		attributes.UidMappings, attributes.GidMappings, err = idMaps(idMap)
		if err != nil {
			return unavailable("--id-map %s: %w", idMap, err)
		}
		attributes.GidMappingsEnableSetgroups = idMap == MapDirect
	}
	cmd := exec.CommandContext(ctx, executable, append([]string{entry}, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.ExtraFiles = stdin, stdout, stderr, []*os.File{r}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 15 * time.Second
	cmd.SysProcAttr = attributes
	if err := cmd.Start(); err != nil {
		return unavailable("start rootless builder: %w (the kernel, seccomp and AppArmor must allow user namespaces)", err)
	}
	if selfMapped {
		return waitWorker(ctx, cmd)
	}
	mapErr := mapIDs(ctx, cmd.Process.Pid)
	if mapErr == nil {
		_, mapErr = w.Write([]byte{1})
	}
	if mapErr != nil {
		killErr := cmd.Process.Kill()
		_ = cmd.Wait() // Reports only the kill.
		return errors.Join(killErr, unavailable("--id-map helpers: %w", mapErr))
	}
	return waitWorker(ctx, cmd)
}

// waitWorker explains the end of a worker that a signal kept from reporting an error.
func waitWorker(ctx context.Context, cmd *exec.Cmd) error {
	err := cmd.Wait()
	if exit, ok := errors.AsType[*exec.ExitError](err); ok && ctx.Err() == nil {
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			return fmt.Errorf("the build worker was killed, for example at a memory limit or by its sandbox: %w", err)
		}
	}
	return err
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
			err = fmt.Errorf("%s: %w: %s", mapping.helper, err, strings.TrimSpace(string(output)))
			if set, _ := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); set == 1 {
				err = fmt.Errorf("%w (no_new_privs keeps setuid helpers from gaining privileges)", err)
			}
			return err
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
	if err := closeFilesOnExec(); err != nil {
		return fmt.Errorf("close inherited files: %w", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return unavailable("make build mounts private: %w", err)
	}
	if err := unix.Sethostname([]byte("bomscan")); err != nil {
		return unavailable("set build hostname: %w", err)
	}
	return nil
}

// closeFilesOnExec keeps files that the engine's caller left open away from the RUN child. An image
// could reach the host through them, even with a WORKDIR that the child enters before its command.
func closeFilesOnExec() error {
	files, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return err
	}
	for _, file := range files {
		fd, err := strconv.Atoi(file.Name())
		if err != nil {
			return err
		}
		if fd > 2 {
			unix.CloseOnExec(fd)
		}
	}
	return nil
}

type Mount struct {
	Source   string // Empty for a tmpfs.
	Target   string
	ReadOnly bool
	Size     int64 // Limits a tmpfs, but not in a bounded RUN. Zero keeps the kernel's default.
}

type RunSpec struct {
	Root       string
	WorkingDir string
	Args       []string
	Env        []string
	User       string
	Mounts     []Mount
	StrictSync bool
	// SingleID says that only root is mapped, so supplementary groups cannot be dropped.
	SingleID bool
	Network  Network
	// Layers says which mount calls the worker is known to have.
	Layers Layers
	// Bounded keeps everything a RUN can write on the filesystem that holds Root.
	Bounded bool
	// Scratch is the directory next to Root that holds what a bounded RUN gets instead of
	// filesystems of its own. Run sets it.
	Scratch string
}

// A RUN child reads its spec from specFD and reports a failed setup on setupFD.
const (
	specFD  = 3
	setupFD = 4
)

func Run(ctx context.Context, spec RunSpec, stderr io.Writer) (err error) {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	if spec.Bounded {
		spec.Scratch, err = os.MkdirTemp(filepath.Dir(spec.Root), "run-")
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, os.RemoveAll(spec.Scratch)) }()
	}
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	defer w.Close()
	setupR, setupW, err := os.Pipe()
	if err != nil {
		return err
	}
	defer setupR.Close()
	defer setupW.Close()
	data, err := json.Marshal(spec)
	if err != nil {
		return err
	}
	// The spec is small, but use a writer goroutine so a pipe's capacity cannot deadlock Start.
	cmd := exec.CommandContext(ctx, executable, "__run")
	cmd.ExtraFiles, cmd.Stdout, cmd.Stderr = []*os.File{r, setupW}, stderr, stderr
	// Without Pdeathsig, for the reason in Enter. This process is init of the build PID
	// namespace, so the kernel ends the child with it.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWNS | unix.CLONE_NEWPID | unix.CLONE_NEWIPC | unix.CLONE_NEWUTS,
	}
	if spec.Network == NetworkNone {
		cmd.SysProcAttr.Cloneflags |= unix.CLONE_NEWNET
	}
	if err := Start(cmd); err != nil {
		return fmt.Errorf("start RUN namespaces: %w", err)
	}
	// Only the child uses these ends. Closing our copies lets a cancelled child
	// release a writer whose spec exceeds the pipe buffer, and ends the setup report.
	if err := errors.Join(r.Close(), setupW.Close()); err != nil {
		return errors.Join(err, cmd.Process.Kill(), cmd.Wait())
	}
	written := make(chan error, 1)
	go func() {
		_, writeErr := w.Write(data)
		written <- errors.Join(writeErr, w.Close())
	}()
	setup, setupErr := io.ReadAll(setupR)
	waitErr := cmd.Wait()
	if waitErr != nil && ctx.Err() == nil {
		if len(setup) > 0 {
			waitErr = fmt.Errorf("set up RUN: %s", setup)
		} else {
			waitErr = &errcode.Error{Code: errcode.RunFailed, Err: waitErr}
		}
	}
	return errors.Join(waitErr, setupErr, <-written)
}

// ExecRun is called only in the disposable RUN child, before replacing it with image userspace.
func ExecRun() error {
	// Exec closes this pipe. If nothing was written, the command itself failed.
	unix.CloseOnExec(setupFD)
	f := os.NewFile(specFD, "run-spec")
	var spec RunSpec
	err := json.NewDecoder(f).Decode(&spec)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := setUpRun(&spec); err != nil {
		_, writeErr := unix.Write(setupFD, []byte(err.Error()))
		return errors.Join(err, writeErr)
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

// setUpRun moves this process into the image and drops its privileges. It keeps
// the calling goroutine on its thread, which carries the sync filter into exec.
func setUpRun(spec *RunSpec) error {
	if len(spec.Args) == 0 {
		return fmt.Errorf("empty RUN command")
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return err
	}
	if spec.Network == NetworkNone {
		if err := raiseLoopback(); err != nil {
			return fmt.Errorf("bring up loopback: %w", err)
		}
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
	if spec.Bounded {
		// The kernel refuses a new procfs where the worker's own has masked paths.
		err = mountScratch(spec, "proc", 0555, proc, unix.MS_RDONLY|unix.MS_NOEXEC)
	} else {
		err = unix.Mount("proc", proc, "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "")
	}
	if err != nil {
		return fmt.Errorf("mount /proc: %w", err)
	}
	dev, err := target("/dev", true)
	if err != nil {
		return err
	}
	if spec.Bounded {
		err = mountScratch(spec, "dev", 0755, dev, 0)
	} else {
		err = unix.Mount("tmpfs", dev, "tmpfs", unix.MS_NOSUID, "mode=755,size=16m")
	}
	if err != nil {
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
	if !spec.Bounded {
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
	}
	if err := os.Mkdir(filepath.Join(dev, "shm"), 0777|os.ModeSticky); err != nil {
		return err
	}
	// Mount parents first, so a mount at /app does not hide one at /app/cache.
	slices.SortStableFunc(spec.Mounts, func(a, b Mount) int { return strings.Compare(a.Target, b.Target) })
	for index, m := range spec.Mounts {
		if m.Source == "" {
			dest, err := target(m.Target, true)
			if err != nil {
				return err
			}
			flags, options := uintptr(unix.MS_NOSUID|unix.MS_NODEV), ""
			if m.ReadOnly {
				flags |= unix.MS_RDONLY
			}
			if spec.Bounded {
				if err := mountScratch(spec, fmt.Sprintf("tmpfs-%d", index), 0777|os.ModeSticky, dest, flags); err != nil {
					return fmt.Errorf("mount tmpfs at %s: %w", m.Target, err)
				}
				continue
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
		if spec.Bounded && !m.ReadOnly {
			if err := sameFilesystem(m.Source, spec.Root); err != nil {
				return fmt.Errorf("bind %s: %w", m.Target, err)
			}
		}
		dest, err := target(m.Target, info.IsDir())
		if err != nil {
			return err
		}
		if spec.Layers == LayersCopy {
			// Sources hold no nested mounts. Without MS_REC one would fail here
			// or stay out, rather than be writable below a read-only mount.
			if err := unix.Mount(m.Source, dest, "", unix.MS_BIND, ""); err != nil {
				return fmt.Errorf("bind %s: %w", m.Target, err)
			}
			if m.ReadOnly {
				if err := RestrictMount(dest, unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV); err != nil {
					return fmt.Errorf("make %s read-only: %w", m.Target, err)
				}
			}
			continue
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
	resolvSource := "/etc/resolv.conf"
	if spec.Bounded {
		// Nothing can be resolved, so do not require or reveal the worker's file.
		resolvSource = filepath.Join(spec.Scratch, "resolv.conf")
		if err := os.WriteFile(resolvSource, nil, 0444); err != nil {
			return err
		}
	}
	if err := unix.Mount(resolvSource, resolv, "", unix.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind /etc/resolv.conf: %w", err)
	}
	// Locked flags (nosuid/nodev/noexec) on systemd-resolved's /run mount must stay
	// intact inside unprivileged user namespaces, which both calls take care of.
	if spec.Layers == LayersCopy {
		err = RestrictMount(resolv, unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC)
	} else {
		err = unix.MountSetattr(unix.AT_FDCWD, resolv, 0,
			&unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY | unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV | unix.MOUNT_ATTR_NOEXEC})
	}
	if err != nil {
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
		if spec.Layers == LayersCopy {
			return fmt.Errorf("pivot_root: %w", err)
		}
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
	if !spec.SingleID {
		if err := unix.Setgroups([]int{}); err != nil {
			return fmt.Errorf("drop supplementary groups: %w", err)
		}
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
	if spec.Bounded {
		if err := installStorageFilter(); err != nil {
			return fmt.Errorf("install storage filter: %w", err)
		}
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
	return nil
}

// mountScratch mounts a new directory of a bounded RUN's scratch at dest, on the filesystem of
// its image.
func mountScratch(spec *RunSpec, name string, mode os.FileMode, dest string, flags uintptr) error {
	directory := filepath.Join(spec.Scratch, name)
	// Unlike Mkdir, Chmod ignores the umask.
	if err := errors.Join(os.Mkdir(directory, 0700), os.Chmod(directory, mode), sameFilesystem(directory, spec.Root)); err != nil {
		return err
	}
	if err := unix.Mount(directory, dest, "", unix.MS_BIND, ""); err != nil {
		return err
	}
	return RestrictMount(dest, flags|unix.MS_NOSUID|unix.MS_NODEV)
}

func sameFilesystem(name, root string) error {
	var a, b unix.Stat_t
	if err := errors.Join(unix.Stat(name, &a), unix.Stat(root, &b)); err != nil {
		return err
	}
	if a.Dev != b.Dev {
		return fmt.Errorf("%s is not on the filesystem of the build", name)
	}
	return nil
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
