package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/Visorian/bomscan/engine/internal/errcode"
	"github.com/Visorian/bomscan/engine/internal/kernel"
	"golang.org/x/sys/unix"
)

// TestMain lets the test binary run the engine, prepare a restricted worker and
// remove files owned by other IDs, all of which need a process of their own.
func TestMain(m *testing.M) {
	if tool := filepath.Base(os.Args[0]); slices.Contains(fixtureTools, tool) {
		if err := runFixtureTool(tool, os.Args[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", tool, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if len(os.Args) > 2 {
		var err error
		switch os.Args[1] {
		case "__engine":
			os.Args = os.Args[1:]
			main()
		case "__worker", "__mapped", "__run":
			main()
		case "__restrict":
			err = restrict(os.Args[2], os.Args[3:])
		case "__step":
			err = boundedStep(os.Args[2], os.Args[3:])
		case "__socket":
			err = socketStep(os.Args[2])
		case "__publish":
			err = publish(os.Args[2], os.Args[3])
		case "__remove":
			err = os.RemoveAll(os.Args[2])
		default:
			os.Exit(m.Run())
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "test worker:", err)
			os.Exit(3)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// restrict sets no_new_privs, hides the ID-map helpers and replaces this process
// with command. The comma-separated limits take away more.
func restrict(limits string, command []string) error {
	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	const allow, deny = unix.SECCOMP_RET_ALLOW, unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	load := func(offset uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offset}
	}
	// Each returns the final verdict if the loaded value is not k.
	unless := func(k uint32, skip uint8) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: k, Jf: skip}
	}
	verdict := func(k uint32) unix.SockFilter { return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: k} }
	for limit := range strings.SplitSeq(limits, ",") {
		var filter []unix.SockFilter
		switch limit {
		case "":
		case "capabilities":
			header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
			var none [2]unix.CapUserData
			if err := unix.Capset(&header, &none[0]); err != nil {
				return err
			}
		case "overlay":
			filter = []unix.SockFilter{load(0), unless(unix.SYS_FSOPEN, 1), verdict(deny), verdict(allow)}
		case "mount-api":
			// What gVisor lacks: open_tree to fspick, mount_setattr and openat2.
			const missing = unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)
			filter = []unix.SockFilter{
				load(0),
				unless(unix.SYS_OPENAT2, 1), verdict(missing),
				unless(unix.SYS_MOUNT_SETATTR, 1), verdict(missing),
				{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, K: unix.SYS_OPEN_TREE, Jf: 2},
				{Code: unix.BPF_JMP | unix.BPF_JGT | unix.BPF_K, K: unix.SYS_FSPICK, Jt: 1}, verdict(missing),
				verdict(allow),
			}
		case "init-kill":
			// gVisor lets the init of a PID namespace kill itself, which Linux ignores.
			// The arguments of kill(2) are its PID there and the signal.
			filter = []unix.SockFilter{
				load(0), unless(unix.SYS_KILL, 5), load(16), unless(1, 3), load(24), unless(uint32(unix.SIGKILL), 1),
				verdict(unix.SECCOMP_RET_KILL_PROCESS), verdict(allow),
			}
		case "rename":
			// The fifth argument of renameat2(2) holds its flags.
			filter = []unix.SockFilter{
				load(0), unless(unix.SYS_RENAMEAT2, 3), load(48), unless(unix.RENAME_NOREPLACE, 1),
				verdict(unix.SECCOMP_RET_ERRNO | uint32(unix.EINVAL)), verdict(allow),
			}
		case "devpts":
			// The fourth argument of mount(2) holds flags only devpts is mounted with.
			filter = []unix.SockFilter{
				load(0), unless(unix.SYS_MOUNT, 3), load(40), unless(unix.MS_NOSUID|unix.MS_NOEXEC, 1), verdict(deny), verdict(allow),
			}
		case "procfs":
			// As the kernel does where the worker's own /proc has masked paths. Only procfs is
			// mounted with exactly these flags.
			filter = []unix.SockFilter{
				load(0), unless(unix.SYS_MOUNT, 3), load(40), unless(unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, 1), verdict(deny), verdict(allow),
			}
		case "network":
			// The first argument of clone(2) holds the namespaces.
			filter = []unix.SockFilter{
				load(0), unless(unix.SYS_CLONE, 3), load(16),
				{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, K: unix.CLONE_NEWNET, Jf: 1}, verdict(deny), verdict(allow),
			}
		default:
			return fmt.Errorf("unknown limit %q", limit)
		}
		if len(filter) > 0 {
			program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
			if err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&program)), 0, 0); err != nil {
				return err
			}
		}
	}
	if err := os.Setenv("PATH", "/nonexistent"); err != nil {
		return err
	}
	return unix.Exec(command[0], command, os.Environ())
}

func TestIsolationOptions(t *testing.T) {
	for _, args := range [][]string{
		{"--id-map", "auto"},
		{"--run-network", "bridge"},
		{"--layers", "auto"},
		{"--run-network", "none", "--dep-cache-goproxy-scope", "test"},
		{"--run-network", "none", "--dep-cache-crates-scope", "test"},
		{"--bounded"},
		{"--bounded", "--layers", "copy", "--run-network", "none"},
		{"--bounded", "--id-map", "single", "--run-network", "none"},
		{"--bounded", "--id-map", "single", "--layers", "copy"},
		{"--bounded", "--id-map", "single", "--layers", "copy", "--run-network", "none", "--syft", "syft"},
		{"--bounded", "--id-map", "single", "--layers", "copy", "--run-network", "none", "--cataloger", "syft"},
	} {
		command := append([]string{"build", "--output", filepath.Join(t.TempDir(), "out")}, append(args, t.TempDir())...)
		err := run(t.Context(), command, nil, &bytes.Buffer{}, &bytes.Buffer{})
		if _, ok := err.(*usageError); !ok {
			t.Errorf("%v: %v, want a usage error", args, err)
		}
	}
	workspace := t.TempDir()
	manifest := filepath.Join(workspace, "batch.json")
	for _, option := range []string{"depCacheGoproxyScope", "depCacheCratesScope"} {
		data := fmt.Sprintf(`{"schemaVersion": %q, %q: "test", "targets": [{"id": "a", "context": %q, "dockerfile": "Dockerfile", "output": %q}]}`,
			batchManifestSchema, option, workspace, filepath.Join(workspace, "out"))
		if err := os.WriteFile(manifest, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		err := run(t.Context(), []string{"build-batch", "--manifest", manifest, "--run-network", "none"}, nil, &bytes.Buffer{}, &bytes.Buffer{})
		if _, ok := err.(*usageError); !ok || !strings.Contains(err.Error(), "needs --run-network host") {
			t.Errorf("batch manifest with %s: %v, want a usage error", option, err)
		}
	}
	for _, args := range [][]string{{"build-batch", "--bounded"}, {"fetch", "--bounded"}, {"check-namespaces", "--bounded"}} {
		err := run(t.Context(), args, nil, &bytes.Buffer{}, &bytes.Buffer{})
		if _, ok := err.(*usageError); !ok || !strings.Contains(err.Error(), "bounded") {
			t.Errorf("%v: %v, want a usage error", args, err)
		}
	}
}

// restrictedWorkers builds in one cache, as different kinds of worker.
type restrictedWorkers struct {
	binary, workspace, cache string
	timeout                  time.Duration
	// restricted has no_new_privs, no capabilities and no helpers. ranged is
	// root in a user namespace with a range of IDs, also without helpers.
	restricted, ranged []string
}

func newRestrictedWorkers(t *testing.T) *restrictedWorkers {
	t.Helper()
	if os.Getenv("BOMSCAN_E2E_SYFT") == "" {
		t.Skip("enable native executor checks with BOMSCAN_E2E_SYFT")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Fatal(err)
	}
	workspace := t.TempDir()
	w := &restrictedWorkers{
		binary:     filepath.Join(workspace, "bomscan"),
		workspace:  workspace,
		cache:      filepath.Join(workspace, "cache"),
		timeout:    3 * time.Minute,
		restricted: []string{self, "__restrict", ""},
		ranged:     []string{unshare, "--map-auto", "--map-root-user", self, "__restrict", ""},
	}
	t.Cleanup(func() {
		// Mapped image owners can only be removed with their IDs mapped.
		if output, err := exec.Command(unshare, "--map-auto", "--map-root-user", self, "__remove", w.cache).CombinedOutput(); err != nil {
			t.Errorf("remove build cache: %v\n%s", err, output)
		}
	})
	compile := exec.CommandContext(t.Context(), "go", "build", "-o", w.binary, ".")
	compile.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := compile.CombinedOutput(); err != nil {
		t.Fatalf("compile real CLI: %v\n%s", err, output)
	}
	return w
}

// limited returns worker with a list of further limits for restrict.
func limited(worker []string, limits string) []string {
	return append(slices.Clone(worker[:len(worker)-1]), limits)
}

func (w *restrictedWorkers) run(t *testing.T, worker []string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), w.timeout)
	defer cancel()
	line := append(append(slices.Clone(worker), w.binary), args...)
	command := exec.CommandContext(ctx, line[0], line[1:]...)
	var out, logs bytes.Buffer
	command.Stdout, command.Stderr = &out, &logs
	err = command.Run()
	return out.String(), logs.String(), err
}

type isolatedBuild struct {
	receipt receipt
	purls   []string
	logs    string
	err     error
	output  string
}

func (w *restrictedWorkers) build(t *testing.T, worker []string, dockerfile string, options ...string) isolatedBuild {
	t.Helper()
	dir, err := os.MkdirTemp(w.workspace, "build-")
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"Dockerfile": dockerfile, "file": "content\n", "archive.tar.gz": string(syntaxArchive(t))} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return w.buildContext(t, worker, dir, options...)
}

func (w *restrictedWorkers) buildContext(t *testing.T, worker []string, dir string, options ...string) isolatedBuild {
	t.Helper()
	b := isolatedBuild{output: filepath.Join(dir, "out")}
	args := append([]string{"build", "--syft=", "--cache", w.cache, "--output", b.output}, options...)
	var stdout string
	stdout, b.logs, b.err = w.run(t, worker, append(args, dir)...)
	if b.err != nil {
		return b
	}
	if err := json.Unmarshal([]byte(stdout), &b.receipt); err != nil {
		t.Fatalf("read receipt: %v\n%s", err, stdout)
	}
	data, err := os.ReadFile(filepath.Join(b.output, "sbom.cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	var bom struct {
		Components []struct {
			PURL string `json:"purl"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatal(err)
	}
	for _, component := range bom.Components {
		if component.PURL != "" {
			b.purls = append(b.purls, component.PURL)
		}
	}
	slices.Sort(b.purls)
	return b
}

func (b isolatedBuild) succeeded(t *testing.T, idMap kernel.IDMap, network kernel.Network) {
	t.Helper()
	if b.err != nil {
		t.Fatalf("build: %v\n%s", b.err, b.logs)
	}
	if b.receipt.Build.IDMap != idMap || b.receipt.Build.RunNetwork != network {
		t.Fatalf("receipt records %s and %s, want %s and %s", b.receipt.Build.IDMap, b.receipt.Build.RunNetwork, idMap, network)
	}
}

func (b isolatedBuild) failed(t *testing.T, code string, details ...string) {
	t.Helper()
	if b.err == nil {
		t.Fatalf("build succeeded, want %s\n%s", code, b.logs)
	}
	for _, detail := range append(details, "["+code+"]") {
		if !strings.Contains(b.logs, detail) {
			t.Fatalf("missing %q in:\n%s", detail, b.logs)
		}
	}
	assertNoPublishedOutput(t, filepath.Dir(b.output), b.output)
}

// The check runs only the engine itself, so it needs no image.
func TestLayersWithoutTheMountAPI(t *testing.T) {
	w := newRestrictedWorkers(t)
	options := []string{"check-namespaces", "--cache", w.cache, "--id-map", "single", "--run-network", "none", "--layers"}
	for _, tc := range []struct{ name, limits, layers, want string }{
		{"overlay names the missing call", "mount-api", "overlay", "fsopen: function not implemented"},
		{"copy", "mount-api,init-kill", "copy", ""},
		{"copy without devpts", "devpts", "copy", "/dev/pts"},
		{"copy with denied network namespaces", "network", "copy", "RUN namespaces"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, logs, err := w.run(t, limited(w.restricted, tc.limits), append(slices.Clone(options), tc.layers)...)
			if tc.want == "" {
				if err != nil || logs != "" {
					t.Fatalf("check: %v\n%s", err, logs)
				}
				return
			}
			if err == nil || !strings.Contains(logs, tc.want) || !strings.Contains(logs, "["+errcode.WorkerUnavailable+"]") {
				t.Fatalf("check: %v, want %q in:\n%s", err, tc.want, logs)
			}
		})
	}
}

func TestRestrictedExample(t *testing.T) {
	w := newRestrictedWorkers(t)
	worker := limited(w.restricted, "mount-api,init-kill,rename")
	build := func(layers string) (string, string, error) {
		args := []string{"build", "--syft=", "--cache", w.cache, "--output", filepath.Join(w.workspace, layers),
			"--id-map", "single", "--run-network", "none", "--layers", layers}
		if base := os.Getenv("BOMSCAN_E2E_BASE"); base != "" {
			args = append(args, "--build-arg", "BASE="+base)
		}
		_, logs, err := w.run(t, worker, append(args, "../../examples/restricted")...)
		data, _ := os.ReadFile(filepath.Join(w.workspace, layers, "sbom.cdx.json"))
		return string(data), logs, err
	}
	if _, logs, err := build("overlay"); err == nil || !strings.Contains(logs, "["+errcode.WorkerUnavailable+"]") || strings.Contains(logs, "stage ") {
		t.Fatalf("overlay did not fail before the build: %v\n%s", err, logs)
	}
	sbom, logs, err := build("copy")
	if err != nil || !strings.Contains(logs, "restricted example: RUN finished") {
		t.Fatalf("copy: %v\n%s", err, logs)
	}
	if !strings.Contains(sbom, "pkg:npm/restricted-example@1.0.0") {
		t.Fatalf("the SBOM lacks what RUN installed:\n%s", sbom)
	}
}

func TestRestrictedBuilds(t *testing.T) {
	w := newRestrictedWorkers(t)
	alpine := "alpine:3.22"
	if override := os.Getenv("BOMSCAN_E2E_BASE"); override != "" {
		alpine = override
	}
	// An override can name a mirror, which has the other images too.
	mirror := alpine[:strings.LastIndex(alpine, "/")+1]
	// Resolve the tag once. A cached digest needs no more registry requests, which
	// registries limit.
	first := w.build(t, nil, "FROM "+alpine+"\n")
	first.succeeded(t, kernel.MapHelpers, kernel.NetworkHost)
	repository, _, _ := strings.Cut(alpine[len(mirror):], "@")
	repository, _, _ = strings.Cut(repository, ":")
	alpine = mirror + repository + "@" + first.receipt.Build.Bases[alpine]
	single := func(t *testing.T, dockerfile string, options ...string) isolatedBuild {
		t.Helper()
		return w.build(t, w.restricted, dockerfile, append([]string{"--id-map", "single"}, options...)...)
	}

	t.Run("single builds the same Alpine packages as helpers", func(t *testing.T) {
		t.Parallel()
		dockerfile := "FROM " + alpine + " AS tools\nRUN apk add --no-cache tini\nFROM " + alpine +
			"\nCOPY --from=tools /sbin/tini /tini\nRUN apk add --no-cache jq\n"
		helpers := w.build(t, nil, dockerfile)
		helpers.succeeded(t, kernel.MapHelpers, kernel.NetworkHost)
		mapped := single(t, dockerfile)
		mapped.succeeded(t, kernel.MapSingle, kernel.NetworkHost)
		if strings.Contains(mapped.logs, "cached RUN") {
			t.Fatalf("single reused a snapshot with other owners:\n%s", mapped.logs)
		}
		if !slices.Equal(mapped.purls, helpers.purls) || !slices.ContainsFunc(mapped.purls, func(purl string) bool {
			return strings.HasPrefix(purl, "pkg:apk/alpine/jq@")
		}) {
			t.Fatalf("packages differ:\nsingle  %v\nhelpers %v", mapped.purls, helpers.purls)
		}
		if helpers.receipt.Build.RemappedOwners != nil || mapped.receipt.Build.RemappedOwners[alpine] < 1 {
			t.Fatalf("remapped owners: helpers %v, single %v", helpers.receipt.Build.RemappedOwners, mapped.receipt.Build.RemappedOwners)
		}
		// The base has /etc/shadow in group 42, which is another ID on disk only with helpers.
		owners := make(map[bool]int)
		shadows, err := filepath.Glob(filepath.Join(w.cache, "bases", "*", "root", "etc", "shadow"))
		if err != nil {
			t.Fatal(err)
		}
		for _, shadow := range shadows {
			if !strings.Contains(shadow, "bases/base-") {
				info, err := os.Lstat(shadow)
				if err != nil {
					t.Fatal(err)
				}
				owners[int(info.Sys().(*syscall.Stat_t).Gid) == os.Getgid()]++
			}
		}
		if owners[true] == 0 || owners[false] == 0 {
			t.Fatalf("unpacked bases with the caller's group: %d, with another: %d", owners[true], owners[false])
		}
		again := single(t, dockerfile)
		again.succeeded(t, kernel.MapSingle, kernel.NetworkHost)
		if !again.receipt.SBOM.Cached || !maps.Equal(again.receipt.Build.RemappedOwners, mapped.receipt.Build.RemappedOwners) {
			t.Fatalf("cached build recorded %+v", again.receipt)
		}
	})

	t.Run("single rejects other users", func(t *testing.T) {
		t.Parallel()
		accepted := "FROM " + alpine + "\nUSER root\nRUN true\nUSER 0:0\nCOPY --chown=root:root file /named\nCOPY --chown=0 file /numeric\n"
		single(t, accepted).succeeded(t, kernel.MapSingle, kernel.NetworkHost)
		for _, instruction := range []string{
			// The whole build above is cached, so these must not be a warm hit.
			"USER nobody", "USER 1000", "USER root:nobody",
			"COPY --chown=nobody file /other", "COPY --chown=1000 file /other", "COPY --chown=0:1000 file /other",
			"ADD --chown=1000 archive.tar.gz /other", "ADD --link --chown=1000 archive.tar.gz /other",
			"COPY --chown=1000 --parents file /other/", "COPY --chown=1000 <<EOF /other\ntext\nEOF",
			"RUN --mount=type=cache,target=/other,uid=1000 true",
		} {
			single(t, accepted+instruction+"\n").failed(t, errcode.UnmappedID, "line 7", "--id-map single")
		}
		single(t, "FROM "+alpine+" AS files\nFROM "+alpine+"\nCOPY --from=files --chown=1000 /etc/passwd /other\n").
			failed(t, errcode.UnmappedID, "line 3")
	})

	t.Run("single gives archives and copied images to root", func(t *testing.T) {
		t.Parallel()
		// One file in the archive has another owner. An explicit --chown is no remapping.
		image := mirror + "alpine:3.21"
		dockerfile := "FROM " + alpine + " AS files\nADD archive.tar.gz /files\nRUN test \"$(stat -c '%u %g' /files/tree/file)\" = '0 0'\n" +
			"FROM files\nADD --link archive.tar.gz /linked\nADD --chown=0 archive.tar.gz /owned\nCOPY --from=" + image + " /etc/shadow /shadow\n"
		first := single(t, dockerfile)
		first.succeeded(t, kernel.MapSingle, kernel.NetworkHost)
		if owners := first.receipt.Build.RemappedOwners; owners["ADD"] != 2 || owners[alpine] < 1 || owners[image] < 1 {
			t.Fatalf("remapped owners: %v", owners)
		}
		for _, options := range [][]string{nil, {"--verify"}} {
			again := single(t, dockerfile, options...)
			again.succeeded(t, kernel.MapSingle, kernel.NetworkHost)
			if !maps.Equal(again.receipt.Build.RemappedOwners, first.receipt.Build.RemappedOwners) {
				t.Fatalf("cached build %v recorded %v, want %v", options, again.receipt.Build.RemappedOwners, first.receipt.Build.RemappedOwners)
			}
		}
	})

	t.Run("single reports a failed user switch as a failed command", func(t *testing.T) {
		t.Parallel()
		single(t, "FROM "+alpine+"\nRUN su -s /bin/sh nobody -c true || exit 9\n").failed(t, errcode.RunFailed, "exit status 9")
		single(t, "FROM "+alpine+"\nRUN su -s /bin/sh nobody -c true || true\n").succeeded(t, kernel.MapSingle, kernel.NetworkHost)
	})

	t.Run("batch events carry the code", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM "+alpine+"\nUSER 1000\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		manifest := filepath.Join(dir, "batch.json")
		data := fmt.Sprintf(`{"schemaVersion":%q,"targets":[{"context":%q,"output":%q}]}`, batchManifestSchema, dir, filepath.Join(dir, "out"))
		if err := os.WriteFile(manifest, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := w.run(t, w.restricted, "build-batch", "--syft=", "--cache", w.cache, "--manifest", manifest, "--id-map", "single", "--run-network", "none")
		if err == nil || !strings.Contains(stdout, `"code":"unmapped-id"`) {
			t.Fatalf("batch: %v\n%s\n%s", err, stdout, stderr)
		}
		assertNoPublishedOutput(t, dir, filepath.Join(dir, "out"))
	})

	t.Run("direct installs Debian packages", func(t *testing.T) {
		t.Parallel()
		dockerfile := "FROM " + mirror + "debian:trixie-slim\nRUN apt-get update && apt-get install -y --no-install-recommends hello\n" +
			"USER nobody\nRUN test \"$(id -u)\" = 65534\n"
		b := w.build(t, w.ranged, dockerfile, "--id-map", "direct")
		b.succeeded(t, kernel.MapDirect, kernel.NetworkHost)
		if b.receipt.Build.RemappedOwners != nil || !slices.ContainsFunc(b.purls, func(purl string) bool {
			return strings.HasPrefix(purl, "pkg:deb/debian/hello@")
		}) {
			t.Fatalf("receipt %+v, packages %v", b.receipt.Build, b.purls)
		}
	})

	t.Run("a cache mount that failed to set up fails again", func(t *testing.T) {
		t.Parallel()
		// No ID range includes this user. The second build must not use what the first left behind.
		dockerfile := "FROM " + alpine + "\nRUN --mount=type=cache,target=/unmapped,uid=4294967294 true\n"
		for idMap, worker := range map[kernel.IDMap][]string{kernel.MapHelpers: nil, kernel.MapDirect: w.ranged} {
			for attempt := range 2 {
				b := w.build(t, worker, dockerfile, "--id-map", string(idMap))
				if b.err == nil || !strings.Contains(b.logs, "chown") {
					t.Fatalf("%s attempt %d: %v\n%s", idMap, attempt+1, b.err, b.logs)
				}
				assertNoPublishedOutput(t, filepath.Dir(b.output), b.output)
			}
		}
	})

	t.Run("RUN network", func(t *testing.T) {
		t.Parallel()
		server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer server.Close()
		for _, url := range []string{server.URL, "http://1.1.1.1/"} {
			dockerfile := "FROM " + alpine + "\nRUN wget -T 10 -q -O /dev/null " + url + "\n"
			single(t, dockerfile).succeeded(t, kernel.MapSingle, kernel.NetworkHost)
			single(t, dockerfile, "--run-network", "none").failed(t, errcode.RunFailed, "exit status 1")
			again := single(t, dockerfile)
			again.succeeded(t, kernel.MapSingle, kernel.NetworkHost)
			if !strings.Contains(again.logs, "cached RUN") {
				t.Fatalf("host network did not reuse its own snapshot:\n%s", again.logs)
			}
		}
		// The engine downloads for FROM and ADD, although RUN has no network.
		single(t, "FROM "+mirror+"alpine:3.21\nADD "+server.URL+"/download /download\nRUN test \"$(grep -c : /proc/net/dev)\" = 1\n"+
			"RUN (echo hello | nc -l -p 9999 &) && sleep 1 && nc 127.0.0.1 9999 </dev/null | grep hello\n",
			"--run-network", "none").succeeded(t, kernel.MapSingle, kernel.NetworkNone)

		mount := "FROM " + alpine + "\nRUN --mount=type=cache,target=/shared "
		single(t, mount+"touch /shared/from-host\n").succeeded(t, kernel.MapSingle, kernel.NetworkHost)
		single(t, mount+"test -e /shared/from-host\n").succeeded(t, kernel.MapSingle, kernel.NetworkHost)
		single(t, mount+"test ! -e /shared/from-host\n", "--run-network", "none").succeeded(t, kernel.MapSingle, kernel.NetworkNone)
	})

	t.Run("check-namespaces agrees with builds", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name    string
			worker  []string
			options []string
			want    string // Part of the expected failure, or "" for a usable worker.
		}{
			{"helpers", nil, nil, ""},
			{"helpers without network", nil, []string{"--run-network", "none"}, ""},
			{"helpers under no_new_privs", w.restricted, nil, "newuidmap"},
			{"single", w.restricted, []string{"--id-map", "single"}, ""},
			{"single without network", w.restricted, []string{"--id-map", "single", "--run-network", "none"}, ""},
			{"single without capabilities as root", limited(w.ranged, "capabilities"), []string{"--id-map", "single"}, "CAP_SETFCAP"},
			{"single without overlayfs", limited(w.restricted, "overlay"), []string{"--id-map", "single"}, "overlayfs"},
			{"single without devpts", limited(w.restricted, "devpts"), []string{"--id-map", "single"}, "/dev/pts"},
			{"single with denied network namespaces", limited(w.restricted, "network"), []string{"--id-map", "single", "--run-network", "none"}, "RUN namespaces"},
			{"single needs no network namespace for host", limited(w.restricted, "network"), []string{"--id-map", "single"}, ""},
			{"direct", w.ranged, []string{"--id-map", "direct"}, ""},
			{"direct without network", w.ranged, []string{"--id-map", "direct", "--run-network", "none"}, ""},
			{"direct without capabilities", w.restricted, []string{"--id-map", "direct"}, "CAP_SETUID, CAP_SETGID"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				_, logs, err := w.run(t, tc.worker, append([]string{"check-namespaces", "--cache", w.cache}, tc.options...)...)
				b := w.build(t, tc.worker, "FROM "+alpine+"\nRUN echo '"+tc.name+"'\n", tc.options...)
				if (err == nil) != (b.err == nil) {
					t.Fatalf("check: %v\n%s\nbuild: %v\n%s", err, logs, b.err, b.logs)
				}
				if tc.want == "" {
					if err != nil || logs != "" {
						t.Fatalf("check: %v\n%s", err, logs)
					}
					return
				}
				if err == nil || !strings.Contains(logs, tc.want) || !strings.Contains(logs, "["+errcode.WorkerUnavailable+"]") {
					t.Fatalf("check: %v, want %q in:\n%s", err, tc.want, logs)
				}
			})
		}
	})
}
