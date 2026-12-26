package main

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/errcode"
	"github.com/Visorian/bomscan/engine/internal/kernel"
	"golang.org/x/sys/unix"
)

// boundedStep is the program of a RUN. It installs the package name, but as "inspect" only
// after it checked what it can reach and wrote to places.
func boundedStep(name string, places []string) error {
	if name != "plain" {
		if err := inspect(places); err != nil {
			return err
		}
	}
	directory := filepath.Join("/app/node_modules", name)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(directory, "package.json"), fmt.Appendf(nil, `{"name":%q,"version":"1.0.0"}`, name), 0o644)
}

func inspect(places []string) error {
	var wrong []error
	expect := func(ok bool, format string, args ...any) {
		if !ok {
			wrong = append(wrong, fmt.Errorf(format, args...))
		}
	}
	expect(os.Getpid() == 1, "runs as PID %d", os.Getpid())
	var root unix.Stat_t
	if err := unix.Lstat("/", &root); err != nil {
		return err
	}
	if err := filepath.WalkDir("/", func(name string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		var stat unix.Stat_t
		if err := unix.Lstat(name, &stat); err != nil {
			return err
		}
		device := slices.Contains([]string{"/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"}, name)
		expect(device || stat.Dev == root.Dev || name == "/read-only", "%s is on another filesystem", name)
		return nil
	}); err != nil {
		return err
	}
	entries, err := os.ReadDir("/proc")
	expect(err == nil && len(entries) == 0, "/proc has %d entries, %v", len(entries), err)
	resolv, err := os.ReadFile("/etc/resolv.conf")
	expect(err == nil && len(resolv) == 0, "/etc/resolv.conf has %d bytes, %v", len(resolv), err)
	for _, name := range []string{"/proc/file", "/dev/stderr", "/etc/resolv.conf", "/read-only/file"} {
		expect(os.WriteFile(name, nil, 0o644) != nil, "can write %s", name)
	}
	for _, place := range places {
		name := filepath.Join(place, "file")
		expect(errors.Join(os.WriteFile(name, []byte("text"), 0o644), os.Remove(name)) == nil, "cannot write %s", name)
	}
	expect(errors.Is(unix.Mount("tmpfs", "/app", "tmpfs", 0, ""), unix.EPERM), "can mount")
	child := exec.Command("/step", "__step", "child")
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNS}
	expect(errors.Is(child.Run(), unix.EPERM), "can create a user namespace")
	return errors.Join(wrong...)
}

func TestBoundedBuilds(t *testing.T) {
	w := newRestrictedWorkers(t)
	worker := limited(w.restricted, "mount-api,init-kill,rename,devpts,procfs")
	unbounded := []string{"--id-map", "single", "--run-network", "none", "--layers", "copy"}
	bounded := append(slices.Clone(unbounded), "--bounded")
	if _, logs, err := w.run(t, worker, append([]string{"check-namespaces", "--cache", w.cache}, unbounded...)...); err == nil || !strings.Contains(logs, "mount /proc") {
		t.Fatalf("control: %v, want a refused procfs\n%s", err, logs)
	}
	if _, logs, err := w.run(t, worker, append([]string{"check-namespaces", "--cache", w.cache}, bounded...)...); err != nil || logs != "" {
		t.Fatalf("check: %v\n%s", err, logs)
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	step, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	build := func(t *testing.T, worker []string, dockerfile string, options ...string) isolatedBuild {
		t.Helper()
		dir := t.TempDir()
		for name, data := range map[string][]byte{"Dockerfile": []byte(dockerfile), "step": step} {
			if err := os.WriteFile(filepath.Join(dir, name), data, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		return w.buildContext(t, worker, dir, options...)
	}
	const base = "FROM scratch AS base\nCOPY step /step\n"

	t.Run("targets", func(t *testing.T) {
		dockerfile := base +
			"FROM base AS alpha-tools\nRUN [\"/step\", \"__step\", \"alpha\", \"/\", \"/dev\", \"/dev/shm\"]\n" +
			"FROM scratch AS alpha\nCOPY --from=alpha-tools /app /app\n" +
			"FROM base AS beta-tools\nRUN --mount=type=tmpfs,target=/more --mount=type=tmpfs,target=/more/below --mount=type=cache,target=/cache" +
			" --mount=type=bind,target=/read-only --mount=type=bind,from=base,target=/writable,rw" +
			" [\"/step\", \"__step\", \"beta\", \"/\", \"/dev/shm\", \"/more\", \"/more/below\", \"/cache\", \"/writable\"]\n" +
			"FROM scratch AS beta\nCOPY --from=beta-tools /app /app\n"
		for _, target := range []string{"alpha", "beta"} {
			for _, cached := range []bool{false, true} {
				b := build(t, worker, dockerfile, append(slices.Clone(bounded), "--target", target)...)
				b.succeeded(t, kernel.MapSingle, kernel.NetworkNone)
				if !b.receipt.Build.Bounded || b.receipt.SBOM.Cached != cached {
					t.Fatalf("%s: receipt %+v, want bounded and cached %t", target, b.receipt, cached)
				}
				if want := []string{"pkg:npm/" + target + "@1.0.0"}; !slices.Equal(b.purls, want) {
					t.Fatalf("%s: packages %v, want %v", target, b.purls, want)
				}
			}
		}
		if left, err := filepath.Glob(filepath.Join(w.cache, "work", "*")); err != nil || len(left) != 0 {
			t.Fatalf("builds left %v, %v", left, err)
		}
	})

	t.Run("shares no snapshots", func(t *testing.T) {
		// The first COPY keeps the snapshots of the other subtests out of this one.
		dockerfile := "FROM scratch\nCOPY Dockerfile /\nCOPY step /step\nRUN [\"/step\", \"__step\", \"plain\"]\n"
		for _, options := range [][]string{unbounded, bounded} {
			b := build(t, w.restricted, dockerfile, options...)
			b.succeeded(t, kernel.MapSingle, kernel.NetworkNone)
			if strings.Contains(b.logs, "\n  cached ") || b.receipt.Build.Bounded != slices.Contains(options, "--bounded") {
				t.Fatalf("%v: bounded %t\n%s", options, b.receipt.Build.Bounded, b.logs)
			}
		}
	})

	t.Run("rejections", func(t *testing.T) {
		var requests atomic.Int64
		server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
		defer server.Close()
		for _, tc := range []struct{ dockerfile, want string }{
			{"FROM alpine:3.22\n", `cannot use the image "alpine:3.22"`},
			{"FROM scratch\nARG URL=" + server.URL + "/file\nADD $URL /file\n", "line 3 ADD: --bounded cannot download"},
			{base + "ARG TYPE=secret\nRUN --mount=type=$TYPE,id=token [\"/step\", \"__step\", \"plain\"]\n", "line 4 RUN: --bounded has no secret mounts"},
			{base + "ARG SIZE=1m\nRUN --mount=type=tmpfs,target=/more,size=$SIZE [\"/step\", \"__step\", \"plain\"]\n", "line 4 RUN: --bounded cannot limit the tmpfs at /more"},
		} {
			build(t, worker, tc.dockerfile, bounded...).failed(t, errcode.BoundedUnsupported, tc.want)
		}
		if requests.Load() != 0 {
			t.Errorf("a bounded build sent %d requests", requests.Load())
		}
		build(t, worker, base+"RUN [\"/missing\"]\n", bounded...).failed(t, errcode.RunFailed)
	})
}
