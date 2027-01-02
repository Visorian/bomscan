package rootfs

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/moby/patternmatcher"
	"golang.org/x/sys/unix"
)

type tarEntry struct {
	name, data, link string
	kind             byte
}

func archive(t *testing.T, entries ...tarEntry) func() (io.ReadCloser, error) {
	t.Helper()
	var buffer bytes.Buffer
	w := tar.NewWriter(&buffer)
	for _, entry := range entries {
		kind := entry.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		h := &tar.Header{Name: entry.name, Typeflag: kind, Linkname: entry.link,
			Mode: 0o755, Uid: os.Getuid(), Gid: os.Getgid()}
		if kind == tar.TypeReg {
			h.Size = int64(len(entry.data))
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data := buffer.Bytes()
	return func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
}

func applyLayer(ctx context.Context, f *FS, open func() (io.ReadCloser, error)) error {
	layer, err := stageLayer(ctx, f, open, nil)
	if err != nil {
		return err
	}
	defer layer.close()
	return layer.merge(ctx, f, nil)
}

func TestLayersRetainOnlySurvivingFiles(t *testing.T) {
	directory := t.TempDir()
	f, err := Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ctx := context.Background()
	base := archive(t,
		tarEntry{name: "dir/old", data: "builder-only"},
		tarEntry{name: "deleted", data: "old"},
	)
	if err := applyLayer(ctx, f, base); err != nil {
		t.Fatal(err)
	}
	upper := archive(t,
		tarEntry{name: "dir/new", data: "production"},
		tarEntry{name: "dir/.wh..wh..opq"},
		tarEntry{name: "deleted", data: "replacement"},
		tarEntry{name: ".wh.deleted"},
		tarEntry{name: "alias", kind: tar.TypeSymlink, link: "/dir"},
		tarEntry{name: "alias/through", data: "confined"},
		tarEntry{name: "hardlink", kind: tar.TypeLink, link: "dir/new"},
	)
	if err := applyLayer(ctx, f, upper); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"dir/new": "production", "deleted": "replacement", "dir/through": "confined", "hardlink": "production",
	} {
		got, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil || string(got) != want {
			t.Fatalf("%s = %q, %v; want %q", name, got, err, want)
		}
	}
	for _, name := range []string{"dir/old", ".wh.deleted", "dir/.wh..wh..opq"} {
		if _, err := os.Lstat(filepath.Join(directory, name)); !os.IsNotExist(err) {
			t.Fatalf("%s survived: %v", name, err)
		}
	}
	a, err := os.Stat(filepath.Join(directory, "dir/new"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.Stat(filepath.Join(directory, "hardlink"))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(a, b) {
		t.Fatal("hardlink was materialized as a different inode")
	}
}

func TestArchivesCannotWriteOutsideImageRoot(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(parent, "outside")
	if err := os.WriteFile(outside, []byte("untouched"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := applyLayer(context.Background(), f, archive(t,
		tarEntry{name: "escape", kind: tar.TypeSymlink, link: "../../outside"},
		tarEntry{name: "escape", data: "replaces link"},
		tarEntry{name: "absolute", kind: tar.TypeSymlink, link: "/confined"},
		tarEntry{name: "absolute/file", data: "inside image"},
	)); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(outside)
	if err != nil || string(got) != "untouched" {
		t.Fatalf("host file changed: %q, %v", got, err)
	}
	got, err = os.ReadFile(filepath.Join(root, "confined/file"))
	if err != nil || string(got) != "inside image" {
		t.Fatalf("absolute image symlink was not rooted: %q, %v", got, err)
	}
	for _, name := range []string{"../outside", ".wh..."} {
		err := applyLayer(context.Background(), f, archive(t, tarEntry{name: name, data: "bad"}))
		if err == nil {
			t.Fatalf("accepted unsafe archive path %q", name)
		}
	}
}

func TestCopyDirectoryContentsAndIgnoreReinclusion(t *testing.T) {
	source, dest := t.TempDir(), t.TempDir()
	for name, data := range map[string]string{
		"src/package.json": "production", "src/ignored/dead": "builder-only", "src/ignored/keep": "retained",
	} {
		full := filepath.Join(source, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(source, "src/link")); err != nil {
		t.Fatal(err)
	}
	matcher, err := patternmatcher.New([]string{"src/ignored", "!src/ignored/keep"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	hashInputs := func() string {
		t.Helper()
		inputs, err := OpenContext(source, matcher)
		if err != nil {
			t.Fatal(err)
		}
		defer inputs.Close()
		plan, err := inputs.Plan(ctx, Sources{Paths: []string{"src"}})
		if err != nil {
			t.Fatal(err)
		}
		return plan.Digest
	}
	before := hashInputs()
	if err := Copy(ctx, source, dest, Sources{Paths: []string{"src"}}, "/app/", CopyOptions{UID: os.Getuid(), GID: os.Getgid()}, matcher); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"app/package.json", "app/ignored/keep"} {
		if _, err := os.Stat(filepath.Join(dest, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"app/src", "app/ignored/dead"} {
		if _, err := os.Lstat(filepath.Join(dest, name)); !os.IsNotExist(err) {
			t.Fatalf("unexpected copy result %s: %v", name, err)
		}
	}
	if link, err := os.Readlink(filepath.Join(dest, "app/link")); err != nil || link != "/etc/passwd" {
		t.Fatalf("symlink = %q, %v", link, err)
	}
	if err := os.WriteFile(filepath.Join(source, "src/ignored/dead"), []byte("changed ignored file"), 0o644); err != nil {
		t.Fatal(err)
	}
	after := hashInputs()
	if after != before {
		t.Fatalf("ignored file invalidated copy hash: %s -> %s", before, after)
	}
	if err := os.Chmod(filepath.Join(source, "src/package.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	after = hashInputs()
	if after == before {
		t.Fatalf("file mode did not invalidate copy hash: %s", after)
	}
}

func TestCopyPreservesHardlinksAndRejectsTraversal(t *testing.T) {
	source, dest := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(source, "first"), []byte("content"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(source, "first"), filepath.Join(source, "second")); err != nil {
		t.Fatal(err)
	}
	if err := Copy(context.Background(), source, dest, Sources{Paths: []string{"*"}}, "/bin/", CopyOptions{UID: -1, GID: -1}, nil); err != nil {
		t.Fatal(err)
	}
	a, err := os.Stat(filepath.Join(dest, "bin/first"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.Stat(filepath.Join(dest, "bin/second"))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(a, b) || a.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		t.Fatal("copy lost hardlink identity or file ownership")
	}
	err = Copy(context.Background(), source, dest, Sources{Paths: []string{"../outside"}}, "/bad", CopyOptions{UID: -1, GID: -1}, nil)
	if err == nil || !strings.Contains(err.Error(), "traverses") {
		t.Fatalf("traversal was not rejected: %v", err)
	}
}

// Mirrors BuildKit's testCopySymlinks: dockerfile2llb sets FollowSymlinks, so a source that is
// itself a symlink is copied as its target under the link's name; nested links stay links.
func TestCopyFollowsSourceSymlinks(t *testing.T) {
	parent := t.TempDir()
	source, dest := filepath.Join(parent, "source"), t.TempDir()
	for name, data := range map[string]string{
		"bar": "bar-contents", "sub/lfile": "lfile-contents", "sub/subfile": "subfile-contents",
		"sub/baz": "baz-contents", "opt/dir/file": "dir-contents", "opt/file": "file-contents",
		"inside": "confined-contents",
	} {
		full := filepath.Join(source, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(parent, "inside"), []byte("host-contents"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"foo": "bar", "sub/l0": "subfile", "sub/l1": "second", "sub/second": "baz",
		"opt/link": "/opt/dir", "opt/flink": "file", "opt/dir/nested": "file", "opt/escape": "../../inside",
	} {
		if err := os.Symlink(target, filepath.Join(source, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dest, "context"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	inputs, err := OpenContext(source, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer inputs.Close()
	for _, c := range []struct {
		sources     []string
		destination string
	}{
		{[]string{"foo"}, "/"}, {[]string{"sub/l*"}, "/alllinks/"},
		{[]string{"opt/link"}, "/dst"}, {[]string{"/opt/flink"}, "/dstfile"}, {[]string{"opt/escape"}, "/escaped"},
	} {
		if err := Copy(ctx, source, dest, Sources{Paths: c.sources}, c.destination, CopyOptions{UID: -1, GID: -1}, nil); err != nil {
			t.Fatal(err)
		}
		plan, err := inputs.Plan(ctx, Sources{Paths: c.sources})
		if err != nil {
			t.Fatal(err)
		}
		if err := plan.Copy(ctx, filepath.Join(dest, "context"), c.destination, CopyOptions{UID: -1, GID: -1}); err != nil {
			t.Fatal(err)
		}
	}
	for _, root := range []string{dest, filepath.Join(dest, "context")} {
		for name, want := range map[string]string{
			"foo": "bar-contents", "alllinks/l0": "subfile-contents", "alllinks/lfile": "lfile-contents",
			"alllinks/l1": "baz-contents", "dst/file": "dir-contents", "dstfile": "file-contents",
			"escaped": "confined-contents",
		} {
			full := filepath.Join(root, name)
			info, err := os.Lstat(full)
			if err != nil || !info.Mode().IsRegular() {
				t.Fatalf("%s is not a regular file: %v, %v", full, info, err)
			}
			if got, err := os.ReadFile(full); err != nil || string(got) != want {
				t.Fatalf("%s = %q, %v; want %q", full, got, err, want)
			}
		}
		if link, err := os.Readlink(filepath.Join(root, "dst/nested")); err != nil || link != "file" {
			t.Fatalf("nested symlink = %q, %v", link, err)
		}
	}
}

func TestCopyFromLayersSharedBase(t *testing.T) {
	base, top, upper, want := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	for _, root := range []string{base, want} {
		if err := os.Mkdir(filepath.Join(root, "app"), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	// A previous COPY may already have linked a file to a visible base inode.
	original := filepath.Join(base, "original")
	if err := os.WriteFile(original, []byte("package"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(top, "deps"), 0o750); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"package", "alias"} {
		if err := os.Link(original, filepath.Join(top, "deps", name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("package", filepath.Join(top, "deps", "link")); err != nil {
		t.Fatal(err)
	}
	sources := []string{"/deps"}
	if err := Copy(t.Context(), top, want, Sources{Paths: sources}, "/app/out", CopyOptions{UID: -1, GID: -1}, nil); err != nil {
		t.Fatal(err)
	}
	if err := CopyFromLayers(t.Context(), []string{top, base}, []string{base}, upper, sources, "/app/out", -1, -1, false); err != nil {
		t.Fatal(err)
	}
	expected, err := Digest(t.Context(), want)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Digest(t.Context(), upper); err != nil || got != expected {
		t.Fatalf("copied tree digest = %v, %v, want %v", got, err, expected)
	}
	if err := os.WriteFile(filepath.Join(upper, "app/out/alias"), []byte("changed"), 0o755); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(upper, "app/out/link")); err != nil || string(data) != "changed" {
		t.Fatalf("lost link within the copy: %q, %v", data, err)
	}
	if data, err := os.ReadFile(original); err != nil || string(data) != "package" {
		t.Fatalf("copy altered the shared base: %q, %v", data, err)
	}
}

func TestCopyFromLayersSharedBaseRequiresFreshTree(t *testing.T) {
	for _, dir := range []string{"deps", "out"} {
		t.Run(dir, func(t *testing.T) {
			base, top := t.TempDir(), t.TempDir()
			if err := os.Mkdir(filepath.Join(top, "deps"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(base, dir), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(base, dir, "existing"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			err := CopyFromLayers(t.Context(), []string{top, base}, []string{base}, t.TempDir(), []string{"/deps"}, "/out", -1, -1, false)
			if !errors.Is(err, ErrFallbackCopy) {
				t.Fatalf("expected mounted copy when /%s has lower entries, got %v", dir, err)
			}
		})
	}
	t.Run("symlink parent", func(t *testing.T) {
		base, top := t.TempDir(), t.TempDir()
		if err := os.Mkdir(filepath.Join(top, "deps"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/srv", filepath.Join(base, "app")); err != nil {
			t.Fatal(err)
		}
		err := CopyFromLayers(t.Context(), []string{top, base}, []string{base}, t.TempDir(), []string{"/deps"}, "/app/out", -1, -1, false)
		if !errors.Is(err, ErrFallbackCopy) {
			t.Fatalf("expected mounted copy through destination symlink, got %v", err)
		}
	})
}

func TestCopyOfASocket(t *testing.T) {
	source := t.TempDir()
	if err := errors.Join(
		unix.Mknod(filepath.Join(source, "socket"), unix.S_IFSOCK|0o600, 0),
		unix.Mkfifo(filepath.Join(source, "pipe"), 0o600),
	); err != nil {
		t.Fatal(err)
	}
	inputs, err := OpenContext(source, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer inputs.Close()
	options := CopyOptions{UID: -1, GID: -1}
	stage := func(name string) error {
		return Copy(t.Context(), source, t.TempDir(), Sources{Paths: []string{name}}, "/out", options, nil)
	}
	layers := func(name string) error {
		return CopyFromLayers(t.Context(), []string{source}, nil, t.TempDir(), []string{name}, "/out", -1, -1, false)
	}
	buildContext := func(name string) error {
		plan, err := inputs.Plan(t.Context(), Sources{Paths: []string{name}})
		if err != nil {
			return err
		}
		return plan.Copy(t.Context(), t.TempDir(), "/out", options)
	}
	for _, tc := range []struct {
		name, file, want string
		copy             func(string) error
	}{
		{"stage", "socket", "does not exist", stage},
		{"layers", "socket", "does not exist", layers},
		{"build context", "socket", "unsupported source file mode", buildContext},
		{"pipe in a stage", "pipe", "unsupported source file mode", stage},
	} {
		if err := tc.copy(tc.file); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestWildcardDirectoryBesideOtherFiles(t *testing.T) {
	source, dest := t.TempDir(), t.TempDir()
	if err := errors.Join(
		os.Mkdir(filepath.Join(source, "app"), 0o755),
		os.WriteFile(filepath.Join(source, "app", "package.json"), nil, 0o644),
		os.WriteFile(filepath.Join(source, "README.md"), nil, 0o644),
		os.Symlink("README.md", filepath.Join(source, "link")),
		unix.Mknod(filepath.Join(source, "socket"), unix.S_IFSOCK|0o600, 0),
	); err != nil {
		t.Fatal(err)
	}
	if err := Copy(t.Context(), source, dest, Sources{Paths: []string{"/*/package.json"}}, "/out/", CopyOptions{UID: -1, GID: -1}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "out", "package.json")); err != nil {
		t.Error(err)
	}
}

func TestCopyFromLayersRejectsLowerLayerSymlinkEscape(t *testing.T) {
	hostSecretDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(hostSecretDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostSecretDir, "sub", "id_ed25519"), []byte("HOST-SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Upper layer L0 has real directory app/sub with an innocent file.
	l0 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(l0, "app", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l0, "app", "sub", "legit.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Lower layer L1 has symlink app -> hostSecretDir.
	l1 := t.TempDir()
	if err := os.Symlink(hostSecretDir, filepath.Join(l1, "app")); err != nil {
		t.Fatal(err)
	}

	upper := t.TempDir()
	dstBase := t.TempDir()
	err := CopyFromLayers(context.Background(), []string{l0, l1}, []string{dstBase}, upper, []string{"/app/sub"}, "/loot/", -1, -1, true)
	if err != nil && !errors.Is(err, ErrFallbackCopy) {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, statErr := os.Lstat(filepath.Join(upper, "loot", "id_ed25519")); !os.IsNotExist(statErr) {
		t.Fatalf("SECURITY ESCAPE: host secret leaked into upper snapshot: %v", statErr)
	}
	if err == nil {
		got, readErr := os.ReadFile(filepath.Join(upper, "loot", "legit.txt"))
		if readErr != nil || string(got) != "ok" {
			t.Fatalf("legit file missing: %q, %v", got, readErr)
		}
	}

	// A source layer already visible in the destination needs the mounted copy.
	overlapUpper := t.TempDir()
	if err := CopyFromLayers(context.Background(), []string{l0}, []string{l0}, overlapUpper, []string{"/app/sub"}, "/copy/", -1, -1, true); !errors.Is(err, ErrFallbackCopy) {
		t.Fatalf("expected ErrFallbackCopy for overlapping layers, got %v", err)
	}
}

func TestDirExistsInLayersRespectsOpaqueAndSymlinks(t *testing.T) {
	hostDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(hostDir, "x"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Case 1: opaque upper /app hides lower /app/x.
	l0 := t.TempDir()
	l1 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(l0, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(l1, "app", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Lsetxattr(filepath.Join(l0, "app"), "user.overlay.opaque", []byte("y"), 0); err != nil {
		if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) {
			t.Skip("filesystem does not support user xattrs")
		}
		t.Fatal(err)
	}
	if DirExistsInLayers([]string{l0, l1}, "/app/x") {
		t.Fatal("DirExistsInLayers ignored opaque directory on /app")
	}

	// Case 2: lower symlink /link -> hostDir must NOT be followed for /link/x.
	l2 := t.TempDir()
	if err := os.Symlink(hostDir, filepath.Join(l2, "link")); err != nil {
		t.Fatal(err)
	}
	if DirExistsInLayers([]string{l2}, "/link/x") {
		t.Fatal("DirExistsInLayers traversed symlink into host filesystem")
	}
}

func TestCopyModePreservesLinksAndExistingDirectories(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(src, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "sub/tool"), []byte("tool"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/keep", filepath.Join(src, "symlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, "keep"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dst, "existing"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/existing", filepath.Join(dst, "bin")); err != nil {
		t.Fatal(err)
	}
	mode := os.FileMode(0751) | os.ModeSetgid
	opts := CopyOptions{UID: -1, GID: -1, Mode: &mode}
	if err := Copy(t.Context(), src, dst, Sources{Paths: []string{"."}}, "/bin/new/", opts, nil); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]os.FileMode{
		"existing": 0700, "existing/new": 0751, "existing/new/sub": mode, "existing/new/sub/tool": mode, "keep": 0600,
	} {
		info, err := os.Stat(filepath.Join(dst, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode() &^ os.ModeType; got != want {
			t.Errorf("%s mode = %s, want %s", name, got, want)
		}
	}
	if target, err := os.Readlink(filepath.Join(dst, "existing/new/symlink")); err != nil || target != "/keep" {
		t.Fatalf("copied symlink = %q, %v", target, err)
	}
}

// COPY scripts/ /tmp/ must not take away the permissions other steps need there.
func TestCopyKeepsTheSourceDirectoryModeOut(t *testing.T) {
	source := t.TempDir()
	if err := os.MkdirAll(filepath.Join(source, "scripts", "private"), 0o700); err != nil {
		t.Fatal(err)
	}
	copies := map[string]func(lower, upper, destination string) error{
		"mounted": func(lower, _, destination string) error {
			return Copy(t.Context(), source, lower, Sources{Paths: []string{"scripts"}}, destination, CopyOptions{UID: -1, GID: -1}, nil)
		},
		"layers": func(lower, upper, destination string) error {
			return CopyFromLayers(t.Context(), []string{source}, []string{lower}, upper, []string{"scripts"}, destination, -1, -1, false)
		},
	}
	for name, copyTo := range copies {
		t.Run(name, func(t *testing.T) {
			lower, upper := t.TempDir(), t.TempDir()
			existing := filepath.Join(lower, "tmp")
			if err := os.Mkdir(existing, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(existing, 0o777|os.ModeSticky); err != nil {
				t.Fatal(err)
			}
			for destination, want := range map[string]os.FileMode{"/tmp/": 0o777 | os.ModeSticky, "/new": 0o755} {
				if err := copyTo(lower, upper, destination); err != nil {
					t.Fatal(err)
				}
				root := lower
				if name == "layers" {
					root = upper
				}
				for directory, want := range map[string]os.FileMode{destination: want, filepath.Join(destination, "private"): 0o700} {
					info, err := os.Stat(filepath.Join(root, directory))
					if err != nil {
						t.Fatal(err)
					}
					if got := info.Mode() &^ os.ModeDir; got != want {
						t.Errorf("%s has mode %v, want %v", directory, got, want)
					}
				}
			}
		})
	}
}
