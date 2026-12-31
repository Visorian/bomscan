//go:build linux

package shim

import (
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func TestMain(m *testing.M) {
	// Support testing the generated ELF64 trampoline executing our test binary.
	if len(os.Args) >= 4 && os.Args[1] == "__shim" && os.Args[2] == "started" {
		payload, _ := json.Marshal(os.Args[3:])
		fmt.Println(string(payload))
		os.Exit(0)
	}
	// The shims replace their own process, so tests run them in a child.
	if len(os.Args) >= 3 && os.Args[1] == "__shim" && (os.Args[2] == "cargo" || os.Args[2] == rustcWrapper || os.Args[2] == "go") {
		if err := Exec(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestGoStubWorkspaceMatchesBuild(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("CGO_ENABLED", "0")
	t.Setenv("GOOS", "linux")
	t.Setenv("GOARCH", "amd64")
	t.Setenv("GOFLAGS", "-trimpath")
	t.Setenv(EnvRunID, RunID(1, 7))
	t.Setenv("GOWORK", filepath.Join(dir, "go.work"))
	for name, content := range map[string]string{
		"go.work":     "go 1.22\nuse (\n ./lib\n ./app\n)\n",
		"lib/go.mod":  "module example.org/lib\ngo 1.22\n",
		"lib/lib.go":  "package lib\nfunc Value() int { return 42 }\n",
		"app/go.mod":  "module example.org/app\ngo 1.22\n",
		"app/main.go": "package main\nimport \"example.org/lib\"\nfunc main() { println(lib.Value()) }\n",
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	args := []string{"build", "-buildvcs=false", "-o", "real", "-mod=readonly", "-ldflags", "-s -w", "./app"}
	if out, err := exec.Command("go", args...).CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	args[3] = "stub"
	if ok, err := tryGoBuildStub("go", args); err != nil || !ok {
		t.Fatalf("go stub: handled=%t err=%v", ok, err)
	}
	read := func(path string) *debug.BuildInfo {
		t.Helper()
		info, err := buildinfo.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	got, want := read("stub"), read("real")
	if got.Main != want.Main || !reflect.DeepEqual(got.Deps, want.Deps) {
		t.Fatalf("stub modules differ from go build:\n%s\nwant:\n%s", got, want)
	}

	compareSharedGoStub(t, GoBuild{
		Args:      append([]string{"build", "-trimpath"}, args[1:]...),
		GoVersion: want.GoVersion,
		GOOS:      "linux", GOARCH: "amd64", CGOEnabled: "0",
		WorkDir: dir, RunID: RunID(1, 7),
	})
}

// toolPath returns a PATH with only the named tools, so that no ELF reader of the host
// is on it.
func toolPath(t *testing.T, names ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range names {
		found, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(found, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestGoStubForDynamicPrograms(t *testing.T) {
	implicitModule(t, "example.org/tool")
	t.Setenv("PATH", toolPath(t, "go", "git"))
	for name, content := range map[string]string{"cgo.go": "//go:build cgo\npackage main\nimport _ \"example.org/tool/lib\"\n", "lib/lib.go": "package lib\n"} {
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	setting := func(name, key string) string {
		t.Helper()
		info, err := buildinfo.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range info.Settings {
			if s.Key == key {
				return s.Value
			}
		}
		return ""
	}
	for _, cgo := range []string{"0", "1"} {
		t.Setenv("CGO_ENABLED", cgo)
		for _, mode := range []string{"exe", "pie"} {
			name := mode + cgo
			if ok, err := tryGoBuildStub("go", []string{"build", "-buildmode=" + mode, "-o", name}); !ok || err != nil {
				t.Fatalf("go stub: handled=%t err=%v", ok, err)
			}
			if got := [2]string{setting(name, "CGO_ENABLED"), setting(name, "-buildmode")}; got != [2]string{cgo, mode} {
				t.Errorf("stub of a program with cgo %s and mode %s reports %v", cgo, mode, got)
			}
		}
	}
	if ok, err := tryGoBuildStub("go", []string{"build", "-buildmode=pie"}); !ok || err != nil {
		t.Fatalf("go stub without an output path: handled=%t err=%v", ok, err)
	}
	if ok, err := tryGoBuildStub("go", []string{"build", "-buildmode=c-shared", "-o", "lib.so"}); ok || err != nil {
		t.Fatalf("stub for a shared library: handled=%t err=%v", ok, err)
	}

	// Tags change the version that cmd/go derives.
	if out, err := exec.Command("git", "update-ref", "refs/tags/v1.0.0", "HEAD").CombinedOutput(); err != nil {
		t.Fatalf("git update-ref: %v\n%s", err, out)
	}
	if ok, err := tryGoBuildStub("go", []string{"build", "-o", "tagged"}); ok || err != nil {
		t.Fatalf("stub guessed a version in a tagged repository: handled=%t err=%v", ok, err)
	}

	// A reader that is not the shim would list no libraries.
	reader := t.TempDir()
	if err := os.WriteFile(filepath.Join(reader, "readelf"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", os.Getenv("PATH")+":"+reader)
	args := []string{"build", "-buildvcs=false", "-o", "read"}
	if ok, err := tryGoBuildStub("go", args); ok || err != nil {
		t.Fatalf("stub although a reader would see it: handled=%t err=%v", ok, err)
	}
	t.Setenv("CGO_ENABLED", "0")
	if ok, err := tryGoBuildStub("go", args); !ok || err != nil {
		t.Fatalf("a static program has no libraries to list: handled=%t err=%v", ok, err)
	}
}

func TestBypassesReaders(t *testing.T) {
	shims := []string{"ldd", "readelf"}
	for command, want := range map[string]bool{
		"go build -o app . && ldd app":                         false,
		"make && /usr/bin/x86_64-linux-gnu-readelf -d app":     true,
		"x86_64-linux-gnu-readelf -d app":                      true,
		"/lib/ld-musl-x86_64.so.1 --list app":                  true,
		"apk add upx && upx app":                               true,
		"PATH=/usr/bin ldd app":                                true,
		"env -i ldd app":                                       true,
		"/bin/bash -lc ldd app":                                true,
		"/bin/bash -ec ldd app":                                false,
		"PATH=/usr/bin app":                                    false,
		"mkdir builddir && go build -o builddir/app ./cmd/app": false,
	} {
		if got := BypassesReaders(command, shims); got != want {
			t.Errorf("%q: %t", command, got)
		}
	}
}

// Go gives the flags of a build their values only after "=" if they can stand alone.
func TestGoStubReadsFlagsLikeGo(t *testing.T) {
	implicitModule(t, "example.org/tool")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	if err := os.MkdirAll("other", 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"go.mod":       "module example.org/tool\ngo 1.22\nrequire example.org/other v1.0.0\nreplace example.org/other => ./other\n",
		"extra.go":     "//go:build extra\npackage main\nimport _ \"example.org/other\"\n",
		"other/go.mod": "module example.org/other\ngo 1.22\n",
		"other/lib.go": "package other\n",
	} {
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		flags []string
		stub  bool
	}{
		{[]string{"-buildvcs", "-tags=extra"}, true},
		{[]string{"-buildvcs=0", "-tags", "extra"}, true},
		{[]string{"-buildvcs=", "-trimpath=T", "-tags=extra"}, true},
		{[]string{"-buildvcs", "-n"}, false},
		{[]string{"-buildvcs=maybe"}, false},
		{[]string{"-trimpath=maybe"}, false},
		{[]string{"-ldflags=-s", "-tags=extra"}, true},
		{[]string{"-ldflags", "-s -X runtime.buildVersion=go1.2.3"}, false},
	} {
		if err := errors.Join(os.RemoveAll("stub"), os.RemoveAll("real")); err != nil {
			t.Fatal(err)
		}
		args := func(output string) []string {
			return append(append([]string{"build"}, tc.flags...), "-o", output, ".")
		}
		if ok, err := tryGoBuildStub("go", args("stub")); ok != tc.stub || err != nil {
			t.Errorf("%v: handled=%t err=%v", tc.flags, ok, err)
			continue
		}
		if !tc.stub {
			continue
		}
		got, err := buildinfo.ReadFile("stub")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove("stub"); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("go", args("real")...).CombinedOutput(); err != nil {
			t.Fatalf("go build: %v\n%s", err, out)
		}
		want, err := buildinfo.ReadFile("real")
		if err != nil {
			t.Fatal(err)
		}
		if len(want.Deps) != 1 || got.Main != want.Main || !reflect.DeepEqual(got.Deps, want.Deps) {
			t.Errorf("%v: stub differs from go build:\n%s\nwant:\n%s", tc.flags, got, want)
		}
	}
	// The same program can have another name, and a restricted mode.
	if err := errors.Join(os.RemoveAll("stub"), os.WriteFile("other-name", nil, 0o600), os.Link("other-name", "stub")); err != nil {
		t.Fatal(err)
	}
	if ok, err := tryGoBuildStub("go", []string{"build", "-buildvcs=false", "-o", "stub", "."}); !ok || err != nil {
		t.Errorf("existing file: handled=%t err=%v", ok, err)
	}
	if old, err := os.Stat("other-name"); err != nil || old.Size() != 0 {
		t.Errorf("wrote through a hard link: %v, %v", old, err)
	}
	if stub, err := os.Stat("stub"); err != nil || stub.Mode()&0o100 == 0 {
		t.Errorf("kept the mode of the old file: %v, %v", stub, err)
	}
	if err := errors.Join(os.Remove("stub"), os.Symlink("other-name", "stub")); err != nil {
		t.Fatal(err)
	}
	if ok, err := tryGoBuildStub("go", []string{"build", "-buildvcs=false", "-o", "stub", "."}); !ok || err != nil {
		t.Errorf("symlink: handled=%t err=%v", ok, err)
	}
	if old, err := os.Stat("other-name"); err != nil || old.Size() != 0 {
		t.Errorf("wrote through a symlink: %v, %v", old, err)
	}
	if stub, err := os.Lstat("stub"); err != nil || !stub.Mode().IsRegular() {
		t.Errorf("kept the symlink: %v, %v", stub, err)
	}
	// Go takes a flag after a package for another package.
	if ok, err := tryGoBuildStub("go", []string{"build", ".", "-o", "stub"}); ok || err != nil {
		t.Errorf("flag after a package: handled=%t err=%v", ok, err)
	}
	t.Setenv("GOEXPERIMENT", "boringcrypto")
	if ok, err := tryGoBuildStub("go", []string{"build", "-buildvcs=false", "-o", "stub", "."}); ok || err != nil {
		t.Errorf("a stub has the Go version without the experiment: handled=%t err=%v", ok, err)
	}
}

// Exec replaces a shim, so the tool that it starts tells whether the shim reported a stub.
func TestReadersReportStubs(t *testing.T) {
	stub, err := encodeStubELF(".dep-v0", nil, EngineMountPath, RunID(1, 2), "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, data := range map[string][]byte{"below/stub": stub, "other": []byte("\x7fELF")} {
		if err := errors.Join(os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0o755), os.WriteFile(filepath.Join(dir, name), data, 0o755)); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "below/fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		reader, arg string
		want        bool
	}{
		{"ldd", "below/stub", true}, {"ldd", "other", false}, {"ldd", "missing", false}, {"ldd", "below/fifo", false},
		{"ldd", "below", false}, {"scanelf", "below", true}, {"scanelf", "other", false},
	} {
		if err := inspect(tc.reader, filepath.Join(dir, tc.arg)); (err != nil) != tc.want {
			t.Errorf("%s %s: %v", tc.reader, tc.arg, err)
		}
	}
	// Outside of a RUN, a report is an error.
	for arg, want := range map[string]bool{
		"-p": true, "-l": true, "-Rp": true, "-qlB": true, "-f": true, "--path": true, "--ldpath": true, "--from=list": true,
		"-R": false, "-F%p": false, "-qF%p": false, "-n": false, "--needed": false, "--format=%p": false, "--recursive": false, "-": false,
	} {
		if err := inspect("scanelf", arg); (err != nil) != want {
			t.Errorf("scanelf %s: %v", arg, err)
		}
		if err := inspect("ldd", arg); err != nil {
			t.Errorf("ldd %s: %v", arg, err)
		}
	}
}

func TestGoShimChangesDirectoryFirst(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("GOFLAGS", "-mod=readonly")
	t.Setenv("GOWORK", "off")
	t.Setenv(EnvRunID, RunID(1, 7))
	if err := os.MkdirAll("app", 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"app/go.mod":  "module example.org/app\ngo 1.22\n",
		"app/main.go": "package main\nfunc main() {}\n",
	} {
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, chdir := range [][]string{{"-C", "app"}, {"-C=app"}} {
		args := append([]string{"build"}, chdir...)
		// Without permission to write a stub, the shim has to compile.
		cmd := exec.Command(os.Args[0], append(append([]string{"__shim", "go"}, args...), "-buildvcs=false", "-o", "../real")...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go shim: %v\n%s", err, out)
		}
		t.Setenv("CGO_ENABLED", "0")
		if ok, err := tryGoBuildStub("go", append(args, "-buildvcs=false", "-o", "../stub")); err != nil || !ok {
			t.Fatalf("go stub: handled=%t err=%v", ok, err)
		}
		want, err := buildinfo.ReadFile("real")
		if err != nil {
			t.Fatal(err)
		}
		got, err := buildinfo.ReadFile("stub")
		if err != nil {
			t.Fatal(err)
		}
		if got.Path != want.Path || got.Main != want.Main || got.GoVersion != want.GoVersion {
			t.Fatalf("stub differs from go build:\n%s\nwant:\n%s", got, want)
		}
	}
	if ok, err := tryGoBuildStub("go", []string{"build", "-o", "../late", "-C", "app"}); ok || err != nil {
		t.Fatalf("accepted a -C that Go rejects: handled=%t err=%v", ok, err)
	}
}

func compareSharedGoStub(t *testing.T, in GoBuild) {
	t.Helper()
	listArgs, err := GoListArgs(in.Args)
	if err != nil {
		t.Fatal(err)
	}
	listing, err := exec.Command("go", listArgs...).Output()
	if err != nil {
		t.Fatal(err)
	}
	elf, err := GoBuildELF(in, listing)
	if err != nil {
		t.Fatal(err)
	}
	native, err := os.ReadFile("stub")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(elf, native) {
		t.Fatal("scan-only executable differs from the native Go stub")
	}
}

func TestEmitGoBuildInfoELFAndTrampolineExec(t *testing.T) {
	if !CurrentArchSupported() {
		t.Skipf("unsupported arch %s", runtime.GOARCH)
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "fake-mailpit")
	bi := &debug.BuildInfo{
		GoVersion: "go1.27.4",
		Path:      "github.com/axllent/mailpit",
		Main: debug.Module{
			Path:    "github.com/axllent/mailpit",
			Version: "v1.34.0+dirty",
		},
		Deps: []*debug.Module{
			{Path: "github.com/example/dep-a", Version: "v1.2.3"},
			{
				Path:    "github.com/example/dep-b",
				Version: "v0.1.0",
				Replace: &debug.Module{Path: "github.com/example/dep-b-fork", Version: "v0.2.0"},
			},
		},
		Settings: []debug.BuildSetting{
			{Key: "vcs", Value: "git"},
			{Key: "vcs.revision", Value: "0123456789abcdef0123456789abcdef01234567"},
		},
	}
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	runID := RunID(3, 14)
	elf, err := encodeGoBuildInfoELF(bi, selfExe, runID, runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, elf, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Verify Go stdlib debug/buildinfo parses the stub cleanly and identically.
	got, err := buildinfo.ReadFile(out)
	if err != nil {
		t.Fatalf("debug/buildinfo.ReadFile failed: %v", err)
	}
	if got.GoVersion != bi.GoVersion || got.Path != bi.Path || got.Main.Path != bi.Main.Path || got.Main.Version != bi.Main.Version {
		t.Fatalf("buildinfo mismatch: got %+v, want %+v", got, bi)
	}
	if len(got.Deps) != 2 || got.Deps[0].Path != "github.com/example/dep-a" || got.Deps[1].Replace == nil || got.Deps[1].Replace.Path != "github.com/example/dep-b-fork" {
		t.Fatalf("deps mismatch: %+v", got.Deps)
	}

	// 2. Execute the generated ELF64 stub on the live Linux kernel and verify the
	// trampoline passes [runID, argv0, "--flag", "value"] to selfExe __shim started.
	cmd := exec.Command(out, "--flag", "value")
	rawOut, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("executing ELF64 stub failed: %v\n%s", err, rawOut)
	}
	var received []string
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(rawOut))), &received); err != nil {
		t.Fatalf("parse trampoline output %q: %v", string(rawOut), err)
	}
	if len(received) != 4 || received[0] != runID || received[1] != out || received[2] != "--flag" || received[3] != "value" {
		t.Fatalf("trampoline argv = %v, want [%s %s --flag value]", received, runID, out)
	}
}

func TestGoStubNamedFilesMatchBuild(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("CGO_ENABLED", "0")
	t.Setenv("GOOS", "linux")
	t.Setenv("GOARCH", "amd64")
	t.Setenv("GOAMD64", "v1")
	t.Setenv("GOWORK", "off")
	t.Setenv("GOFLAGS", "")
	t.Setenv(EnvRunID, RunID(0, 3))
	for name, content := range map[string]string{
		"go.mod":     "module example.org/app\ngo 1.22\nrequire example.org/api v1.0.0\nreplace example.org/api => ./api\n",
		"api/go.mod": "module example.org/api\ngo 1.22\n",
		"api/api.go": "package api\nfunc Value() int { return 42 }\n",
		"lib/lib.go": "package lib\nimport \"example.org/api\"\nfunc Answer() int { return api.Value() }\n",
		"main.go":    "package main\nimport \"example.org/app/lib\"\nfunc main() { println(lib.Answer()) }\n",
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"build", "-trimpath", "-o", "real", "main.go"}
	if out, err := exec.Command("go", args...).CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	want, err := buildinfo.ReadFile("real")
	if err != nil {
		t.Fatal(err)
	}
	args[3] = "stub"
	if ok, err := tryGoBuildStub("go", args); err != nil || !ok {
		t.Fatalf("go stub for named files: handled=%t err=%v", ok, err)
	}
	got, err := buildinfo.ReadFile("stub")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("named-file build info differs from go build:\n%s\nwant:\n%s", got, want)
	}
	compareSharedGoStub(t, GoBuild{
		Args:      args,
		GoVersion: want.GoVersion,
		GOOS:      "linux", GOARCH: "amd64", CGOEnabled: "0",
		WorkDir: dir, RunID: RunID(0, 3),
	})
}

func implicitModule(t *testing.T, name string) {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("CGO_ENABLED", "0")
	t.Setenv("GOOS", "linux")
	t.Setenv("GOARCH", "amd64")
	t.Setenv("GOWORK", "off")
	t.Setenv("GOFLAGS", "")
	t.Setenv(EnvRunID, RunID(0, 3))

	// Give the fixture a reproducible revision without relying on the
	// developer's identity, Git configuration, or the checkout's history.
	if out, err := exec.Command("git", "init", "-b", "fixture").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	mod := "module " + name + "\ngo 1.22\n"
	importer := exec.Command("git", "fast-import", "--quiet")
	importer.Stdin = strings.NewReader(fmt.Sprintf(`commit refs/heads/fixture
committer Fixture <fixture@example.org> 1700000000 +0000
data 0

M 100644 inline go.mod
data %d
%s
`, len(mod), mod))
	if out, err := importer.CombinedOutput(); err != nil {
		t.Fatalf("git fast-import: %v\n%s", err, out)
	}
	for name, content := range map[string]string{
		"go.mod":                    mod,
		"main.go":                   "package main\nfunc main() {}\n",
		"cmd/helper/main.go":        "package main\nfunc main() {}\n",
		"cmd/testonly/main_test.go": "package main\n",
		"cmd/assets/main.go": `package main
import _ "embed"
//go:embed missing.txt
var text string
func main() {}
`,
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGoStubDeclinesInvalidModuleMajor(t *testing.T) {
	for _, suffix := range []string{"v0", "v1", "v01", "v2.1"} {
		t.Run(suffix, func(t *testing.T) {
			implicitModule(t, "example.org/tool/"+suffix)
			if ok, err := tryGoBuildStub("go", []string{"build", "."}); ok || err != nil {
				t.Fatalf("stub guessed a version for /%s: handled=%t err=%v", suffix, ok, err)
			}
		})
	}
}

func TestGoListWithoutGeneratedAssets(t *testing.T) {
	implicitModule(t, "example.org/tool")
	args := []string{"build", "-o", "assets", "./cmd/assets"}
	list, err := GoListArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("go", list...).CombinedOutput(); err != nil {
		t.Fatalf("browser package discovery needs no generated assets: %v\n%s", err, out)
	}
	if ok, err := tryGoBuildStub("go", args); ok || err != nil {
		t.Fatalf("native build ignored a missing embedded file: handled=%t err=%v", ok, err)
	}
	t.Setenv(EnvEmptyDirs, "1:2@id")
	if ok, err := tryGoBuildStub("go", args); err != nil || !ok {
		t.Fatalf("build with an omitted COPY: handled=%t err=%v", ok, err)
	}
}

func TestGoStubDeclinesQuotedFlags(t *testing.T) {
	implicitModule(t, "example.org/tool")
	t.Setenv("GOFLAGS", "'-ldflags=-X main.a=foo -X main.b=bar -X main.c=baz -X main.d=quux'")
	if ok, err := tryGoBuildStub("go", []string{"build", "-o", "tool"}); ok || err != nil {
		t.Fatalf("go stub: handled=%t err=%v", ok, err)
	}
}

func TestGoStubVersionFromTags(t *testing.T) {
	implicitModule(t, "example.org/tool")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	git := func(args ...string) {
		t.Helper()
		args = append([]string{"-c", "user.name=a", "-c", "user.email=a@example.org"}, args...)
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	args := []string{"build", "-o", "out", "."}
	git("add", ".")
	for _, step := range []struct {
		tag  string // Or several, with a space between.
		stub bool
	}{{"", true}, {"1.2.2", true}, {"v1.2.3", true}, {"", false}, {"nightly", false}, {"v1.3.0", true}, {"v1.4.0-rc.1", true},
		{"v1.4.0 v1.5.0", false}, {"v2.0.0", false}, {"v1.6", false}} {
		git("commit", "--quiet", "--allow-empty", "--message", "next")
		for _, tag := range strings.Fields(step.tag) {
			git("tag", tag)
		}
		// go build comes last, since its output makes the checkout dirty.
		if ok, err := tryGoBuildStub("go", args); ok != step.stub || err != nil {
			t.Fatalf("tag %q: handled=%t err=%v", step.tag, ok, err)
		}
		if step.stub {
			got, err := buildinfo.ReadFile("out")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove("out"); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("go", args...).CombinedOutput(); err != nil {
				t.Fatalf("go build: %v\n%s", err, out)
			}
			want, err := buildinfo.ReadFile("out")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove("out"); err != nil {
				t.Fatal(err)
			}
			if got.Main != want.Main {
				t.Errorf("tag %q: main module %v, want %v", step.tag, got.Main, want.Main)
			}
		}
	}
}

func TestGoStubToolchainVersion(t *testing.T) {
	implicitModule(t, "example.org/tool")
	// Report a different toolchain version while keeping the real module listing.
	const wrapper = `#!/bin/sh
if [ "$1" = env ]; then
	printf '{"GOVERSION":"%s","GOOS":"linux","GOARCH":"amd64","CGO_ENABLED":"0"}\n' "$TEST_VERSION"
else
	exec go "$@"
fi
`
	if err := os.WriteFile("test-go", []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_VERSION", "devel go1.28-abc")
	for _, args := range [][]string{{"build"}, {"build", "-o", "explicit"}} {
		if ok, err := tryGoBuildStub("./test-go", args); ok || err != nil {
			t.Errorf("%v: guessed module version for a development toolchain: handled=%t err=%v", args, ok, err)
		}
	}
	t.Setenv("TEST_VERSION", "go1.23.12")
	if ok, err := tryGoBuildStub("./test-go", []string{"build", "-o", "old"}); !ok || err != nil {
		t.Fatalf("go stub: handled=%t err=%v", ok, err)
	}
	info, err := buildinfo.ReadFile("old")
	if err != nil {
		t.Fatal(err)
	}
	if info.Main.Version != "(devel)" {
		t.Errorf("Go 1.23 module version = %q, want (devel)", info.Main.Version)
	}
}

func TestGoStubOutputMatchesBuild(t *testing.T) {
	implicitModule(t, "example.org/tool/v3")
	for _, tc := range []struct {
		name, output string
		args         []string
	}{
		{"module major", "tool", []string{"build"}},
		{"explicit module major", "out", []string{"build", "-o", "out"}},
		{"package path", "helper", []string{"build", "-buildvcs=false", "-ldflags", "-s -w", "./cmd/helper"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if out, err := exec.Command("go", tc.args...).CombinedOutput(); err != nil {
				t.Fatalf("go build: %v\n%s", err, out)
			}
			want, err := buildinfo.ReadFile(tc.output)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(tc.output); err != nil {
				t.Fatal(err)
			}
			if ok, err := tryGoBuildStub("go", tc.args); err != nil || !ok {
				t.Fatalf("go stub: handled=%t err=%v", ok, err)
			}
			got, err := buildinfo.ReadFile(tc.output)
			if err != nil {
				t.Fatal(err)
			}
			if got.Path != want.Path || got.Main != want.Main || !reflect.DeepEqual(got.Deps, want.Deps) {
				t.Fatalf("stub differs from go build:\n%s\nwant:\n%s", got, want)
			}
			if err := os.Remove(tc.output); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, args := range [][]string{
		{"build", "-n", "."},
		{"build", "-n", "-o", "out", "."},
		{"build", "-unknown", "-o", "out", "."},
		{"build", "---v", "-o", "out", "."},
		{"build", "./cmd/helper/..."},
		{"build", ".", "./cmd/helper"},
		{"build", "./cmd/testonly"},
		{"build", "./cmd/assets"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			if ok, err := tryGoBuildStub("go", args); ok || err != nil {
				t.Fatalf("unexpected stub: handled=%t err=%v", ok, err)
			}
		})
	}
	if err := os.Symlink("missing", "tool"); err != nil {
		t.Fatal(err)
	}
	if ok, err := tryGoBuildStub("go", []string{"build", "."}); ok || err != nil {
		t.Fatalf("stub followed existing symlink: handled=%t err=%v", ok, err)
	}
	if err := os.Remove("tool"); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "update-ref", "refs/tags/v1.0.0", "HEAD").CombinedOutput(); err != nil {
		t.Fatalf("git update-ref: %v\n%s", err, out)
	}
	if ok, err := tryGoBuildStub("go", []string{"build", "."}); ok || err != nil {
		t.Fatalf("stub guessed a version in a tagged repository: handled=%t err=%v", ok, err)
	}
}

func TestPrepareToolsDirAddsRustcWrapper(t *testing.T) {
	for _, tc := range []struct{ tools, want []string }{
		{[]string{"go", "cargo"}, []string{rustcWrapper, "cargo", "go"}},
		{[]string{"go"}, []string{"go"}},
	} {
		dir, err := PrepareToolsDir(t.TempDir(), tc.tools)
		if err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(dir)
		var names []string
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		if err != nil || !slices.Equal(names, tc.want) {
			t.Errorf("tools %v have the shims %v: %v", tc.tools, names, err)
		}
	}
}
