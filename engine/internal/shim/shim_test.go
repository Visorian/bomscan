//go:build linux

package shim

import (
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	// Support testing the generated ELF64 trampoline executing our test binary.
	if len(os.Args) >= 4 && os.Args[1] == "__shim" && os.Args[2] == "realize" {
		payload, _ := json.Marshal(os.Args[3:])
		fmt.Println(string(payload))
		os.Exit(0)
	}
	// The shims replace their own process, so tests run them in a child.
	if len(os.Args) >= 3 && os.Args[1] == "__shim" && (os.Args[2] == "cargo" || os.Args[2] == "go") {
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
		t.Fatal("scan-only executable differs from the native lazy Go executable")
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
	metaPath := "/state/recipe-123.json"
	elf, err := encodeGoBuildInfoELF(bi, selfExe, metaPath, runtime.GOARCH)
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
	// trampoline passes [metaPath, argv0, "--flag", "value"] to selfExe __shim realize!
	cmd := exec.Command(out, "--flag", "value")
	rawOut, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("executing ELF64 stub failed: %v\n%s", err, rawOut)
	}
	var received []string
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(rawOut))), &received); err != nil {
		t.Fatalf("parse trampoline output %q: %v", string(rawOut), err)
	}
	if len(received) != 4 || received[0] != metaPath || received[1] != out || received[2] != "--flag" || received[3] != "value" {
		t.Fatalf("trampoline argv = %v, want [%s %s --flag value]", received, metaPath, out)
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
