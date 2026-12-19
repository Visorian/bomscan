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
