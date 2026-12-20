package shim

import (
	"bytes"
	"debug/buildinfo"
	"runtime/debug"
	"slices"
	"testing"
)

func TestGoBuildELFReproduciblePerCommand(t *testing.T) {
	in := GoBuild{
		Args:      []string{"build", "-mod=readonly", "-trimpath", "-ldflags", "-s -w", "-tags=netgo", "-o", "./server", "./cmd/server"},
		GoVersion: "go1.24.4", GOOS: "linux", GOARCH: "amd64", CGOEnabled: "0",
		WorkDir: "/src", MainVersion: "v1.2.3",
		VCS: []debug.BuildSetting{{Key: "vcs", Value: "git"}},
	}
	listArgs, err := GoListArgs(in.Args)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"list", "-deps", "-json=ImportPath,Name,Module,Error,EmbedFiles", "-mod=readonly", "-tags=netgo", "./cmd/server"}; !slices.Equal(listArgs, want) {
		t.Fatalf("go list arguments = %q, want %q", listArgs, want)
	}
	listing := []byte(`{"Name":"lib","Module":{"Path":"example.org/lib","Version":"v1.3.2"}}
{"Name":"main","ImportPath":"example.org/app/cmd/server","Module":{"Path":"example.org/app","Main":true}}`)
	build := func(stage, command int) []byte {
		t.Helper()
		in.RunID = RunID(stage, command)
		elf, err := GoBuildELF(in, listing)
		if err != nil {
			t.Fatal(err)
		}
		return elf
	}
	first := build(1, 23)
	if !bytes.Equal(first, build(1, 23)) {
		t.Fatal("the same command produced different executable bytes")
	}
	for _, other := range [][]byte{build(2, 23), build(1, 24), build(12, 3)} {
		if bytes.Equal(first, other) {
			t.Fatal("different commands target the same lazy-build recipe")
		}
	}
	info, err := buildinfo.Read(bytes.NewReader(first))
	if err != nil {
		t.Fatal(err)
	}
	if info.Main.Version != in.MainVersion || !slices.Contains(info.Settings, in.VCS[0]) ||
		slices.ContainsFunc(info.Settings, func(s debug.BuildSetting) bool { return s.Key == "-ldflags" }) {
		t.Fatalf("unexpected -trimpath or VCS metadata: %s", info)
	}
}

func TestGoBuildELFRejectsUnresolvedPackages(t *testing.T) {
	in := GoBuild{
		Args:      []string{"build", "-o", "app"},
		GoVersion: "go1.24.4", GOOS: "linux", GOARCH: "arm64", CGOEnabled: "0",
		WorkDir: "/src", RunID: RunID(0, 0),
	}
	mainPkg := `{"ImportPath":"example.org/app","Name":"main","Module":{"Path":"example.org/app","Main":true}}`
	for _, listing := range []string{"", mainPkg + mainPkg, mainPkg + `{"Error":{"Err":"missing dependency"}}`, mainPkg + "{"} {
		if _, err := GoBuildELF(in, []byte(listing)); err == nil {
			t.Errorf("accepted incomplete or ambiguous go list output %q", listing)
		}
	}
}

func TestGoBuildELFRequiresExplicitFilesWithoutAModule(t *testing.T) {
	in := GoBuild{
		Args:      []string{"build", "-o", "tool"},
		GoVersion: "go1.25.0", GOOS: "linux", GOARCH: "amd64", CGOEnabled: "0",
		WorkDir: "/src", RunID: RunID(1, 0),
		MainVersion: "v1.0.0", VCS: []debug.BuildSetting{{Key: "vcs", Value: "git"}},
	}
	listing := []byte(`{"Name":"lib","Module":{"Path":"example.org/app","Main":true}}
{"Name":"main","ImportPath":"command-line-arguments"}`)
	if _, err := GoBuildELF(in, listing); err == nil {
		t.Fatal("accepted a module-less package without file arguments")
	}
	in.Args = append(in.Args, "main.go", "helper.go")
	data, err := GoBuildELF(in, listing)
	if err != nil {
		t.Fatal(err)
	}
	info, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if info.Main != (debug.Module{}) || len(info.Deps) != 1 || info.Deps[0].Path != "example.org/app" || slices.Contains(info.Settings, in.VCS[0]) {
		t.Fatalf("named files incorrectly attributed to the enclosing module: %s", info)
	}
}
