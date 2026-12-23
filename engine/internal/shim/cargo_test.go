//go:build linux

package shim

import (
	"compress/zlib"
	"context"
	"debug/elf"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const cargoManifest = `[package]
name = "app"
version = "1.2.3"
edition = "2021"
[dependencies]
dep = { path = "dep" }
macros = { path = "macros" }
[target.'cfg(windows)'.dependencies]
winonly = { path = "winonly" }
[dev-dependencies]
devonly = { path = "devonly" }
`

// cargoFixture is a project with one binary, its own library, a dependency with
// a build script and a procedural macro. None of it needs a registry.
var cargoFixture = map[string]string{
	"Cargo.toml":           cargoManifest,
	"src/lib.rs":           "pub fn value() -> i32 { dep::value() + macros::one!() }\n",
	"src/main.rs":          "fn main() { println!(\"{}\", app::value()) }\n",
	"assets/index.html":    "<p>",
	"dep/Cargo.toml":       "[package]\nname = \"dep\"\nversion = \"0.4.0\"\n[build-dependencies]\nhelper = { path = \"../helper\" }\n",
	"dep/build.rs":         "extern crate helper;\nfn main() { helper::run() }\n",
	"dep/src/lib.rs":       "pub fn value() -> i32 { 41 }\n",
	"helper/Cargo.toml":    "[package]\nname = \"helper\"\nversion = \"0.5.0\"\n",
	"helper/src/lib.rs":    "pub fn run() {}\n",
	"macros/Cargo.toml":    "[package]\nname = \"macros\"\nversion = \"0.6.0\"\n[lib]\nproc-macro = true\n",
	"macros/src/lib.rs":    "extern crate proc_macro;\n#[proc_macro]\npub fn one(_: proc_macro::TokenStream) -> proc_macro::TokenStream { \"1\".parse().unwrap() }\n",
	"winonly/Cargo.toml":   "[package]\nname = \"winonly\"\nversion = \"0.7.0\"\n",
	"winonly/src/lib.rs":   "",
	"devonly/Cargo.toml":   "[package]\nname = \"devonly\"\nversion = \"0.8.0\"\n",
	"devonly/src/lib.rs":   "",
	".test/wrapper/rustc":  "#!/bin/sh\necho \"bootstrap=$RUSTC_BOOTSTRAP $*\" >> \"$TEST_LOG\"\nexec rustc \"$@\"\n",
	".test/newgraph/cargo": "#!/bin/sh\ncase \"$*\" in *--unit-graph*) \"$TEST_CARGO\" \"$@\" | sed 's/\"version\":1,/\"version\":2,/';; *) exec \"$TEST_CARGO\" \"$@\";; esac\n",
}

// runCargoShim runs the shim as RUN does, in its own process, and returns the
// commands it gave rustc.
func runCargoShim(t *testing.T, dir string, args []string, uses *CargoUses, pathDir string) string {
	t.Helper()
	cargo, err := exec.LookPath("cargo")
	if err != nil {
		t.Skip("needs Cargo and a C linker on PATH")
	}
	log := filepath.Join(dir, ".test/rustc.log")
	// Bound the run, because a shim that finds itself on PATH never returns.
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"__shim", "cargo"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "RUSTC="+filepath.Join(dir, ".test/wrapper/rustc"), "TEST_LOG="+log, "TEST_CARGO="+cargo)
	if pathDir != "" {
		cmd.Env = append(cmd.Env, "PATH="+filepath.Join(dir, ".test", pathDir)+":"+os.Getenv("PATH"))
	}
	if uses != nil {
		value, err := json.Marshal(uses)
		if err != nil {
			t.Fatal(err)
		}
		cmd.Env = append(cmd.Env, EnvCargoUses+"="+string(value))
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cargo %v: %v\n%s", args, err, out)
	}
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func writeCargoFixture(t *testing.T, changes map[string]string) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	files := maps.Clone(cargoFixture)
	maps.Copy(files, changes)
	for name, content := range files {
		name = filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func readAuditPackages(t *testing.T, name string) []auditPackage {
	t.Helper()
	f, err := elf.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	section := f.Section(".dep-v0")
	if section == nil {
		t.Fatalf("%s has no .dep-v0 section", name)
	}
	zr, err := zlib.NewReader(section.Open())
	if err != nil {
		t.Fatal(err)
	}
	var audit struct{ Packages []auditPackage }
	if err := json.NewDecoder(zr).Decode(&audit); err != nil {
		t.Fatal(err)
	}
	return audit.Packages
}

// compiled reports whether a logged rustc command built a crate. Cargo names the
// crate ___ when it only asks rustc about the target.
func compiled(log string) bool {
	return slices.ContainsFunc(strings.Split(log, "\n"), func(line string) bool {
		return strings.Contains(line, "--crate-name ") && !strings.Contains(line, "--crate-name ___ ")
	})
}

func TestCargoStubListsCratesWithoutCompiling(t *testing.T) {
	want := []auditPackage{
		{Name: "app", Version: "1.2.3", Source: "local", Root: true},
		{Name: "dep", Version: "0.4.0", Source: "local"},
		{Name: "helper", Version: "0.5.0", Source: "local", Kind: "build"},
		{Name: "macros", Version: "0.6.0", Source: "local", Kind: "build"},
	}
	noBuildScript := map[string]string{"dep/Cargo.toml": "[package]\nname = \"dep\"\nversion = \"0.4.0\"\nbuild = false\n"}
	noHelper := slices.Concat(want[:2], want[3:])
	for _, tc := range []struct {
		name, output string
		changes      map[string]string
		args         []string
		uses         CargoUses
		want         []auditPackage
	}{
		{"copied binary", "target/release/app", nil, []string{"build", "--release"}, CargoUses{Copies: []string{"target/release/app"}}, want},
		{"debug build", "target/debug/app", nil, []string{"build", "--manifest-path=Cargo.toml"}, CargoUses{Copies: []string{"target/debug/app"}}, want},
		{"source files", "target/release/app", noBuildScript, []string{"build", "-r"}, CargoUses{Copies: []string{"assets", "target/release/app"}}, noHelper},
		{"shipped stage", "target/release/app", noBuildScript, []string{"build", "-r"}, CargoUses{Shipped: true}, noHelper},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := writeCargoFixture(t, tc.changes)
			for i, name := range tc.uses.Copies {
				tc.uses.Copies[i] = filepath.Join(dir, name)
			}
			if log := runCargoShim(t, dir, tc.args, &tc.uses, ""); compiled(log) {
				t.Errorf("the shim compiled:\n%s", log)
			}
			if got := readAuditPackages(t, filepath.Join(dir, tc.output)); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("packages = %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func TestCargoShimCompiles(t *testing.T) {
	binary := func(others ...string) *CargoUses {
		return &CargoUses{Copies: append(others, "target/release/app")}
	}
	release := []string{"build", "--release"}
	noBuildScript := map[string]string{"dep/Cargo.toml": "[package]\nname = \"dep\"\nversion = \"0.4.0\"\nbuild = false\n"}
	for _, tc := range []struct {
		name    string
		changes map[string]string
		args    []string
		uses    *CargoUses
		path    string
	}{
		{name: "not allowed by the build plan", args: release},
		{name: "unknown graph version", args: release, uses: binary(), path: "newgraph"},
		{name: "library", args: []string{"build", "--release", "-p", "dep"}, uses: binary("target/release/libdep.rlib")},
		{name: "cdylib", changes: map[string]string{"Cargo.toml": cargoManifest + "[lib]\ncrate-type = [\"cdylib\", \"rlib\"]\n"}, args: release, uses: binary()},
		{name: "two binaries", changes: map[string]string{"src/bin/other.rs": "fn main() {}\n"}, args: release, uses: binary()},
		{name: "existing output", changes: map[string]string{"target/release/app": "old"}, args: release, uses: binary()},
		{name: "copied target directory", changes: noBuildScript, args: release, uses: binary("target/release")},
		{name: "copied project directory", changes: noBuildScript, args: release, uses: binary(".")},
		{name: "copied library", changes: noBuildScript, args: release, uses: binary("target/release/libapp.rlib")},
		{name: "copied file that does not exist yet", changes: noBuildScript, args: release, uses: binary("generated")},
		{name: "copied files a build script can write", args: release, uses: binary("assets")},
		{name: "shipped files a build script can write", args: release, uses: &CargoUses{Shipped: true}},
		{name: "mounted target directory", args: release, uses: &CargoUses{Copies: []string{"target/release/app"}, Mounts: []string{"target"}}},
		{name: "flag that moves the output", args: []string{"build", "--release", "--target-dir", "target"}, uses: binary()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := writeCargoFixture(t, tc.changes)
			if tc.uses != nil {
				for _, names := range [][]string{tc.uses.Copies, tc.uses.Mounts} {
					for i, name := range names {
						names[i] = filepath.Join(dir, name)
					}
				}
			}
			log := runCargoShim(t, dir, tc.args, tc.uses, tc.path)
			if !compiled(log) {
				t.Errorf("Cargo did not compile:\n%s", log)
			}
			for line := range strings.SplitSeq(log, "\n") {
				if strings.Contains(line, "bootstrap=1") && !strings.Contains(line, "--crate-name ___ ") && !strings.HasSuffix(line, " -vV") {
					t.Errorf("RUSTC_BOOTSTRAP reached a compilation: %s", line)
				}
			}
			if tc.name == "library" {
				return
			}
			if out, err := exec.Command(filepath.Join(dir, "target/release/app")).CombinedOutput(); err != nil || string(out) != "42\n" {
				t.Errorf("compiled binary printed %q: %v", out, err)
			}
		})
	}
}

func TestCargoStubFollowsSymlinks(t *testing.T) {
	dir := writeCargoFixture(t, map[string]string{"target/keep": ""})
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(filepath.Join(dir, "target"), link); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target")
	output := filepath.Join(target, "release/app")
	if uses := (CargoUses{Copies: []string{filepath.Join(link, "release/app")}}); !uses.onlyBinary(output, target, false) {
		t.Error("did not recognize the binary behind a symlink")
	}
	if uses := (CargoUses{Copies: []string{link}}); uses.onlyBinary(output, target, false) {
		t.Error("missed the target directory behind a symlink")
	}
}

func TestParsePackageID(t *testing.T) {
	for id, want := range map[string]auditPackage{
		"registry+https://github.com/rust-lang/crates.io-index#serde@1.0.230":                {Name: "serde", Version: "1.0.230", Source: "crates.io"},
		"sparse+https://crates.example.org/index/#tool@2.0.0-rc.1+build.5":                   {Name: "tool", Version: "2.0.0-rc.1+build.5", Source: "registry"},
		"path+file:///src/app#1.2.3":                                                         {Name: "app", Version: "1.2.3", Source: "local"},
		"git+https://example.org/fork?branch=main#0.3.0":                                     {Name: "fork", Version: "0.3.0", Source: "git"},
		"serde 1.0.100 (registry+https://github.com/rust-lang/crates.io-index)":              {Name: "serde", Version: "1.0.100", Source: "crates.io"},
		"fork 0.3.0 (git+https://example.org/repo?branch=main#0123456789abcdef0123456789ab)": {Name: "fork", Version: "0.3.0", Source: "git"},
	} {
		if got, ok := parsePackageID(id); !ok || got != want {
			t.Errorf("parsePackageID(%q) = %+v, %t, want %+v", id, got, ok, want)
		}
	}
	for _, id := range []string{"", "serde", "path+file:///src/app", "other+https://example.org#a@1.0.0"} {
		if got, ok := parsePackageID(id); ok {
			t.Errorf("parsePackageID(%q) = %+v, want a refusal", id, got)
		}
	}
}
