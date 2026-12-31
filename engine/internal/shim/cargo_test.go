//go:build linux

package shim

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path"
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
	"Cargo.toml":          cargoManifest,
	"src/lib.rs":          "pub fn value() -> i32 { dep::value() + macros::one!() }\n",
	"src/main.rs":         "fn main() { println!(\"{}\", app::value()) }\n",
	"assets/index.html":   "<p>",
	"dep/Cargo.toml":      "[package]\nname = \"dep\"\nversion = \"0.4.0\"\n[build-dependencies]\nhelper = { path = \"../helper\" }\n",
	"dep/build.rs":        "extern crate helper;\nfn main() { helper::run() }\n",
	"dep/src/lib.rs":      "pub fn value() -> i32 { 41 }\n",
	"helper/Cargo.toml":   "[package]\nname = \"helper\"\nversion = \"0.5.0\"\n",
	"helper/src/lib.rs":   "pub fn run() {}\n",
	"macros/Cargo.toml":   "[package]\nname = \"macros\"\nversion = \"0.6.0\"\n[lib]\nproc-macro = true\n",
	"macros/src/lib.rs":   "extern crate proc_macro;\n#[proc_macro]\npub fn one(_: proc_macro::TokenStream) -> proc_macro::TokenStream { \"1\".parse().unwrap() }\n",
	"winonly/Cargo.toml":  "[package]\nname = \"winonly\"\nversion = \"0.7.0\"\n",
	"winonly/src/lib.rs":  "",
	"devonly/Cargo.toml":  "[package]\nname = \"devonly\"\nversion = \"0.8.0\"\n",
	"devonly/src/lib.rs":  "",
	".test/wrapper/rustc": "#!/bin/sh\necho \"$*\" >> \"$TEST_LOG\"\nexec rustc \"$@\"\n",
	// Cargo starts cargo-chef, which starts the Cargo in the variable CARGO.
	".test/bin/cargo-chef":    "#!/bin/sh\n\"$CARGO\" build --release\n",
	".test/ignore/cargo-chef": "#!/bin/sh\n\"$CARGO\" build --release || true\n",
	".test/nightly/rustc":     "#!/bin/sh\ncase $* in -vV) rustc -vV | sed 's/^release: .*/&-nightly/';; *) exec \"${0%/*}/../wrapper/rustc\" \"$@\";; esac\n",
}

// cargoShimCommand runs the shim as RUN does, in its own process. The Cargo home
// is .test/home.
func cargoShimCommand(t *testing.T, dir string, args []string, uses *CargoUses, env ...string) *exec.Cmd {
	t.Helper()
	if _, err := exec.LookPath("cargo"); err != nil {
		t.Skip("needs Cargo and a C linker on PATH")
	}
	log := filepath.Join(dir, ".test/rustc.log")
	if err := os.WriteFile(log, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(dir, ".test/shim", rustcWrapper)
	if err := os.MkdirAll(filepath.Dir(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	// Cargo caches answers of rustc until the wrapper changes.
	if _, err := os.Stat(wrapper); os.IsNotExist(err) {
		if err := os.WriteFile(wrapper, []byte("#!/bin/sh\nexec "+os.Args[0]+" __shim "+rustcWrapper+" \"$@\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Bound the run, because a shim that finds itself on PATH never returns.
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"__shim", "cargo"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "RUSTC="+filepath.Join(dir, ".test/wrapper/rustc"), "TEST_LOG="+log,
		"CARGO_HOME="+filepath.Join(dir, ".test/home"),
		"PATH="+filepath.Dir(wrapper)+":"+filepath.Join(dir, ".test/bin")+":"+os.Getenv("PATH"))
	cmd.Env = append(cmd.Env, "CARGO_REGISTRY_TOKEN="+secret, "CARGO_REGISTRIES_PRIVATE_TOKEN="+secret, "CARGO_HTTP_PROXY=http://user:"+secret+"@127.0.0.1:1")
	cmd.Env = append(cmd.Env, env...)
	if uses != nil {
		value, err := json.Marshal(uses)
		if err != nil {
			t.Fatal(err)
		}
		cmd.Env = append(cmd.Env, EnvCargoUses+"="+string(value))
	}
	return cmd
}

const secret = "sentinel-secret"

// runCargoShim returns the commands that the shim gave rustc.
func runCargoShim(t *testing.T, dir string, args []string, uses *CargoUses, env ...string) string {
	t.Helper()
	out, err := cargoShimCommand(t, dir, args, uses, env...).CombinedOutput()
	if err != nil {
		t.Fatalf("cargo %v: %v\n%s", args, err, out)
	}
	if strings.Contains(string(out), secret) {
		t.Errorf("cargo %v printed credentials:\n%s", args, out)
	}
	data, err := os.ReadFile(filepath.Join(dir, ".test/rustc.log"))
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

// noBuildScripts lets the image contain any file, because no script writes one.
var noBuildScripts = map[string]string{"dep/Cargo.toml": "[package]\nname = \"dep\"\nversion = \"0.4.0\"\nbuild = false\n"}

func (uses CargoUses) below(dir string) *CargoUses {
	uses.Copies = slices.Clone(uses.Copies)
	for i, name := range uses.Copies {
		uses.Copies[i] = filepath.Join(dir, name)
	}
	return &uses
}

func runProgram(t *testing.T, name, want string) {
	t.Helper()
	if out, err := exec.Command(name).CombinedOutput(); err != nil || string(out) != want {
		t.Errorf("%s printed %q, want %q: %v", name, out, want, err)
	}
}

func TestCargoStubListsCratesWithoutCompiling(t *testing.T) {
	want := []auditPackage{
		{Name: "app", Version: "1.2.3", Source: "local", Root: true},
		{Name: "dep", Version: "0.4.0", Source: "local"},
		{Name: "helper", Version: "0.5.0", Source: "local", Kind: "build"},
		{Name: "macros", Version: "0.6.0", Source: "local", Kind: "build"},
	}
	noHelper := slices.Concat(want[:2], want[3:])
	release := []string{"build", "--release"}
	for _, tc := range []struct {
		name    string
		outputs []string
		changes map[string]string
		args    []string
		uses    CargoUses
		want    []auditPackage
	}{
		{name: "copied binary", args: release, want: want},
		{name: "debug build", outputs: []string{"target/debug/app"}, args: []string{"--color", "never", "b", "--manifest-path=Cargo.toml"}, want: want},
		{name: "source files", changes: noBuildScripts, args: release, uses: CargoUses{Copies: []string{"assets"}}, want: noHelper},
		{name: "shipped stage", changes: noBuildScripts, args: release, uses: CargoUses{Shipped: true}, want: noHelper},
		{name: "existing output", changes: map[string]string{"target/release/app": "old", "dep/Cargo.toml": noBuildScripts["dep/Cargo.toml"]}, args: release, want: noHelper},
		{name: "target directory", outputs: []string{"out/release/app"}, args: append(release, "--target-dir", "out"), want: want},
		{name: "wildcard", changes: noBuildScripts, args: release, uses: CargoUses{Copies: []string{"target/release/a*"}}, want: noHelper},
		{name: "two binaries", outputs: []string{"target/release/app", "target/release/other"}, changes: map[string]string{"src/bin/other.rs": "fn main() {}\n"}, args: release, want: want},
		{name: "cdylib", outputs: []string{"target/release/app", "target/release/libapp.so"}, changes: map[string]string{"Cargo.toml": cargoManifest + "[lib]\ncrate-type = [\"cdylib\", \"rlib\"]\n"}, args: release, want: want},
		// Cargo passes all types of the library to rustc, although only the program needs it.
		{name: "static library", changes: map[string]string{"Cargo.toml": cargoManifest + "[lib]\ncrate-type = [\"staticlib\", \"rlib\"]\n"}, args: append(release, "--bin", "app"), want: want},
		{name: "separate build directory", changes: map[string]string{".cargo/config.toml": "[build]\nbuild-dir = \".test/build\"\n"}, args: release, want: want},
		{name: "configured target directory", outputs: []string{"out/release/app"}, changes: map[string]string{".cargo/config.toml": "[build]\nbuild-dir = \".test/build\"\ntarget-dir = \"out\"\n"}, args: release, want: want},
		{name: "replaced build script", changes: map[string]string{
			"dep/Cargo.toml":     strings.Replace(cargoFixture["dep/Cargo.toml"], "[build-dependencies]", "links = \"native\"\n[build-dependencies]", 1),
			".cargo/config.toml": "[target.'cfg(all())'.native]\n[target.x86_64-unknown-linux-gnu.native]\nrustc-cfg = [\"a\"]\n[target.x86_64-unknown-linux-musl.native]\nrustc-cfg = [\"a\"]\n",
		}, args: release, want: noHelper},
		{name: "other tool", args: []string{"chef", "cook", "--release"}, want: want},
		{name: "commented wrapper", changes: map[string]string{".cargo/config.toml": "[build]\n# rustc-wrapper = \"sccache\"\n"}, args: release, want: want},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := writeCargoFixture(t, tc.changes)
			if tc.outputs == nil {
				tc.outputs = []string{"target/release/app"}
			}
			if len(tc.uses.Copies) == 0 {
				tc.uses.Copies = tc.outputs
			}
			if log := runCargoShim(t, dir, tc.args, tc.uses.below(dir)); compiled(log) {
				t.Errorf("the shim compiled:\n%s", log)
			}
			for _, output := range tc.outputs {
				if got := readAuditPackages(t, filepath.Join(dir, output)); !reflect.DeepEqual(got, tc.want) {
					t.Errorf("%s lists %+v\nwant %+v", output, got, tc.want)
				}
			}
		})
	}
}

func TestCargoShimCompiles(t *testing.T) {
	release := []string{"build", "--release"}
	script := func(content string) map[string]string {
		return map[string]string{"build.rs": "fn main() { " + content + " }\n"}
	}
	for _, tc := range []struct {
		name    string
		changes map[string]string
		args    []string
		uses    *CargoUses
	}{
		{name: "not allowed by the build plan"},
		{name: "tests", args: append(release, "--all-targets"), uses: &CargoUses{}},
		{name: "ignored failure", args: []string{"chef", "cook"}, uses: &CargoUses{Shipped: true}},
		{name: "copied files a build script can write", uses: &CargoUses{Copies: []string{"assets"}}},
		{name: "copied project directory", uses: &CargoUses{Copies: []string{"."}}},
		{name: "copied file that does not exist yet", uses: &CargoUses{Copies: []string{"generated"}}},
		{name: "older file in the target directory", changes: map[string]string{"target/release/notes": "old"}, uses: &CargoUses{Copies: []string{"target/release/notes"}}},
		{name: "shipped files a build script can write", uses: &CargoUses{Shipped: true}},
		{name: "copied build directory", uses: &CargoUses{Copies: []string{"target/release/build"}}},
		{name: "copied target directory", uses: &CargoUses{Copies: []string{"target"}}},
		{name: "wildcard for a build directory", uses: &CargoUses{Copies: []string{"target/release/*"}}},
		{name: "wildcard that a generated file matches", changes: script(`std::fs::write("target/release/app.json", "").unwrap()`), uses: &CargoUses{Copies: []string{"target/release/app*"}}},
		{name: "generated file", changes: script(`std::fs::write("assets/index.html", "new").unwrap()`), uses: &CargoUses{Copies: []string{"assets/index.html"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := writeCargoFixture(t, tc.changes)
			if tc.args == nil {
				tc.args = release
			}
			if tc.uses != nil {
				tc.uses = tc.uses.below(dir)
				if tc.uses.Copies == nil {
					tc.uses.Copies = []string{filepath.Join(dir, "target/release/app")}
				}
			}
			if tc.name == "ignored failure" {
				if err := os.Rename(filepath.Join(dir, ".test/ignore/cargo-chef"), filepath.Join(dir, ".test/bin/cargo-chef")); err != nil {
					t.Fatal(err)
				}
			}
			if log := runCargoShim(t, dir, tc.args, tc.uses); !compiled(log) {
				t.Errorf("Cargo did not compile:\n%s", log)
			}
			runProgram(t, filepath.Join(dir, "target/release/app"), "42\n")
			if data, err := os.ReadFile(filepath.Join(dir, "assets/index.html")); tc.name == "generated file" && (err != nil || string(data) != "new") {
				t.Errorf("the generated file has %q: %v", data, err)
			}
			// The recipe can copy the target directory.
			err := filepath.WalkDir(filepath.Join(dir, "target"), func(name string, entry os.DirEntry, err error) error {
				if err != nil || !entry.Type().IsRegular() {
					return err
				}
				data, err := os.ReadFile(name)
				if bytes.Contains(data, []byte(rustcStubID)) || bytes.Contains(data, []byte(EngineMountPath)) {
					t.Errorf("%s is a stub", name)
				}
				return err
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
}

// Cargo compiles a build script for the host, but runs it in the directory of the target.
func TestBuildScriptOfDependency(t *testing.T) {
	dir := t.TempDir()
	crate := filepath.Join(dir, "registry/src/index.crates.io-1949cf8c6b5b557f/zstd-sys-2.0.0")
	for name, want := range map[string]bool{
		"release/build/zstd-sys-*/out/lib.a":      true,
		"x86_64-unknown-linux-musl/release":       true,
		"x86_64-unknown-linux-musl/release/build": true,
		"*/release/build/*/out/*.so":              true,
		"release/app*":                            false,
		"x86_64-unknown-linux-musl/release/app":   false,
		"*/release/app":                           false,
	} {
		uses, err := json.Marshal(CargoUses{Copies: []string{filepath.Join(dir, "target", name)}})
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv(EnvCargoUses, string(uses))
		for _, outDir := range []string{"target/release/build/zstd-sys-0123", "target/release/build/zstd-sys/0123/out"} {
			if err := buildScriptUses(crate, filepath.Join(dir, outDir)); (err != nil) != want {
				t.Errorf("%s in %s: %v", name, outDir, err)
			}
		}
	}
}

const ownWrapper = "#!/bin/sh\necho \"${0##*/} $*\" >> \"$TEST_LOG\"\nexec \"$@\"\n"

func TestCargoStubKeepsProjectWrapper(t *testing.T) {
	config := func(content string) map[string]string { return map[string]string{".cargo/config.toml": content} }
	member := memberFixture()
	member["crates/cli/.cargo/config.toml"] += "[build]\nrustc-wrapper = \"../../.test/own\"\n"
	release := []string{"build", "--release"}
	for _, tc := range []struct {
		name      string
		changes   map[string]string
		args      []string
		env       string
		workspace bool
	}{
		{name: "variable", args: release, env: "RUSTC_WRAPPER=.test/own"},
		{name: "variable over configuration", changes: config("build.rustc-wrapper = \"missing\"\n"), args: release, env: "RUSTC_WRAPPER=.test/own"},
		{name: "variable of the setting", changes: config("build.rustc-wrapper = \"missing\"\n"), args: release, env: "CARGO_BUILD_RUSTC_WRAPPER=.test/own"},
		{name: "configuration", changes: config("[build]\nrustc-wrapper = \".test/own\"\n"), args: release},
		{name: "name on PATH", changes: config("[build]\nrustc-wrapper = 'own'\n"), args: release},
		{name: "configuration of an installed package", changes: member, args: []string{"install", "--path", "crates/cli"}},
		{name: "argument", args: append(release, "--config", "build.rustc-wrapper='.test/own'")},
		{name: "workspace wrapper too", changes: config("[build]\nrustc-wrapper = \".test/own\"\nrustc-workspace-wrapper = \".test/inner\"\n"), args: release, workspace: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			files := map[string]string{".test/own": ownWrapper, ".test/bin/own": ownWrapper, ".test/inner": ownWrapper}
			maps.Copy(files, tc.changes)
			dir := writeCargoFixture(t, files)
			output := filepath.Join(dir, "target/release/app")
			if tc.args[0] == "install" {
				output = filepath.Join(dir, ".test/home/bin/app")
			}
			var env []string
			if tc.env != "" {
				env = []string{tc.env}
			}
			// Every call of rustc needs a call of the wrapper before.
			check := func(uses *CargoUses, compile bool) {
				t.Helper()
				log := runCargoShim(t, dir, tc.args, uses, env...)
				rustc, own, inner := 0, 0, 0
				for line := range strings.Lines(log) {
					switch {
					case strings.HasPrefix(line, "own "):
						own++
					case strings.HasPrefix(line, "inner "):
						inner++
					case line == "-vV\n" && cargoMinor(t) < 80: // Cargo itself asks without a wrapper.
					default:
						rustc++
					}
				}
				if compiled(log) != compile || rustc == 0 || own != rustc || (inner > 0) != tc.workspace {
					t.Errorf("compiled = %t, want %t, with %d calls of rustc, %d of the wrapper and %d of the workspace wrapper:\n%s", compiled(log), compile, rustc, own, inner, log)
				}
			}
			check(&CargoUses{Copies: []string{output}}, false)
			if got := readAuditPackages(t, output); len(got) < 4 {
				t.Errorf("the program lists only %+v", got)
			}
			check(&CargoUses{Shipped: true}, true)
			runProgram(t, output, "42\n")
		})
	}
}

func TestCargoStubFailsLikeProjectWrapper(t *testing.T) {
	failing := map[string]string{".test/own": "#!/bin/sh\necho 'no server' >&2\nexit 3\n"}
	for _, tc := range []struct {
		name    string
		changes map[string]string
		env     string
		cached  bool // The wrapper is lost after a stub build.
	}{
		{name: "missing in a variable", env: "RUSTC_WRAPPER=.test/own"},
		{name: "missing in the configuration", changes: map[string]string{".cargo/config.toml": "[build]\nrustc-wrapper = \".test/own\"\n"}},
		{name: "missing workspace wrapper", env: "RUSTC_WORKSPACE_WRAPPER=.test/own"},
		{name: "failing", changes: failing, env: "RUSTC_WRAPPER=.test/own"},
		{name: "missing after a build", changes: map[string]string{".test/own": ownWrapper}, env: "RUSTC_WRAPPER=.test/own", cached: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := writeCargoFixture(t, tc.changes)
			uses := &CargoUses{Copies: []string{filepath.Join(dir, "target/release/app")}}
			args := []string{"build", "--release"}
			if tc.cached {
				runCargoShim(t, dir, args, uses, tc.env)
				if err := os.Remove(filepath.Join(dir, ".test/own")); err != nil {
					t.Fatal(err)
				}
			}
			run := func(uses *CargoUses) (int, string) {
				var stderr strings.Builder
				cmd := cargoShimCommand(t, dir, args, uses, tc.env)
				cmd.Stderr = &stderr
				_ = cmd.Run()
				return cmd.ProcessState.ExitCode(), stderr.String()
			}
			wantCode, want := run(nil) // Without uses, the shim is Cargo.
			code, got := run(uses)
			notice, got, _ := strings.Cut(got, "\n")
			if code != wantCode || code == 0 || got != want || !strings.HasPrefix(notice, "bomscan: ") {
				t.Errorf("exit code %d, %q\n%s\nwant %d\n%s", code, notice, got, wantCode, want)
			}
		})
	}
}

// Cargo can reuse what an earlier command left, without calling rustc.
func TestCargoStubSharesTargetDirectory(t *testing.T) {
	cdylib := map[string]string{"Cargo.toml": cargoManifest + "[lib]\ncrate-type = [\"cdylib\", \"rlib\"]\n"}
	release := []string{"build", "--release"}
	for _, toolchain := range []string{"stable", "nightly"} {
		t.Run(toolchain, func(t *testing.T) {
			t.Parallel()
			dir := writeCargoFixture(t, cdylib)
			output := filepath.Join(dir, "target/release/app")
			library := filepath.Join(dir, "target/release/libapp.so")
			uses := &CargoUses{Copies: []string{output, library}}
			var env []string
			if toolchain == "nightly" {
				env = []string{"RUSTC=" + filepath.Join(dir, ".test/nightly/rustc")}
			}
			names := func(name string) (names []string) {
				for _, pkg := range readAuditPackages(t, name) {
					names = append(names, pkg.Name)
				}
				return names
			}
			stub := func(want ...string) {
				t.Helper()
				if log := runCargoShim(t, dir, release, uses, env...); compiled(log) {
					t.Errorf("the shim compiled:\n%s", log)
				}
				for _, name := range []string{output, library} {
					if got := names(name); !slices.Equal(got, want) {
						t.Errorf("%s lists %v, want %v", name, got, want)
					}
				}
			}
			real := func(fresh bool, args ...string) {
				t.Helper()
				if log := runCargoShim(t, dir, args, nil, env...); compiled(log) == fresh {
					t.Errorf("cargo %v compiled = %t:\n%s", args, !fresh, log)
				}
				runProgram(t, output, "42\n")
				if f, err := elf.Open(library); err != nil || f.Section(".dep-v0") != nil {
					t.Errorf("%s is a stub or invalid: %v", library, err)
				}
			}
			write := func(name, content string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			stub("app", "dep", "helper", "macros")
			real(false, release...)
			stub("app", "dep", "helper", "macros")
			real(true, release...)
			stub("app", "dep", "helper", "macros")

			// dep loses a dependency, and app gets one through a feature.
			write("dep/Cargo.toml", noBuildScripts["dep/Cargo.toml"])
			stub("app", "dep", "macros")
			write("Cargo.toml", strings.Replace(cdylib["Cargo.toml"], "[dependencies]\n", "[features]\ndefault = [\"more\"]\nmore = [\"dep:helper\"]\n[dependencies]\nhelper = { path = \"helper\", optional = true }\n", 1))
			stub("app", "dep", "helper", "macros")
			real(false, release...)
			write("Cargo.toml", cdylib["Cargo.toml"])
			stub("app", "dep", "macros")
			real(false, release...)
			real(true, release...)
			stub("app", "dep", "macros")

			// These run what they build.
			if log := runCargoShim(t, dir, []string{"run", "--release"}, uses, env...); strings.Contains(log, rustcStubID) {
				t.Errorf("cargo run used stubs:\n%s", log)
			}
			runProgram(t, output, "42\n")
			stub("app", "dep", "macros")
			runCargoShim(t, dir, []string{"test", "--release"}, uses, env...)
		})
	}
}

// Another recipe can share the target directory and copy more.
func TestCargoStubChecksFreshBuildScripts(t *testing.T) {
	dir := writeCargoFixture(t, nil)
	release := []string{"build", "--release"}
	if log := runCargoShim(t, dir, release, CargoUses{Copies: []string{"target/release/app"}}.below(dir)); compiled(log) {
		t.Errorf("the shim compiled:\n%s", log)
	}
	want := readAuditPackages(t, filepath.Join(dir, "target/release/app"))
	if log := runCargoShim(t, dir, release, CargoUses{Copies: []string{"target/release/app", "assets"}}.below(dir)); !compiled(log) {
		t.Errorf("Cargo did not compile:\n%s", log)
	}
	// What the failed run removed must not count as fresh.
	runCargoShim(t, dir, release, CargoUses{Copies: []string{"target/release/app"}}.below(dir))
	if got := readAuditPackages(t, filepath.Join(dir, "target/release/app")); !reflect.DeepEqual(got, want) {
		t.Errorf("lists %+v\nwant %+v", got, want)
	}
}

// auditFixture has every kind of dependency. Cargo takes the crates of vendor in
// place of crates.io.
var auditFixture = map[string]string{
	"Cargo.toml":         "[workspace]\nresolver = \"2\"\nmembers = [\"app\", \"tool\"]\n",
	".cargo/config.toml": installConfig,
	"app/Cargo.toml": `[package]
name = "app"
version = "1.0.0"
edition = "2021"
[features]
default = ["extra"]
[dependencies]
normal = "1"
both = "1"
renamed = { package = "original", version = "1" }
fork = { git = "file://@REPO@" }
macros = { path = "../macros" }
extra = { version = "1", optional = true }
never = { version = "1", optional = true }
[build-dependencies]
both = "1"
onlybuild = "1"
[target.'cfg(unix)'.dependencies]
unixonly = "1"
[target.'cfg(windows)'.dependencies]
winonly = "1"
[dev-dependencies]
devonly = "1"
`,
	"app/build.rs":           "fn main() { both::run(); onlybuild::run() }\n",
	"app/src/main.rs":        "macros::nothing!();\nfn main() { normal::run(); both::run(); renamed::run(); fork::run(); extra::run(); unixonly::run() }\n",
	"tool/Cargo.toml":        "[package]\nname = \"tool\"\nversion = \"2.0.0\"\nedition = \"2021\"\n[dependencies]\nnormal = \"1\"\nonlytool = \"1\"\n",
	"tool/src/main.rs":       "fn main() { normal::run(); onlytool::run() }\n",
	"macros/Cargo.toml":      "[package]\nname = \"macros\"\nversion = \"0.6.0\"\nedition = \"2021\"\n[lib]\nproc-macro = true\n[dependencies]\nmacrohelper = \"1\"\nboth = \"1\"\n",
	"macros/src/lib.rs":      "#[proc_macro]\npub fn nothing(_: proc_macro::TokenStream) -> proc_macro::TokenStream { macrohelper::run(); \"\".parse().unwrap() }\n",
	".test/repo/Cargo.toml":  "[package]\nname = \"fork\"\nversion = \"0.3.0\"\n",
	".test/repo/src/lib.rs":  "pub fn run() {}\n",
	"vendor/normal/build.rs": "extern crate scripthelper;\nfn main() { scripthelper::run() }\n",
}

func TestCargoStubMatchesAuditable(t *testing.T) {
	registry := func(name, kind string) auditPackage {
		return auditPackage{Name: name, Version: "1.0.1", Source: "crates.io", Kind: kind}
	}
	want := map[string][]auditPackage{
		"release/app": {
			{Name: "app", Version: "1.0.0", Source: "local", Root: true},
			registry("both", ""),
			registry("deep", ""),
			registry("extra", ""),
			{Name: "fork", Version: "0.3.0", Source: "git"},
			registry("macrohelper", "build"),
			{Name: "macros", Version: "0.6.0", Source: "local", Kind: "build"},
			registry("normal", ""),
			registry("onlybuild", "build"),
			registry("original", ""),
			registry("scripthelper", "build"),
			registry("shared", ""),
			registry("unixonly", ""),
		},
		"release/tool": {
			registry("deep", ""),
			registry("normal", ""),
			registry("onlytool", ""),
			registry("scripthelper", "build"),
			{Name: "tool", Version: "2.0.0", Source: "local", Root: true},
		},
	}
	files := maps.Clone(auditFixture)
	for name, dependencies := range map[string]string{
		"normal": "deep = \"1\"\n[build-dependencies]\nscripthelper = \"1\"\n", "deep": "", "both": "shared = \"1\"\n", "shared": "", "original": "", "extra": "",
		"never": "", "onlybuild": "", "unixonly": "", "winonly": "", "devonly": "", "onlytool": "", "macrohelper": "", "scripthelper": "",
	} {
		files["vendor/"+name+"/Cargo.toml"] = "[package]\nname = \"" + name + "\"\nversion = \"1.0.1\"\n[dependencies]\n" + dependencies
		files["vendor/"+name+"/src/lib.rs"] = "pub fn run() {}\n"
		files["vendor/"+name+"/.cargo-checksum.json"] = `{"files":{}}`
	}
	dir := writeCargoFixture(t, files)
	git := exec.Command("sh", "-c", "git init -q && git add . && git -c user.name=t -c user.email=t@example.org -c commit.gpgsign=false commit -qm t")
	git.Dir = filepath.Join(dir, ".test/repo")
	if out, err := git.CombinedOutput(); err != nil {
		t.Fatalf("git: %v\n%s", err, out)
	}
	manifest := filepath.Join(dir, "app/Cargo.toml")
	if err := os.WriteFile(manifest, []byte(strings.Replace(files["app/Cargo.toml"], "@REPO@", git.Dir, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	stubs := filepath.Join(dir, "stubs")
	if log := runCargoShim(t, dir, []string{"build", "--release", "--target-dir", stubs}, CargoUses{Copies: []string{"release/app", "release/tool"}}.below(stubs)); compiled(log) {
		t.Errorf("the shim compiled:\n%s", log)
	}
	for output, want := range want {
		if got := readAuditPackages(t, filepath.Join(stubs, output)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s lists\n%+v\nwant\n%+v", output, got, want)
		}
	}

	if _, err := exec.LookPath("cargo-auditable"); err != nil {
		t.Log("cargo-auditable is not on PATH, so only the expected lists were compared")
		return
	}
	cmd := exec.Command("cargo", "auditable", "build", "--release")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CARGO_HOME="+filepath.Join(dir, ".test/home"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cargo auditable build: %v\n%s", err, out)
	}
	for output, want := range want {
		if got := readAuditPackages(t, filepath.Join(dir, "target", output)); !reflect.DeepEqual(got, want) {
			t.Errorf("cargo auditable lists for %s\n%+v\nwant\n%+v", output, got, want)
		}
	}
}

// installFixture is a package whose lockfile pins picked 1.1.0, as its
// dev-dependency requires. An install that ignores both picks 1.2.0, which needs
// another crate. Building the workspace without -p builds only dep.
var installFixture = map[string]string{
	"Cargo.toml": strings.Replace(cargoManifest, "[dependencies]\n", "[dependencies]\npicked = \"1\"\n", 1) +
		"picked = \"=1.1.0\"\n[workspace]\nmembers = [\"dep\"]\ndefault-members = [\"dep\"]\n",
	"src/lib.rs":                        "pub fn value() -> i32 { dep::value() + macros::one!() + picked::zero() }\n",
	".cargo/config.toml":                installConfig,
	"vendor/old/Cargo.toml":             "[package]\nname = \"picked\"\nversion = \"1.1.0\"\n",
	"vendor/old/src/lib.rs":             "pub fn zero() -> i32 { 0 }\n",
	"vendor/old/.cargo-checksum.json":   `{"files":{}}`,
	"vendor/new/Cargo.toml":             "[package]\nname = \"picked\"\nversion = \"1.2.0\"\n[dependencies]\nextra = \"2\"\n",
	"vendor/new/src/lib.rs":             "extern crate extra;\npub fn zero() -> i32 { extra::zero() }\n",
	"vendor/new/.cargo-checksum.json":   `{"files":{}}`,
	"vendor/extra/Cargo.toml":           "[package]\nname = \"extra\"\nversion = \"2.0.0\"\n",
	"vendor/extra/src/lib.rs":           "pub fn zero() -> i32 { 0 }\n",
	"vendor/extra/.cargo-checksum.json": `{"files":{}}`,
	"Cargo.lock.bomscan":                "",
	".test/home/bin/existing":           "",
}

const installConfig = "[source.crates-io]\nreplace-with = \"vendor\"\n[source.vendor]\ndirectory = \"vendor\"\n"

// memberFixture moves the package of installFixture to crates/cli. Cargo finds
// its configuration only if it looks in the directory of the package.
func memberFixture() map[string]string {
	files := maps.Clone(installFixture)
	manifest, _, _ := strings.Cut(files["Cargo.toml"], "[workspace]")
	files["crates/cli/Cargo.toml"] = strings.ReplaceAll(manifest, "path = \"", "path = \"../../")
	files["crates/cli/src/lib.rs"] = files["src/lib.rs"]
	files["crates/cli/src/main.rs"] = cargoFixture["src/main.rs"]
	files["crates/cli/.cargo/config.toml"] = strings.Replace(installConfig, "directory = \"", "directory = \"../../", 1)
	files["Cargo.toml"] = "[workspace]\nresolver = \"2\"\nmembers = [\"crates/cli\"]\n"
	delete(files, ".cargo/config.toml")
	return files
}

// writeInstallFixture also lets Cargo write the lockfile.
func writeInstallFixture(t *testing.T, files map[string]string, path string) string {
	t.Helper()
	dir := writeCargoFixture(t, files)
	cmd := exec.Command("cargo", "generate-lockfile")
	cmd.Dir = filepath.Join(dir, path)
	cmd.Env = append(os.Environ(), "CARGO_HOME="+filepath.Join(dir, ".test/home"))
	if out, err := cmd.CombinedOutput(); errors.Is(err, exec.ErrNotFound) {
		t.Skip("needs Cargo and a C linker on PATH")
	} else if err != nil {
		t.Fatalf("cargo generate-lockfile: %v\n%s", err, out)
	}
	return dir
}

// installedPackages runs `cargo install` without the shim and returns the
// packages that Cargo reports as compiled.
func installedPackages(t *testing.T, dir string, args []string) []string {
	t.Helper()
	cmd := exec.Command("cargo", append(args, "--message-format", "json")...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CARGO_HOME="+filepath.Join(dir, ".test/home"))
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("cargo %v: %v\n%s", args, err, &stderr)
	}
	var packages []string
	for line := range strings.Lines(string(out)) {
		var message struct {
			Reason    string `json:"reason"`
			PackageID string `json:"package_id"`
		}
		if err := json.Unmarshal([]byte(line), &message); err != nil {
			t.Fatal(err)
		}
		if message.Reason == "compiler-artifact" {
			// The ID omits a name that equals the last segment of the URL.
			url, pkg, _ := strings.Cut(message.PackageID, "#")
			if fields := strings.Fields(message.PackageID); len(fields) == 3 { // Before Cargo 1.77.
				pkg = fields[0] + "@" + fields[1]
			} else if !strings.Contains(pkg, "@") {
				pkg = path.Base(url) + "@" + pkg
			}
			packages = append(packages, pkg)
		}
	}
	slices.Sort(packages)
	return slices.Compact(packages)
}

// cargoMinor returns the minor version of Cargo. It skips a test without Cargo.
func cargoMinor(t *testing.T) int {
	t.Helper()
	out, err := exec.Command("cargo", "--version").Output()
	if errors.Is(err, exec.ErrNotFound) {
		t.Skip("needs Cargo and a C linker on PATH")
	}
	var got int
	if _, scanErr := fmt.Sscanf(string(out), "cargo 1.%d.", &got); err != nil || scanErr != nil {
		t.Fatalf("cargo --version printed %q: %v", out, errors.Join(err, scanErr))
	}
	return got
}

func TestCargoInstallStubMatchesInstall(t *testing.T) {
	for _, shape := range []struct {
		name, path string
		files      map[string]string
	}{
		{"workspace root", ".", installFixture},
		{"subdirectory", "./crates/cli", memberFixture()},
	} {
		for _, mode := range []struct {
			name  string
			flags []string
			want  []string
		}{
			{"unlocked", nil, []string{"extra@2.0.0", "picked@1.2.0"}},
			{"locked", []string{"--locked"}, []string{"picked@1.1.0"}},
		} {
			t.Run(shape.name+" "+mode.name, func(t *testing.T) {
				t.Parallel()
				picked := mode.want
				if cargoMinor(t) >= 100 {
					picked = []string{"picked@1.1.0"} // Every install uses Cargo.lock.
				}
				args := append([]string{"install", "--path", shape.path}, mode.flags...)
				const output = ".test/home/bin/app"

				real := writeInstallFixture(t, shape.files, shape.path)
				installed := installedPackages(t, real, args)
				if out, err := exec.Command(filepath.Join(real, output)).CombinedOutput(); err != nil || string(out) != "42\n" {
					t.Fatalf("installed binary printed %q: %v", out, err)
				}
				want := append([]string{"app@1.2.3", "dep@0.4.0", "helper@0.5.0", "macros@0.6.0"}, picked...)
				if slices.Sort(want); !slices.Equal(installed, want) {
					t.Fatalf("Cargo installed %v, want %v", installed, want)
				}

				dir := writeInstallFixture(t, shape.files, shape.path)
				uses := &CargoUses{Copies: []string{filepath.Join(dir, output)}}
				if log := runCargoShim(t, dir, args, uses); compiled(log) {
					t.Errorf("the shim compiled:\n%s", log)
				}
				var listed []string
				for _, pkg := range readAuditPackages(t, filepath.Join(dir, output)) {
					listed = append(listed, pkg.Name+"@"+pkg.Version)
					if build := pkg.Name == "helper" || pkg.Name == "macros"; build != (pkg.Kind == "build") {
						t.Errorf("%s has kind %q", pkg.Name, pkg.Kind)
					}
				}
				if slices.Sort(listed); !slices.Equal(listed, installed) {
					t.Errorf("the stub lists %v, but Cargo installs %v", listed, installed)
				}
			})
		}
	}
}

func TestRegistryInstallCompiles(t *testing.T) {
	dir := writeInstallFixture(t, installFixture, ".")
	uses := &CargoUses{Copies: []string{filepath.Join(dir, ".test/home/bin/app")}}
	runCargoShim(t, dir, []string{"install", "--path", "."}, uses)
	// The directory source stands for a registry.
	tool := map[string]string{
		"vendor/tool/Cargo.toml":           "[package]\nname = \"tool\"\nversion = \"3.0.0\"\n[dependencies]\npicked = \"1\"\n",
		"vendor/tool/src/main.rs":          "extern crate picked;\nfn main() { println!(\"{}\", picked::zero()) }\n",
		"vendor/tool/.cargo-checksum.json": `{"files":{}}`,
	}
	for name, content := range tool {
		name = filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if log := runCargoShim(t, dir, []string{"install", "tool"}, uses, "CARGO_TARGET_DIR="+filepath.Join(dir, "target")); !compiled(log) {
		t.Errorf("Cargo did not compile:\n%s", log)
	}
	runProgram(t, filepath.Join(dir, ".test/home/bin/tool"), "0\n")
}

// The directory of a vendored crate does not tell which registry it is from.
func TestCargoCompilesWithUnknownSource(t *testing.T) {
	files := maps.Clone(installFixture)
	for _, name := range []string{"old", "new", "extra"} {
		files["vendor/"+name+"/.cargo-checksum.json"] = `{"files":{},"package":"00"}`
	}
	dir := writeCargoFixture(t, files)
	if log := runCargoShim(t, dir, []string{"install", "--path", "."}, &CargoUses{Copies: []string{filepath.Join(dir, ".test/home/bin/app")}}); !compiled(log) {
		t.Errorf("Cargo did not compile:\n%s", log)
	}
	runProgram(t, filepath.Join(dir, ".test/home/bin/app"), "42\n")
}

// An install before Cargo 1.100 selects versions that Cargo.lock does not have. The
// directory of a crate from a mirror does not name crates.io, but a locked crate from
// there does.
func TestCargoInstallStubFromMirror(t *testing.T) {
	files := maps.Clone(installFixture)
	files["Cargo.toml"] = strings.Replace(files["Cargo.toml"], "picked = \"1\"\n", "picked = \"1\"\nextra = \"2\"\n", 1)
	files[".cargo/config.toml"] = "[source.crates-io]\nreplace-with = \"mirror\"\n[source.mirror]\nlocal-registry = \"mirror\"\n"
	for _, c := range []struct{ dir, name, version, deps, index string }{
		{"old", "picked", "1.1.0", "", "pi/ck/picked"},
		{"new", "picked", "1.2.0", `{"name":"extra","req":"^2","features":[],"optional":false,"default_features":true,"target":null,"kind":"normal"}`, "pi/ck/picked"},
		{"extra", "extra", "2.0.0", "", "ex/tr/extra"},
	} {
		var archive bytes.Buffer
		zw := gzip.NewWriter(&archive)
		tw := tar.NewWriter(zw)
		for _, name := range []string{"Cargo.toml", "src/lib.rs"} {
			content := installFixture["vendor/"+c.dir+"/"+name]
			if err := tw.WriteHeader(&tar.Header{Name: c.name + "-" + c.version + "/" + name, Mode: 0o644, Size: int64(len(content))}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write([]byte(content)); err != nil {
				t.Fatal(err)
			}
		}
		if err := errors.Join(tw.Close(), zw.Close()); err != nil {
			t.Fatal(err)
		}
		files["mirror/"+c.name+"-"+c.version+".crate"] = archive.String()
		files["mirror/index/"+c.index] += fmt.Sprintf("{\"name\":%q,\"vers\":%q,\"deps\":[%s],\"cksum\":\"%x\",\"features\":{},\"yanked\":false}\n",
			c.name, c.version, c.deps, sha256.Sum256(archive.Bytes()))
	}
	dir := writeInstallFixture(t, files, ".")
	output := filepath.Join(dir, ".test/home/bin/app")
	if log := runCargoShim(t, dir, []string{"install", "--path", "."}, &CargoUses{Copies: []string{output}}); compiled(log) {
		t.Errorf("the shim compiled:\n%s", log)
	}
	want := []string{"extra@2.0.0", "picked@1.2.0"}
	if cargoMinor(t) >= 100 {
		want = []string{"extra@2.0.0", "picked@1.1.0"}
	}
	var got []string
	for _, pkg := range readAuditPackages(t, output) {
		if pkg.Source == "crates.io" {
			got = append(got, pkg.Name+"@"+pkg.Version)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("crates.io has %v, want %v", got, want)
	}
}

func TestCrateSource(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "Cargo.lock")
	if err := os.WriteFile(lock, []byte(`version = 4

[[package]]
name = "app"
version = "1.0.0"
dependencies = [
 "serde",
]

[[package]]
name = "serde"
version = "1.0.230"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "00"

[[package]]
name = "private"
version = "2.0.0"
source = "sparse+https://crates.example.org/index/"

[[package]]
name = "twice"
version = "0.1.0"

[[package]]
name = "twice"
version = "0.1.0"
source = "git+https://example.org/twice#0123456789abcdef"

[[patch.unused]]
name = "unused"
version = "0.1.0"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := readCargoLock(lock)
	want := map[[2]string][]string{
		{"app", "1.0.0"}: {"local"}, {"serde", "1.0.230"}: {"crates.io"}, {"private", "2.0.0"}: {"registry"}, {"twice", "0.1.0"}: {"local", "git"},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("sources = %v, %v, want %v", got, err, want)
	}

	for name, content := range map[string]string{"registry": `{"files":{},"package":"00"}`, "git": `{"files":{},"package":null}`} {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name, ".cargo-checksum.json"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for directory, want := range map[string]string{
		"/usr/local/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/serde-1.0.230": "crates.io",
		"/usr/local/cargo/registry/src/github.com-1ecc6299db9ec823/serde-1.0.100":      "crates.io",
		"/usr/local/cargo/registry/src/crates.example.org-0123456789abcdef/a-1.0.0":    "",
		"/usr/local/cargo/git/checkouts/fork-0123456789abcdef/0123456/crates/fork":     "git",
		filepath.Join(dir, "registry"): "",
		filepath.Join(dir, "git"):      "git",
		"/src/app":                     "local",
	} {
		if got := crateSource(directory); got != want {
			t.Errorf("crateSource(%q) = %q, want %q", directory, got, want)
		}
	}
}
