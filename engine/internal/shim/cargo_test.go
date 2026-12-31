//go:build linux

package shim

import (
	"cmp"
	"compress/zlib"
	"context"
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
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
	".test/oldcargo/cargo": "#!/bin/sh\ncase \"$*\" in *-C*) exit 1;; *) exec \"$TEST_CARGO\" \"$@\";; esac\n",
	// Cargo 1.93 rejects the flag for a lockfile path and ignores the setting.
	".test/cargo193/cargo": "#!/bin/sh\ncase \"$*\" in *'-Z lockfile-path'*) exit 1;; --version) echo 'cargo 1.93.0'; exit;; esac\nfor arg; do shift; case $arg in resolver.lockfile-path=*) arg=term.quiet=false;; esac; set -- \"$@\" \"$arg\"; done\nexec \"$TEST_CARGO\" \"$@\"\n",
	".test/nightly/cargo":  "#!/bin/sh\ncase \"$*\" in --version) echo 'cargo 1.100.0-nightly';; *) exec \"$TEST_CARGO\" \"$@\";; esac\n",
	".test/newgraph/cargo": "#!/bin/sh\ncase \"$*\" in *--unit-graph*) \"$TEST_CARGO\" \"$@\" | sed 's/\"version\":1,/\"version\":2,/';; *) exec \"$TEST_CARGO\" \"$@\";; esac\n",
}

// runCargoShim runs the shim as RUN does, in its own process, and returns the
// commands it gave rustc. The Cargo home is .test/home.
func runCargoShim(t *testing.T, dir string, args []string, uses *CargoUses, pathDir string, env ...string) string {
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
	cmd.Env = append(os.Environ(), "RUSTC="+filepath.Join(dir, ".test/wrapper/rustc"), "TEST_LOG="+log, "TEST_CARGO="+cargo,
		"CARGO_HOME="+filepath.Join(dir, ".test/home"))
	const secret = "sentinel-secret"
	cmd.Env = append(cmd.Env, "CARGO_REGISTRY_TOKEN="+secret, "CARGO_REGISTRIES_PRIVATE_TOKEN="+secret, "CARGO_HTTP_PROXY=http://user:"+secret+"@127.0.0.1:1")
	cmd.Env = append(cmd.Env, env...)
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
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("cargo %v: %v\n%s", args, err, out)
	}
	if strings.Contains(string(out), secret) {
		t.Errorf("cargo %v printed credentials:\n%s", args, out)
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

// projectState describes every file and directory of the project. Moving a file
// away and back changes the time of its directory.
func projectState(t *testing.T, dir string) map[string]string {
	t.Helper()
	state := make(map[string]string)
	err := filepath.WalkDir(dir, func(name string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Name() == ".test" {
			return filepath.SkipDir
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		var data []byte
		if !entry.IsDir() {
			if data, err = os.ReadFile(name); err != nil {
				return err
			}
		}
		state[name] = info.Mode().String() + info.ModTime().String() + string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return state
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
			pkg, ok := parsePackageID(message.PackageID)
			if !ok {
				t.Fatalf("unknown package ID %q", message.PackageID)
			}
			packages = append(packages, pkg.Name+"@"+pkg.Version)
		}
	}
	slices.Sort(packages)
	return slices.Compact(packages)
}

// requireCargo skips a test if Cargo is missing or older than 1.minor. It
// returns the minor version.
func requireCargo(t *testing.T, minor int) int {
	t.Helper()
	out, err := exec.Command("cargo", "--version").Output()
	if errors.Is(err, exec.ErrNotFound) {
		t.Skip("needs Cargo and a C linker on PATH")
	}
	var got int
	if _, scanErr := fmt.Sscanf(string(out), "cargo 1.%d.", &got); err != nil || scanErr != nil {
		t.Fatalf("cargo --version printed %q: %v", out, errors.Join(err, scanErr))
	}
	if got < minor {
		t.Skipf("needs Cargo 1.%d, found 1.%d", minor, got)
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
			minor int // The oldest Cargo 1.x that the shim supports.
			flags []string
			want  []string
		}{
			{"unlocked", 94, nil, []string{"extra@2.0.0", "picked@1.2.0"}},
			{"locked", 77, []string{"--locked"}, []string{"picked@1.1.0"}},
		} {
			t.Run(shape.name+" "+mode.name, func(t *testing.T) {
				t.Parallel()
				picked := mode.want
				if requireCargo(t, mode.minor) >= 100 {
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
				before := projectState(t, dir)
				uses := &CargoUses{Copies: []string{filepath.Join(dir, output)}, Mounts: []string{filepath.Join(dir, ".test/home/registry")}}
				if log := runCargoShim(t, dir, args, uses, ""); compiled(log) {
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
				if after := projectState(t, dir); !maps.Equal(after, before) {
					t.Errorf("the shim changed the project from\n%v\nto\n%v", before, after)
				}
			})
		}
	}
}

func TestCargoInstallCompiles(t *testing.T) {
	const output = ".test/home/bin/app"
	install := []string{"install", "--path", "."}
	config := func(extra string) map[string]string {
		return map[string]string{".cargo/config.toml": installConfig + extra}
	}
	for _, tc := range []struct {
		name    string
		changes map[string]string
		args    []string
		uses    CargoUses
		path    string
		env     string
		output  string
	}{
		{name: "Cargo without -C", args: install, path: "oldcargo"},
		{name: "Cargo without a lockfile setting", args: install, path: "cargo193"},
		{name: "Cargo that may use the lockfile or not", args: install, path: "nightly"},
		{name: "two binaries", changes: map[string]string{"src/bin/other.rs": "fn main() {}\n"}, args: install},
		{name: "existing output", changes: map[string]string{output: "old"}, args: append(install, "--force")},
		{name: "flag that moves the output", args: append(install, "--target-dir", "out")},
		{name: "named package", args: append(install, "app")},
		{name: "path behind a symlink", args: []string{"install", "--path", ".test/link"}},
		{name: "copied bin directory", args: install, uses: CargoUses{Copies: []string{".test/home/bin"}}},
		{name: "copied install record", changes: map[string]string{".test/home/.crates.toml": ""}, args: install, uses: CargoUses{Copies: []string{".test/home/.crates.toml"}}},
		{name: "copied target directory", changes: map[string]string{"target/keep": ""}, args: install, uses: CargoUses{Copies: []string{"target"}}},
		{name: "mounted Cargo home", args: install, uses: CargoUses{Mounts: []string{".test/home"}}},
		{name: "relative target directory", args: install, env: "CARGO_TARGET_DIR=out"},
		{name: "unstable variable", args: install, env: "CARGO_UNSTABLE_MINIMAL_VERSIONS=true"},
		{name: "unstable configuration", changes: config("[unstable]\nminimal-versions = true\n"), args: install},
		{name: "configured lockfile", changes: config("[resolver]\nlockfile-path = \"other/Cargo.lock\"\n"), args: install},
		{name: "configured install root", changes: config("[install]\nroot = \".test/configured/\"\n"), args: install, uses: CargoUses{Shipped: true}, output: ".test/configured/bin/app"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			files := maps.Clone(installFixture)
			// Without build scripts, only the case itself can make Cargo compile.
			files["dep/Cargo.toml"] = "[package]\nname = \"dep\"\nversion = \"0.4.0\"\nbuild = false\n"
			maps.Copy(files, tc.changes)
			dir := writeInstallFixture(t, files, ".")
			if err := os.Symlink(dir, filepath.Join(dir, ".test/link")); err != nil {
				t.Fatal(err)
			}
			binary := cmp.Or(tc.output, output)
			if !tc.uses.Shipped {
				tc.uses.Copies = append(tc.uses.Copies, binary)
			}
			for _, names := range [][]string{tc.uses.Copies, tc.uses.Mounts} {
				for i, name := range names {
					names[i] = filepath.Join(dir, name)
				}
			}
			var env []string
			if tc.env != "" {
				env = []string{tc.env}
			}
			log := runCargoShim(t, dir, tc.args, &tc.uses, tc.path, env...)
			if !compiled(log) {
				t.Errorf("Cargo did not compile:\n%s", log)
			}
			if out, err := exec.Command(filepath.Join(dir, binary)).CombinedOutput(); err != nil || string(out) != "42\n" {
				t.Errorf("installed binary printed %q: %v", out, err)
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
	if uses := (CargoUses{Copies: []string{filepath.Join(link, "release/app")}}); !uses.onlyBinary(output, []string{target}, false) {
		t.Error("did not recognize the binary behind a symlink")
	}
	if uses := (CargoUses{Copies: []string{link}}); uses.onlyBinary(output, []string{target}, false) {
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

func TestCargoUsesOnlyBinary(t *testing.T) {
	const output = "/nowhere/target/release/app"
	for _, tc := range []struct {
		name   string
		uses   CargoUses
		script bool
		want   bool
	}{
		{name: "copy", uses: CargoUses{Copies: []string{output}}, script: true, want: true},
		{name: "copy of what a later command writes", uses: CargoUses{Copies: []string{"/generated", output}, Later: true}, want: true},
		{name: "copy of what a build script can write", uses: CargoUses{Copies: []string{"/generated", output}}, script: true},
		{name: "later command after a build script", uses: CargoUses{Later: true}, script: true},
		{name: "names of the program", uses: CargoUses{Later: true, Named: []string{output, "./target/release/app", "release/app", "/mounted" + output}}, want: true},
		{name: "directory", uses: CargoUses{Later: true, Named: []string{"target/release"}}},
		{name: "other output", uses: CargoUses{Later: true, Named: []string{"target/release/libapp.so"}}},
		{name: "wildcard", uses: CargoUses{Later: true, Named: []string{"target/release/*"}}},
		{name: "variable", uses: CargoUses{Later: true, Named: []string{"$TARGET/release/app"}}},
	} {
		if got := tc.uses.onlyBinary(output, []string{"/nowhere/target"}, tc.script); got != tc.want {
			t.Errorf("%s: %t", tc.name, got)
		}
	}
}
