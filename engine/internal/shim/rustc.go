//go:build linux

package shim

import (
	"bytes"
	"cmp"
	"compress/zlib"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// rustcCall is the part of a rustc command that a stub needs.
type rustcCall struct {
	name    string
	suffix  string
	outDir  string
	target  string
	source  string
	types   []string
	emit    []string
	externs []string
	prints  bool
	refused error // Why a stub cannot replace the output.
}

// crate is a package that rustc compiles. Its directory tells where it comes from.
type crate struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Dir     string `json:"dir"`
}

// listedCrate is an entry of the list that a stub build writes in place of
// metadata, libraries and the output of build scripts. Build is true if a program
// with this library uses the crate only while Cargo builds it.
type listedCrate struct {
	crate
	Build bool `json:"build,omitempty"`
}

const (
	crateListHeader = rustcStubID + " crates\n"
	// buildCratesFile is what the substitute for a build script leaves in OUT_DIR.
	buildCratesFile = ".bomscan-crates"
)

// auditPackage is a package in the JSON that cargo-auditable embeds.
type auditPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Source  string `json:"source"`
	Kind    string `json:"kind,omitempty"`
	Root    bool   `json:"root,omitempty"`
}

// execRustcShim is what Cargo runs instead of rustc. The arguments start with
// rustc, or with RUSTC_WORKSPACE_WRAPPER and rustc.
func execRustcShim(args []string) error {
	programs := 1
	if len(args) > 1 && !strings.HasPrefix(args[1], "-") && !strings.HasPrefix(args[1], "@") {
		programs = 2
	}
	if len(args) < programs+1 || os.Getenv(envCargoReport) == "" {
		return errors.New("only Cargo can run the rustc shim")
	}
	if slices.Equal(args[programs:], []string{"-vV"}) {
		if err := askRustc(args); err != nil {
			return needCompiler(err)
		}
		_, err := fmt.Println(rustcStubID)
		return err
	}
	call := parseRustcArgs(args[programs:])
	run := call.writeStubs
	if call.refused == nil && call.outDir == "" && call.prints {
		run = func() error { return askRustc(args) }
	}
	if err := run(); err != nil {
		return needCompiler(err)
	}
	return nil
}

// askRustc runs a command that compiles nothing, as Cargo would without the shim.
func askRustc(args []string) error {
	own := os.Getenv(envRustcWrapper)
	if own != "" {
		args = slices.Insert(slices.Clone(args), 0, own)
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = append(os.Environ(), "RUSTC_WRAPPER="+own)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// parseRustcArgs refuses what could change the output in an unknown way.
func parseRustcArgs(args []string) (call rustcCall) {
	for i := 0; i < len(args); i++ {
		name, value, hasValue := strings.Cut(args[i], "=")
		switch {
		case !strings.HasPrefix(name, "-") || name == "-":
			if call.source != "" || strings.HasPrefix(name, "@") {
				call.refused = fmt.Errorf("unknown rustc argument %q", args[i])
			}
			call.source = args[i]
			continue
		case strings.HasPrefix(name, "--"):
			switch name {
			case "--test", "--verbose", "--version", "--help":
				hasValue = true
			}
		case len(name) > 2 || !strings.Contains("CLlAWDFZo", name[1:]):
			name, value, hasValue = args[i][:2], args[i][2:], true
		}
		if !hasValue {
			if i++; i == len(args) {
				call.refused = fmt.Errorf("rustc argument %q has no value", name)
				return call
			}
			value = args[i]
		}
		switch name {
		case "--crate-name":
			call.name = value
		case "--crate-type":
			call.types = append(call.types, strings.Split(value, ",")...)
		case "--emit":
			call.emit = append(call.emit, strings.Split(value, ",")...)
		case "--out-dir":
			call.outDir = value
		case "--target":
			call.target = value
		case "--extern":
			call.externs = append(call.externs, value)
		case "--print":
			call.prints = true
		case "-C", "--codegen":
			if suffix, ok := strings.CutPrefix(value, "extra-filename="); ok {
				call.suffix = suffix
			}
		case "--test", "-o":
			call.refused = fmt.Errorf("unsupported rustc argument %s", name)
		}
	}
	return call
}

// writeStubs writes the files that rustc was asked for. Libraries and metadata
// list the crates they are made of, and a program has that list as .dep-v0.
func (call rustcCall) writeStubs() error {
	if call.name == "" || call.source == "" || call.outDir == "" || call.prints || len(call.types) == 0 {
		return cmp.Or(call.refused, errors.New("unknown kind of rustc command"))
	}
	// Cargo keeps its notes on a crate in deps next to that directory.
	notes := filepath.Join(filepath.Dir(call.outDir), ".fingerprint", os.Getenv("CARGO_PKG_NAME")+call.suffix)
	if ownDir(call.outDir) {
		notes = filepath.Dir(call.outDir)
	}
	if err := recordStubs(notes); err != nil {
		return err
	}
	if call.refused != nil {
		return call.refused
	}
	if !currentLinuxTarget(call.target) {
		return fmt.Errorf("target %s", call.target)
	}
	self := crate{Name: os.Getenv("CARGO_PKG_NAME"), Version: os.Getenv("CARGO_PKG_VERSION"), Dir: os.Getenv("CARGO_MANIFEST_DIR")}
	if self.Name == "" || self.Version == "" || self.Dir == "" {
		return errors.New("Cargo names no package")
	}
	// Cargo names every program of a package, but not its build script.
	buildScript := strings.HasPrefix(call.name, "build_script_") && slices.Equal(call.types, []string{"bin"}) && os.Getenv("CARGO_BIN_NAME") == ""
	if buildScript {
		if err := errors.Join(recordStubs(call.outDir), buildScriptUses(self.Dir, call.outDir)); err != nil {
			return err
		}
	}
	list, err := call.crates(self, buildScript || slices.Contains(call.types, "proc-macro"))
	if err != nil {
		return err
	}
	data, err := json.Marshal(list)
	if err != nil {
		return err
	}
	library := []byte(crateListHeader + string(data) + "\n")

	base := filepath.Join(call.outDir, call.name+call.suffix)
	lib := filepath.Join(call.outDir, "lib"+call.name+call.suffix)
	files := make(map[string][]byte)
	var depInfo bool
	for _, emit := range call.emit {
		switch emit {
		case "dep-info":
			depInfo = true
		case "metadata":
			files[lib+".rmeta"] = library
		case "link":
			for _, kind := range call.types {
				switch kind {
				case "lib", "rlib":
					files[lib+".rlib"] = library
				case "proc-macro":
					files[lib+".so"] = library
				case "bin", "cdylib":
					name := base
					if kind == "cdylib" {
						name = lib + ".so"
					}
					if buildScript {
						files[name] = fmt.Appendf(nil, "#!/bin/sh\nset -e\necho \"${OUT_DIR%%/*}\" >> \"$%s/%s\"\ncat > \"$OUT_DIR/%s\" <<'.'\n%s.\n",
							envCargoReport, writtenFile, buildCratesFile, library)
					} else {
						program, err := programStub(list, self)
						if err != nil {
							return err
						}
						files[name] = append(program, library...)
					}
				case "staticlib": // Real ones name no crates either. A linker rejects this.
					files[lib+".a"] = library
				case "dylib":
					files[lib+".so"] = library
				default:
					return fmt.Errorf("unknown crate type %s", kind)
				}
			}
		default:
			return fmt.Errorf("unknown rustc output %s", emit)
		}
	}
	if depInfo {
		var rules strings.Builder
		source := strings.ReplaceAll(call.source, " ", `\ `)
		for name := range files {
			fmt.Fprintf(&rules, "%s: %s\n\n", strings.ReplaceAll(name, " ", `\ `), source)
		}
		files[base+".d"] = fmt.Appendf(nil, "%s%s:\n", &rules, source)
	}
	if err := recordStubs(slices.Collect(maps.Keys(files))...); err != nil {
		return err
	}
	for name, content := range files {
		// Cargo links the file under other names, and they must keep their content.
		if err := os.Remove(name); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.WriteFile(name, content, 0o755); err != nil {
			return err
		}
	}
	return nil
}

// crates lists what the crate is made of, from the lists of its dependencies.
func (call rustcCall) crates(self crate, build bool) ([]listedCrate, error) {
	found := map[crate]bool{self: build}
	// A stub of a program has the list at its end.
	add := func(name string) error {
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		_, content, ok := bytes.Cut(data, []byte(crateListHeader))
		var list []listedCrate
		if !ok || json.Unmarshal(content, &list) != nil || len(list) == 0 {
			return fmt.Errorf("%s does not list its crates", name)
		}
		for _, used := range list {
			onlyBuild, known := found[used.crate]
			found[used.crate] = (build || used.Build) && (!known || onlyBuild)
		}
		return nil
	}
	for _, extern := range call.externs {
		_, file, ok := strings.Cut(extern, "=")
		if !ok {
			// Cargo names this one for procedural macros. It is part of Rust.
			if extern == "proc_macro" {
				continue
			}
			return nil, fmt.Errorf("crate %s without a file", extern)
		}
		if err := add(file); err != nil {
			return nil, err
		}
	}
	for _, variable := range os.Environ() {
		name, value, _ := strings.Cut(variable, "=")
		switch {
		// A package with several build scripts has a variable for each.
		case name == "OUT_DIR" || strings.HasSuffix(name, "_OUT_DIR") && filepath.Base(value) == "out":
			// Cargo does not create the directory if its configuration replaces the script.
			created := value
			if ownDir(value) {
				created = filepath.Join(filepath.Dir(value), "run")
			}
			if _, err := os.Stat(created); os.IsNotExist(err) {
				continue
			}
			if err := add(filepath.Join(value, buildCratesFile)); err != nil {
				return nil, err
			}
		// A dependency on a program or library that the crate does not link.
		case strings.HasPrefix(name, "CARGO_BIN_FILE_"), strings.HasPrefix(name, "CARGO_CDYLIB_FILE_"), strings.HasPrefix(name, "CARGO_STATICLIB_FILE_"):
			if err := add(value); err != nil {
				return nil, err
			}
		}
	}
	list := make([]listedCrate, 0, len(found))
	for used, onlyBuild := range found {
		list = append(list, listedCrate{used, onlyBuild})
	}
	slices.SortFunc(list, func(a, b listedCrate) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version), cmp.Compare(a.Dir, b.Dir))
	})
	return list, nil
}

// buildScriptUses fails if the recipe could take a file that the build script in
// outDir writes. One of the project can write anywhere, others only to OUT_DIR.
func buildScriptUses(dir, outDir string) error {
	var uses CargoUses
	if err := json.Unmarshal([]byte(os.Getenv(EnvCargoUses)), &uses); err != nil {
		return err
	}
	build := filepath.Dir(outDir)
	if ownDir(outDir) {
		build = filepath.Dir(filepath.Dir(build))
	}
	if filepath.Base(build) != "build" || !filepath.IsAbs(outDir) {
		return fmt.Errorf("unknown build script directory %s", outDir)
	}
	profile := resolvePath(filepath.Dir(build))
	targets := []string{filepath.Dir(profile)}
	if target := os.Getenv(envCargoTarget); target != "" {
		targets = append(targets, resolvePath(target))
	}
	local := crateSource(dir) == "local"
	if local && uses.Shipped {
		return errors.New("the image or a later command can use any file that a build script writes")
	}
	workspace, err := os.Getwd()
	if err != nil {
		return err
	}
	for _, copied := range uses.Copies {
		p := resolvePath(copied)
		// With --target, the script runs in another directory than the one it is built in.
		if pathsMeet(p, filepath.Join(profile, "build")) || pathsMeet(p, filepath.Join(filepath.Dir(profile), "*", filepath.Base(profile), "build")) {
			return fmt.Errorf("the recipe copies build script output from %s", copied)
		}
		if !local {
			continue
		}
		// The programs match the pattern even if a file from the script is missing.
		if strings.ContainsAny(filepath.Base(p), "*?[") {
			return fmt.Errorf("a build script can write a file that matches %s", copied)
		}
		existing, err := filepath.Glob(p)
		if err != nil {
			return err
		}
		// What Cargo or a later command creates there is not from the script.
		inProject := pathsMeet(p, resolvePath(workspace)) || pathsMeet(p, resolvePath(dir))
		written := slices.ContainsFunc(targets, func(target string) bool { return isWithin(target, p) }) ||
			filepath.Dir(p) == resolvePath(os.Getenv(envCargoInstall))
		if inProject && !written || slices.ContainsFunc(existing, func(name string) bool {
			_, stub := StubRun(name)
			return !stub
		}) {
			return fmt.Errorf("a build script can write %s", copied)
		}
	}
	return nil
}

// ownDir reports whether outDir is in a directory with all files of a crate, such as
// build/serde/0123/out. Before Cargo 1.100, it is deps, or build/serde-0123 for a build
// script, which writes to build/serde-0123/out.
func ownDir(outDir string) bool {
	return filepath.Base(outDir) == "out" && filepath.Base(filepath.Join(outDir, "../../..")) == "build"
}

// pathsMeet reports whether an absolute pattern matches p, a parent of it or
// something that could be below it. A part of p can be a wildcard too.
func pathsMeet(pattern, p string) bool {
	a, b := strings.Split(filepath.Clean(pattern), "/"), strings.Split(filepath.Clean(p), "/")
	for i := range min(len(a), len(b)) {
		if ok, err := filepath.Match(a[i], b[i]); err == nil && !ok && a[i] != "" && b[i] != "" && b[i] != "*" {
			return false
		}
	}
	return true
}

// programStub returns an ELF file that lists the crates of the program of self.
func programStub(list []listedCrate, self crate) ([]byte, error) {
	locked, err := readCargoLock("Cargo.lock")
	if err != nil {
		return nil, err
	}
	// Vendoring or a mirror changes the directory, but not the lockfile.
	registries := make(map[string]string)
	source := func(c crate) string {
		if sources := locked[[2]string{c.Name, c.Version}]; len(sources) == 1 {
			return sources[0]
		}
		return ""
	}
	for _, used := range list {
		if dir, known := registryDir(used.Dir), source(used.crate); dir != "" && known != "" {
			registries[dir] = known
		}
	}
	packages := make([]auditPackage, 0, len(list))
	for _, used := range list {
		pkg := auditPackage{Name: used.Name, Version: used.Version, Root: used.crate == self}
		// Before Cargo 1.100, an install can select versions that are not locked.
		pkg.Source = cmp.Or(source(used.crate), registries[registryDir(used.Dir)], crateSource(used.Dir))
		if pkg.Source == "" {
			return nil, fmt.Errorf("unknown source of %s %s", used.Name, used.Version)
		}
		if used.Build {
			pkg.Kind = "build" // The format omits the default kind, runtime.
		}
		packages = append(packages, pkg)
	}
	section, err := encodeAuditSection(packages)
	if err != nil {
		return nil, err
	}
	return encodeStubELF(".dep-v0", section, EngineMountPath, os.Getenv(EnvRunID), runtime.GOARCH)
}

// readCargoLock returns the different sources of each name and version. Cargo
// runs rustc in the root of the workspace, where the lockfile is.
func readCargoLock(name string) (map[[2]string][]string, error) {
	data, err := os.ReadFile(name)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	locked := make(map[[2]string][]string)
	text := "\n" + strings.ReplaceAll(string(data), "\r\n", "\n")
	for _, block := range strings.Split(text, "\n[[package]]\n")[1:] {
		block, _, _ = strings.Cut(block, "\n[")
		field := func(key string) string {
			_, value, _ := strings.Cut("\n"+block, "\n"+key+" = \"")
			value, _, _ = strings.Cut(value, "\"")
			return value
		}
		source := "local"
		if value := field("source"); value != "" {
			source = registrySource(value)
		}
		id := [2]string{field("name"), field("version")}
		if !slices.Contains(locked[id], source) {
			locked[id] = append(locked[id], source)
		}
	}
	return locked, nil
}

// registrySource names a source of Cargo.lock as cargo-auditable does.
func registrySource(source string) string {
	kind, _, _ := strings.Cut(source, "+")
	switch {
	case source == "registry+https://github.com/rust-lang/crates.io-index", source == "sparse+https://index.crates.io/":
		return "crates.io"
	case kind == "sparse":
		return "registry"
	}
	return kind
}

// registryDir returns the directory in which Cargo keeps the registry of a crate.
func registryDir(dir string) string {
	if parent := filepath.Dir(dir); filepath.Base(filepath.Dir(parent)) == "src" && strings.Contains(parent, "/registry/src/") {
		return parent
	}
	return ""
}

// crateSource derives the source of a package from the directory where Cargo or
// `cargo vendor` put it. It is empty if that does not tell the registry.
func crateSource(dir string) string {
	if _, rest, ok := strings.Cut(dir, "/registry/src/"); ok {
		if strings.HasPrefix(rest, "index.crates.io-") || strings.HasPrefix(rest, "github.com-1ecc6299db9ec823/") {
			return "crates.io"
		}
		return "" // Of a private registry or a mirror.
	}
	if strings.Contains(dir, "/git/checkouts/") {
		return "git"
	}
	if data, err := os.ReadFile(filepath.Join(dir, ".cargo-checksum.json")); err == nil {
		// Only a registry has checksums of whole packages.
		var checksum struct{ Package *string }
		if json.Unmarshal(data, &checksum) == nil && checksum.Package == nil {
			return "git"
		}
		return ""
	}
	return "local"
}

// currentLinuxTarget reports whether a target triple is Linux on this CPU. An
// empty triple is the host.
func currentLinuxTarget(triple string) bool {
	arch := map[string]string{"amd64": "x86_64-", "arm64": "aarch64-"}[runtime.GOARCH]
	return triple == "" || arch != "" && strings.HasPrefix(triple, arch) && strings.Contains(triple, "-linux-")
}

func isWithin(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && filepath.IsLocal(rel)
}

// resolvePath resolves symlinks in the part of an absolute path that exists.
func resolvePath(p string) string {
	rest := ""
	for dir := filepath.Clean(p); ; dir, rest = filepath.Dir(dir), filepath.Join(filepath.Base(dir), rest) {
		if resolved, err := filepath.EvalSymlinks(dir); err == nil {
			return filepath.Join(resolved, rest)
		}
		if dir == "/" {
			return p
		}
	}
}

func encodeAuditSection(packages []auditPackage) ([]byte, error) {
	data, err := json.Marshal(map[string]any{"packages": packages})
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	zw := zlib.NewWriter(&out)
	if _, err := zw.Write(data); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
