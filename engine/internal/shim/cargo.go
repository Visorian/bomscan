//go:build linux

package shim

import (
	"bytes"
	"cmp"
	"compress/zlib"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// EnvCargoUses holds a CargoUses in JSON. Without it, the Cargo shim compiles.
const EnvCargoUses = "BOMSCAN_SHIM_CARGO_USES"

// CargoUses says what the rest of the recipe takes from the stage that runs
// Cargo. The build plan knows these paths, but only Cargo knows its output path.
type CargoUses struct {
	// Copies are the absolute sources of every COPY --from and bind mount that reads
	// the stage.
	Copies []string `json:"copies,omitempty"`
	// Shipped is true when the final image contains the whole stage.
	Shipped bool `json:"shipped,omitempty"`
	// Later is true when a command can read the stage after Cargo.
	Later bool `json:"later,omitempty"`
	// Named are the words of these commands that can be paths in a target directory.
	Named []string `json:"named,omitempty"`
	// Mounts are the mount targets of the RUN. The stage does not keep their files.
	Mounts []string `json:"mounts,omitempty"`
}

// cargoUnitGraph is the part of `cargo build --unit-graph` that the stub needs.
type cargoUnitGraph struct {
	Version int         `json:"version"`
	Units   []cargoUnit `json:"units"`
	Roots   []int       `json:"roots"`
}

type cargoUnit struct {
	PackageID string `json:"pkg_id"`
	Target    struct {
		Kind []string `json:"kind"`
		Name string   `json:"name"`
	} `json:"target"`
	Profile struct {
		Name string `json:"name"`
	} `json:"profile"`
	Platform     string `json:"platform"`
	Mode         string `json:"mode"`
	Dependencies []struct {
		Index int `json:"index"`
	} `json:"dependencies"`
}

// auditPackage is a package in the JSON that cargo-auditable embeds.
type auditPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Source  string `json:"source"`
	Kind    string `json:"kind,omitempty"`
	Root    bool   `json:"root,omitempty"`
}

// cargoGraphCall says how to ask Cargo for the units that a command compiles.
type cargoGraphCall struct {
	global   []string // Options before the subcommand.
	build    []string // The `cargo build` arguments.
	manifest []string // The --manifest-path flag, which `cargo metadata` needs too.
	env      []string // The environment of `cargo metadata`.
	install  *cargoInstall
}

// cargoInstall is a `cargo install --path`.
type cargoInstall struct {
	dir  string // The package directory.
	root string // The directory that contains bin.
}

// tryCargoStub writes the binary of a `cargo build` or `cargo install --path` as
// an ELF file that only lists its crates. It returns false, having changed
// nothing, if Cargo has to compile.
func tryCargoStub(realCargo string, args, env []string) bool {
	var uses CargoUses
	if json.Unmarshal([]byte(os.Getenv(EnvCargoUses)), &uses) != nil || len(args) == 0 {
		return false
	}
	// The flags for the unit graph and for `cargo install` are unstable.
	// RUSTC_BOOTSTRAP must not reach a compilation, because crates probe it and
	// rustc's answers to those probes are cached.
	unstableEnv := slices.Concat(env, []string{"RUSTC_BOOTSTRAP=1", "CARGO_CACHE_RUSTC_INFO=0"})
	var call *cargoGraphCall
	switch args[0] {
	case "build":
		call = cargoBuildCall(args, env)
	case "install":
		call = cargoInstallCall(realCargo, args, unstableEnv)
	}
	if call == nil {
		return false
	}

	var metadata struct {
		Packages []struct {
			ID           string `json:"id"`
			ManifestPath string `json:"manifest_path"`
		} `json:"packages"`
		TargetDirectory string `json:"target_directory"`
	}
	if !cargoJSON(realCargo, slices.Concat(call.global, []string{"metadata", "--no-deps", "--format-version", "1"}, call.manifest), call.env, os.Stderr, &metadata) ||
		!filepath.IsAbs(metadata.TargetDirectory) {
		return false
	}
	targetDir := resolvePath(metadata.TargetDirectory)

	graphArgs := slices.Concat(call.global, call.build, []string{"--unit-graph", "-Z", "unstable-options"})
	if call.install != nil {
		// Without -p, `cargo build` can select other members of the workspace. The
		// manifest is not listed if the path goes through a symlink. An install
		// then searches other parents for the workspace and the configuration.
		for _, pkg := range metadata.Packages {
			if pkg.ManifestPath == filepath.Join(call.install.dir, "Cargo.toml") {
				graphArgs = append(graphArgs, "--package", pkg.ID)
			}
		}
		if !slices.Contains(graphArgs, "--package") {
			return false
		}
	}
	var graph cargoUnitGraph
	if !cargoJSON(realCargo, graphArgs, unstableEnv, os.Stderr, &graph) {
		return false
	}
	binary, packages, ok := graph.binary()
	if !ok {
		return false
	}

	// written are the paths of everything that Cargo would leave behind.
	written := []string{targetDir}
	var output string
	if call.install != nil {
		root := resolvePath(call.install.root)
		output = filepath.Join(root, "bin", binary.Target.Name)
		written = append(written, output, filepath.Join(root, ".crates.toml"), filepath.Join(root, ".crates2.json"))
	} else {
		profile := binary.Profile.Name
		switch profile {
		case "dev":
			profile = "debug"
		case "", "test", "bench":
			return false
		}
		output = filepath.Join(targetDir, binary.Platform, profile, binary.Target.Name)
	}
	if _, err := os.Lstat(output); !os.IsNotExist(err) || markUses() != nil || !uses.onlyBinary(output, written, graph.hasLocalBuildScript()) {
		return false
	}

	section, err := encodeAuditSection(packages)
	if err != nil {
		return false
	}
	elf, err := encodeStubELF(".dep-v0", section, EngineMountPath, os.Getenv(EnvRunID), runtime.GOARCH)
	if err != nil || inRun() && readersBypassShim() || markStub() != nil || os.MkdirAll(filepath.Dir(output), 0o755) != nil {
		return false
	}
	f, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return false
	}
	_, err = f.Write(elf)
	if closeErr := f.Close(); err != nil || closeErr != nil {
		_ = os.Remove(output)
		return false
	}
	return true
}

// cargoBuildCall accepts `cargo build` with flags that select packages,
// features, a profile or a target.
func cargoBuildCall(args, env []string) *cargoGraphCall {
	flags, ok := cargoFlags(args[1:], []string{"--release", "-r", "--workspace"}, []string{"--package", "-p", "--manifest-path"})
	if !ok {
		return nil
	}
	call := &cargoGraphCall{build: args, env: env}
	for _, flag := range flags {
		if flag[0] == "--manifest-path" {
			call.manifest = flag
		}
	}
	return call
}

// cargoInstallCall accepts `cargo install --path` with the same kinds of flags.
// It returns the `cargo build` that resolves dependencies like the install does:
// without dev-dependencies, and with the Cargo configuration of the package
// instead of the one of the working directory.
func cargoInstallCall(realCargo string, args, unstableEnv []string) *cargoGraphCall {
	flags, ok := cargoFlags(args[1:], []string{"--debug", "--force", "-f", "--no-track"}, []string{"--path", "--root"})
	if !ok {
		return nil
	}
	install := &cargoInstall{root: cmp.Or(os.Getenv("CARGO_INSTALL_ROOT"), os.Getenv("CARGO_HOME"))}
	if home := os.Getenv("HOME"); install.root == "" && home != "" {
		install.root = filepath.Join(home, ".cargo")
	}
	var dir string
	var locked bool
	profile := "release"
	build := []string{"build"}
	for _, flag := range flags {
		switch flag[0] {
		case "--path":
			dir = flag[1]
		case "--root":
			install.root = flag[1]
		case "--debug":
			profile = "dev"
		case "--profile":
			profile = flag[1]
		case "--force", "-f", "--no-track":
		case "--locked", "--frozen":
			locked = true
			build = append(build, flag...)
		default:
			build = append(build, flag...)
		}
	}
	cwd, err := os.Getwd()
	if err != nil || dir == "" || install.root == "" {
		return nil
	}
	if cwd, err = filepath.EvalSymlinks(cwd); err != nil {
		return nil
	}
	absolute := func(p string) string {
		if filepath.IsAbs(p) {
			return filepath.Clean(p)
		}
		return filepath.Join(cwd, p)
	}
	install.dir, install.root = absolute(dir), absolute(install.root)
	for _, variable := range os.Environ() {
		name, value, _ := strings.Cut(variable, "=")
		switch {
		case name == "CARGO_HOME", name == "CARGO_TARGET_DIR", name == "CARGO_BUILD_TARGET_DIR":
			// -C changes what a relative path means.
			if !filepath.IsAbs(value) {
				return nil
			}
		case name == "CARGO_RESOLVER_LOCKFILE_PATH", name == "CARGO_RESOLVER_FEATURE_UNIFICATION", strings.HasPrefix(name, "CARGO_UNSTABLE_"):
			return nil
		}
	}

	// -C keeps the toolchain that rustup selects for the working directory.
	global := []string{"-Z", "unstable-options", "-C", install.dir}
	query := slices.Concat(global, []string{"config", "get", "--format", "json-value"})
	if !locked {
		ignoresLock, ok := unlockedInstallIgnoresLock(realCargo)
		if !ok {
			return nil
		}
		if ignoresLock {
			// Point `cargo build` to a lockfile that cannot exist. Cargo before 1.94
			// ignores the setting, but rejects the flag.
			query = slices.Concat([]string{"-Z", "lockfile-path"}, query)
			build = append(build, "-Z", "lockfile-path", "--config", `resolver.lockfile-path="/dev/null/Cargo.lock"`)
		}
	}
	// `cargo install` ignores these resolver settings, and stable Cargo ignores
	// the unstable table unless RUSTC_BOOTSTRAP is set.
	var config struct {
		Unstable any `json:"unstable"`
		Install  struct {
			Root any `json:"root"`
		} `json:"install"`
		Resolver struct {
			LockfilePath       any `json:"lockfile-path"`
			FeatureUnification any `json:"feature-unification"`
		} `json:"resolver"`
	}
	// `cargo config get` prints environment variables to stderr, including tokens.
	if !cargoJSON(realCargo, query, unstableEnv, nil, &config) ||
		config.Unstable != nil || config.Install.Root != nil || config.Resolver.LockfilePath != nil || config.Resolver.FeatureUnification != nil {
		return nil
	}
	return &cargoGraphCall{
		global:  global,
		build:   append(build, "--profile", profile, "-Z", "avoid-dev-deps"),
		env:     unstableEnv,
		install: install,
	}
}

// unlockedInstallIgnoresLock reports whether `cargo install` without --locked
// ignores Cargo.lock, as it did before Cargo 1.100. It is not ok if the version
// does not tell, as for a nightly from the time of that change.
func unlockedInstallIgnoresLock(realCargo string) (ignores, ok bool) {
	out, err := exec.Command(realCargo, "--version").Output()
	var minor int
	if err != nil || strings.HasPrefix(string(out), "cargo 1.100.0-") {
		return false, false
	}
	_, err = fmt.Sscanf(string(out), "cargo 1.%d.", &minor)
	return minor < 100, err == nil
}

// cargoFlags splits arguments into flags, each with its value if it has one. It
// refuses a flag that it does not know. switches and values are the names that
// only one subcommand accepts.
func cargoFlags(args, switches, values []string) ([][]string, bool) {
	switches = append(switches, "--locked", "--offline", "--frozen", "--bins", "--all-features",
		"--no-default-features", "--verbose", "-v", "--quiet", "-q")
	values = append(values, "--bin", "--features", "-F", "--profile", "--target", "--jobs", "-j", "--color")
	var flags [][]string
	for i := 0; i < len(args); i++ {
		name, value, hasValue := strings.Cut(args[i], "=")
		switch {
		case slices.Contains(switches, name):
			flags = append(flags, []string{args[i]})
		case slices.Contains(values, name):
			if !hasValue {
				if i++; i == len(args) {
					return nil, false
				}
				value = args[i]
			}
			flags = append(flags, []string{name, value})
		default:
			return nil, false
		}
	}
	return flags, true
}

func cargoJSON(realCargo string, args, env []string, stderr io.Writer, out any) bool {
	cmd := exec.Command(realCargo, args...)
	cmd.Env = env
	cmd.Stderr = stderr
	data, err := cmd.Output()
	return err == nil && json.Unmarshal(data, out) == nil
}

// binary returns the only binary in the graph and the packages it is built from.
// Cargo also lists the library of a package with a main.rs and a lib.rs. That is
// fine if the binary links it, because a COPY of the .rlib still compiles.
func (g *cargoUnitGraph) binary() (*cargoUnit, []auditPackage, bool) {
	if g.Version != 1 {
		return nil, nil, false
	}
	root := -1
	for _, i := range g.Roots {
		if i < 0 || i >= len(g.Units) || g.Units[i].Mode != "build" || len(g.Units[i].Target.Kind) != 1 {
			return nil, nil, false
		}
		switch g.Units[i].Target.Kind[0] {
		case "bin":
			if root >= 0 {
				return nil, nil, false
			}
			root = i
		case "lib", "rlib":
		default:
			return nil, nil, false
		}
	}
	if root < 0 || !currentLinuxTarget(g.Units[root].Platform) {
		return nil, nil, false
	}

	type visit struct {
		unit  int
		build bool
	}
	seen := make(map[visit]bool, len(g.Units))
	packages := make(map[string]auditPackage)
	for queue := []visit{{unit: root}}; len(queue) > 0; {
		v := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if v.unit < 0 || v.unit >= len(g.Units) {
			return nil, nil, false
		}
		unit := &g.Units[v.unit]
		v.build = v.build || slices.Contains(unit.Target.Kind, "custom-build") || slices.Contains(unit.Target.Kind, "proc-macro")
		if seen[v] {
			continue
		}
		seen[v] = true
		pkg, known := packages[unit.PackageID]
		if !known {
			var ok bool
			if pkg, ok = parsePackageID(unit.PackageID); !ok {
				return nil, nil, false
			}
			pkg.Kind = "build"
			pkg.Root = v.unit == root
		}
		if !v.build {
			pkg.Kind = "" // The format omits the default kind, runtime.
		}
		packages[unit.PackageID] = pkg
		for _, dep := range unit.Dependencies {
			queue = append(queue, visit{dep.Index, v.build})
		}
	}
	for _, i := range g.Roots {
		if !seen[visit{unit: i}] {
			return nil, nil, false
		}
	}

	list := make([]auditPackage, 0, len(packages))
	for _, pkg := range packages {
		list = append(list, pkg)
	}
	slices.SortFunc(list, func(a, b auditPackage) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version), cmp.Compare(a.Source, b.Source))
	})
	return &g.Units[root], list, true
}

// hasLocalBuildScript reports whether the build runs a build script of the
// project itself, which can write anywhere in the source tree.
func (g *cargoUnitGraph) hasLocalBuildScript() bool {
	return slices.ContainsFunc(g.Units, func(u cargoUnit) bool {
		pkg, ok := parsePackageID(u.PackageID)
		return u.Mode == "run-custom-build" && (!ok || pkg.Source == "local")
	})
}

// currentLinuxTarget reports whether a target triple is Linux on this CPU. An
// empty triple is the host.
func currentLinuxTarget(triple string) bool {
	arch := map[string]string{"amd64": "x86_64-", "arm64": "aarch64-"}[runtime.GOARCH]
	return triple == "" || arch != "" && strings.HasPrefix(triple, arch) && strings.Contains(triple, "-linux-")
}

// parsePackageID reads both package ID formats, `name 1.2.3 (source)` and, since
// Cargo 1.77, `source#name@1.2.3`. The newer one omits a name that equals the
// last segment of the source URL.
func parsePackageID(id string) (auditPackage, bool) {
	var pkg auditPackage
	var source string
	if fields := strings.SplitN(id, " ", 3); len(fields) == 3 && strings.HasPrefix(fields[2], "(") {
		pkg.Name, pkg.Version, source = fields[0], fields[1], strings.Trim(fields[2], "()")
	} else {
		var fragment string
		source, fragment, _ = strings.Cut(id, "#")
		var named bool
		if pkg.Name, pkg.Version, named = strings.Cut(fragment, "@"); !named {
			url, _, _ := strings.Cut(source, "?")
			pkg.Name, pkg.Version = path.Base(url), fragment
		}
	}
	kind, _, _ := strings.Cut(source, "+")
	switch {
	case source == "registry+https://github.com/rust-lang/crates.io-index", source == "sparse+https://index.crates.io/":
		pkg.Source = "crates.io"
	case kind == "path":
		pkg.Source = "local"
	case kind == "git":
		pkg.Source = "git"
	case kind == "registry", kind == "sparse":
		pkg.Source = "registry"
	default:
		return pkg, false
	}
	return pkg, pkg.Name != "" && pkg.Version != ""
}

// onlyBinary reports whether the recipe takes nothing from the stage that
// compiling would have written, other than the binary at output.
func (uses CargoUses) onlyBinary(output string, written []string, localBuildScript bool) bool {
	overlaps := func(p string) bool {
		return slices.ContainsFunc(written, func(w string) bool { return isWithin(w, p) || isWithin(p, w) })
	}
	if (uses.Shipped || uses.Later) && localBuildScript {
		return false
	}
	for _, name := range uses.Named {
		// It can be relative to any directory, or below the target of a bind mount.
		if !strings.HasSuffix(output, "/"+strings.TrimLeft(path.Clean(name), "/")) && !strings.HasSuffix(name, output) {
			return false
		}
	}
	for _, copied := range uses.Copies {
		if p := resolvePath(copied); p != output && (localBuildScript || overlaps(p)) {
			return false
		}
	}
	return !slices.ContainsFunc(uses.Mounts, func(mount string) bool { return overlaps(resolvePath(mount)) })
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
