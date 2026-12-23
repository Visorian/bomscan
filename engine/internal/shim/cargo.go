//go:build linux

package shim

import (
	"bytes"
	"cmp"
	"compress/zlib"
	"encoding/json"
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
	// Copies are the absolute sources of every COPY --from that reads the stage.
	Copies []string `json:"copies,omitempty"`
	// Shipped is true when the final image contains the whole stage.
	Shipped bool `json:"shipped,omitempty"`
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

// tryCargoStub writes the binary of a `cargo build` as an ELF file that only
// lists its crates. It returns false, having changed nothing, if Cargo has to
// compile.
func tryCargoStub(realCargo string, args, env []string) bool {
	var uses CargoUses
	if json.Unmarshal([]byte(os.Getenv(EnvCargoUses)), &uses) != nil {
		return false
	}
	manifest, ok := cargoManifestArgs(args)
	if !ok {
		return false
	}

	// --unit-graph is unstable. RUSTC_BOOTSTRAP must not reach a compilation,
	// because crates probe it and rustc's answers to those probes are cached.
	var graph cargoUnitGraph
	if !cargoJSON(realCargo, slices.Concat(args, []string{"--unit-graph", "-Z", "unstable-options"}),
		slices.Concat(env, []string{"RUSTC_BOOTSTRAP=1", "CARGO_CACHE_RUSTC_INFO=0"}), &graph) {
		return false
	}
	binary, packages, ok := graph.binary()
	if !ok {
		return false
	}

	var metadata struct {
		TargetDirectory string `json:"target_directory"`
	}
	if !cargoJSON(realCargo, slices.Concat([]string{"metadata", "--no-deps", "--format-version", "1"}, manifest), env, &metadata) ||
		!filepath.IsAbs(metadata.TargetDirectory) {
		return false
	}
	targetDir := resolvePath(metadata.TargetDirectory)
	profile := binary.Profile.Name
	switch profile {
	case "dev":
		profile = "debug"
	case "", "test", "bench":
		return false
	}
	output := filepath.Join(targetDir, binary.Platform, profile, binary.Target.Name)
	if _, err := os.Lstat(output); !os.IsNotExist(err) || !uses.onlyBinary(output, targetDir, graph.hasLocalBuildScript()) {
		return false
	}

	section, err := encodeAuditSection(packages)
	if err != nil {
		return false
	}
	// The build plan allows no later command that could run this file. There is
	// no recipe to realize it, so running it fails.
	elf, err := encodeStubELF(".dep-v0", section, EngineMountPath, filepath.Join(StateMountDir, "cargo"), runtime.GOARCH)
	if err != nil || os.MkdirAll(filepath.Dir(output), 0o755) != nil {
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

// cargoManifestArgs accepts `cargo build` with flags that select packages,
// features, a profile or a target. It returns the --manifest-path flag, which
// `cargo metadata` needs too.
func cargoManifestArgs(args []string) ([]string, bool) {
	if len(args) == 0 || args[0] != "build" {
		return nil, false
	}
	var manifest []string
	for i := 1; i < len(args); i++ {
		name, value, hasValue := strings.Cut(args[i], "=")
		switch name {
		case "--release", "-r", "--locked", "--offline", "--frozen", "--workspace", "--bins",
			"--all-features", "--no-default-features", "--verbose", "-v", "--quiet", "-q":
		case "--package", "-p", "--bin", "--features", "-F", "--profile", "--target",
			"--jobs", "-j", "--color", "--manifest-path":
			if !hasValue {
				if i++; i == len(args) {
					return nil, false
				}
				value = args[i]
			}
			if name == "--manifest-path" {
				manifest = []string{name, value}
			}
		default:
			return nil, false
		}
	}
	return manifest, true
}

func cargoJSON(realCargo string, args, env []string, out any) bool {
	cmd := exec.Command(realCargo, args...)
	cmd.Env = env
	cmd.Stderr = os.Stderr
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
// compiling would have produced, other than the binary at output.
func (uses CargoUses) onlyBinary(output, targetDir string, localBuildScript bool) bool {
	overlapsTarget := func(p string) bool { return isWithin(targetDir, p) || isWithin(p, targetDir) }
	if uses.Shipped && localBuildScript {
		return false
	}
	for _, copied := range uses.Copies {
		p := resolvePath(copied)
		if p == output {
			continue
		}
		if _, err := os.Stat(p); err != nil || localBuildScript || overlapsTarget(p) {
			return false
		}
	}
	return !slices.ContainsFunc(uses.Mounts, func(mount string) bool { return overlapsTarget(resolvePath(mount)) })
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
