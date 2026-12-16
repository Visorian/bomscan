package shim

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/Visorian/bomscan/engine/internal/cachefs"
	"golang.org/x/sys/unix"
)

const (
	// MountDir is the read-only mountpoint inside RUN where compiler shims live.
	MountDir = "/.bomscan-shim"
	// StateMountDir is a read-write mountpoint for lazy-realize build recipes;
	// it is unmounted after RUN so zero metadata leaks into image snapshots.
	StateMountDir = "/.bomscan-shim-state"
	// EngineMountPath is the static bomscan-engine executable mounted inside RUN.
	// Mounted at root (outside read-only MountDir) to avoid nested bind mounts.
	EngineMountPath = "/.bomscan-engine"

	EnvGoStub = "BOMSCAN_SHIM_GO_STUB"
	EnvRunID  = "BOMSCAN_SHIM_RUN_ID"
)

type realizeRecipe struct {
	RealGo     string   `json:"realGo"`
	WorkDir    string   `json:"workDir"`
	Args       []string `json:"args"`
	Env        []string `json:"env"`
	OutputPath string   `json:"outputPath"`
}

// PrepareToolsDir ensures a shim directory exists containing ONLY the
// requested tool shims (go and/or cargo) so images lacking a toolchain never
// see phantom executables on PATH. Safe to call concurrently.
func PrepareToolsDir(cacheRoot string, includeGo, includeCargo bool) (string, error) {
	var subdir string
	scripts := make(map[string]string, 2)
	switch {
	case includeGo && includeCargo:
		subdir = "go-cargo"
		scripts["go"] = "#!/bin/sh\nexec " + EngineMountPath + " __shim go \"$@\"\n"
		scripts["cargo"] = "#!/bin/sh\nexec " + EngineMountPath + " __shim cargo \"$@\"\n"
	case includeGo:
		subdir = "go"
		scripts["go"] = "#!/bin/sh\nexec " + EngineMountPath + " __shim go \"$@\"\n"
	case includeCargo:
		subdir = "cargo"
		scripts["cargo"] = "#!/bin/sh\nexec " + EngineMountPath + " __shim cargo \"$@\"\n"
	default:
		return "", nil
	}
	dir := filepath.Join(cacheRoot, "shims", "v1", subdir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	for name, body := range scripts {
		target := filepath.Join(dir, name)
		if cur, err := os.ReadFile(target); err == nil && string(cur) == body {
			continue
		}
		if err := cachefs.WriteFile(target, []byte(body), 0o755); err != nil {
			return "", err
		}
	}
	return dir, nil
}

// Exec dispatches `bomscan-engine __shim <kind> [args...]`.
func Exec(args []string) error {
	if len(args) == 0 {
		return errors.New("shim requires subcommand")
	}
	switch args[0] {
	case "go":
		return execGoShim(args[1:])
	case "cargo":
		return execCargoShim(args[1:])
	case "realize":
		return execRealize(args[1:])
	default:
		return fmt.Errorf("unknown shim command %q", args[0])
	}
}

func findRealExecutable(name string) (string, error) {
	pathEnv := os.Getenv("PATH")
	for dir := range strings.SplitSeq(pathEnv, ":") {
		if dir == "" || dir == MountDir || strings.HasPrefix(dir, MountDir+"/") {
			continue
		}
		candidate := filepath.Join(dir, name)
		info, err := os.Stat(candidate)
		if err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("real %s executable not found in PATH", name)
}

func execCargoShim(args []string) error {
	realCargo, err := findRealExecutable("cargo")
	if err != nil {
		return err
	}
	env := os.Environ()
	if len(args) > 0 && (args[0] == "build" || args[0] == "install") {
		defaults := map[string]string{
			"CARGO_PROFILE_RELEASE_OPT_LEVEL":     "0",
			"CARGO_PROFILE_RELEASE_LTO":           "false",
			"CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "256",
			"CARGO_PROFILE_RELEASE_DEBUG":         "0",
		}
		for k, v := range defaults {
			if _, ok := os.LookupEnv(k); !ok {
				env = append(env, k+"="+v)
			}
		}
	}
	return unix.Exec(realCargo, append([]string{realCargo}, args...), env)
}

func execGoShim(args []string) error {
	realGo, err := findRealExecutable("go")
	if err != nil {
		return err
	}
	if len(args) == 0 {
		return unix.Exec(realGo, []string{realGo}, os.Environ())
	}
	sub := args[0]
	if sub != "build" && sub != "install" {
		return unix.Exec(realGo, append([]string{realGo}, args...), os.Environ())
	}

	// Fast SBOM stub path for `go build -o <file>` when CGO_ENABLED=0 and stubbing is allowed.
	if sub == "build" && os.Getenv(EnvGoStub) == "1" {
		if handled, err := tryGoBuildStub(realGo, args); handled {
			return err
		}
	}

	// Fallback for CGO_ENABLED=1, go install, or unstubbable builds: disable Go
	// SSA optimizations and inlining (-gcflags=all=-N -l) unless caller set -gcflags.
	finalArgs := args
	hasGCFlags := false
	for _, a := range args[1:] {
		if a == "-gcflags" || strings.HasPrefix(a, "-gcflags=") || a == "--gcflags" || strings.HasPrefix(a, "--gcflags=") {
			hasGCFlags = true
			break
		}
	}
	if !hasGCFlags {
		finalArgs = make([]string, 0, len(args)+1)
		finalArgs = append(finalArgs, sub, "-gcflags=all=-N -l")
		finalArgs = append(finalArgs, args[1:]...)
	}
	return unix.Exec(realGo, append([]string{realGo}, finalArgs...), os.Environ())
}

type parsedGoBuild struct {
	outPath    string
	chdir      string
	tags       string
	ldflags    string
	buildVCS   string
	trimpath   bool
	listFlags  []string
	pkgArgs    []string
	cgoEnabled string
}

func parseGoBuildArgs(args []string) (parsedGoBuild, bool) {
	res := parsedGoBuild{cgoEnabled: os.Getenv("CGO_ENABLED")}
	// Flags taking a separate value argument in `go build`.
	valueFlags := map[string]bool{
		"o": true, "C": true, "asmflags": true, "buildmode": true, "buildvcs": true,
		"compiler": true, "covermode": true, "coverpkg": true, "gccgoflags": true,
		"gcflags": true, "installsuffix": true, "ldflags": true, "mod": true,
		"modfile": true, "overlay": true, "p": true, "pgo": true, "pkgdir": true,
		"tags": true, "toolexec": true,
	}
	// Flags that affect package resolution and must be forwarded to `go list`.
	forwardListFlags := map[string]bool{
		"tags": true, "mod": true, "modfile": true, "overlay": true, "C": true,
	}
	var allArgs []string
	if goflags := strings.TrimSpace(os.Getenv("GOFLAGS")); goflags != "" {
		allArgs = append(allArgs, strings.Fields(goflags)...)
	}
	if len(args) > 1 {
		allArgs = append(allArgs, args[1:]...)
	}
	i := 0
	for i < len(allArgs) {
		a := allArgs[i]
		if a == "--" {
			res.pkgArgs = append(res.pkgArgs, allArgs[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			res.pkgArgs = append(res.pkgArgs, a)
			i++
			continue
		}
		trimmed := strings.TrimLeft(a, "-")
		name, val, hasEq := strings.Cut(trimmed, "=")
		if valueFlags[name] {
			if !hasEq {
				if i+1 >= len(allArgs) {
					return res, false
				}
				val = allArgs[i+1]
				i += 2
			} else {
				i++
			}
			switch name {
			case "o":
				res.outPath = val
			case "C":
				res.chdir = val
			case "tags":
				res.tags = val
			case "ldflags":
				res.ldflags = val
			case "buildvcs":
				res.buildVCS = val
			case "buildmode":
				if val != "" && val != "default" && val != "exe" {
					return res, false
				}
			}
			if forwardListFlags[name] {
				res.listFlags = append(res.listFlags, "-"+name+"="+val)
			}
			continue
		}
		// Boolean flag.
		if name == "race" || name == "msan" || name == "asan" {
			// Sanitizers imply cgo.
			return res, false
		}
		if name == "trimpath" {
			res.trimpath = !hasEq || (val != "false" && val != "0")
		}
		i++
	}
	return res, true
}

type goListModule struct {
	Path    string        `json:"Path"`
	Version string        `json:"Version"`
	Sum     string        `json:"Sum"`
	Main    bool          `json:"Main"`
	Dir     string        `json:"Dir"`
	Replace *goListModule `json:"Replace"`
}

type goListPkg struct {
	ImportPath string        `json:"ImportPath"`
	Name       string        `json:"Name"`
	Module     *goListModule `json:"Module"`
	Error      *struct {
		Err string `json:"Err"`
	} `json:"Error"`
}

func tryGoBuildStub(realGo string, args []string) (bool, error) {
	parsed, ok := parseGoBuildArgs(args)
	if !ok {
		return false, nil
	}
	if parsed.cgoEnabled != "0" {
		return false, nil
	}
	if parsed.outPath == "" || strings.HasSuffix(parsed.outPath, "/") {
		return false, nil
	}
	if info, err := os.Stat(parsed.outPath); err == nil && info.IsDir() {
		return false, nil
	}

	// Query real Go env for GOVERSION and target GOARCH.
	envCmd := exec.Command(realGo, "env", "-json", "GOVERSION", "GOOS", "GOARCH", "CGO_ENABLED")
	envOut, err := envCmd.Output()
	if err != nil {
		return false, nil
	}
	var goEnv struct {
		GoVersion  string `json:"GOVERSION"`
		GOOS       string `json:"GOOS"`
		GOARCH     string `json:"GOARCH"`
		CGOEnabled string `json:"CGO_ENABLED"`
	}
	if json.Unmarshal(envOut, &goEnv) != nil || goEnv.GoVersion == "" {
		return false, nil
	}
	if goEnv.CGOEnabled != "0" || goEnv.GOOS != "linux" {
		return false, nil
	}
	if goEnv.GOARCH != "amd64" && goEnv.GOARCH != "arm64" {
		return false, nil
	}

	// Run `go list -deps -json` to resolve the exact transitive module dependency graph
	// without invoking the Go compiler or linker.
	listArgs := make([]string, 0, len(parsed.listFlags)+len(parsed.pkgArgs)+4)
	listArgs = append(listArgs, "list", "-deps", "-json=ImportPath,Name,Module,Error")
	listArgs = append(listArgs, parsed.listFlags...)
	if len(parsed.pkgArgs) == 0 {
		listArgs = append(listArgs, ".")
	} else {
		listArgs = append(listArgs, parsed.pkgArgs...)
	}
	listCmd := exec.Command(realGo, listArgs...)
	listCmd.Stderr = os.Stderr
	listOut, err := listCmd.Output()
	if err != nil {
		return false, nil
	}

	var mainPkg *goListPkg
	depsByPath := make(map[string]*debug.Module)

	dec := json.NewDecoder(bytes.NewReader(listOut))
	for {
		var pkg goListPkg
		if err := dec.Decode(&pkg); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return false, nil
		}
		if pkg.Error != nil {
			return false, nil
		}
		if pkg.Name == "main" {
			if mainPkg != nil {
				return false, nil
			}
			mainPkg = &pkg
		}
		if pkg.Module == nil {
			continue
		}
		if _, exists := depsByPath[pkg.Module.Path]; !exists {
			dm := &debug.Module{
				Path:    pkg.Module.Path,
				Version: pkg.Module.Version,
				Sum:     pkg.Module.Sum,
			}
			// go list marks every workspace module as Main. Only the
			// module containing the command is the executable's main module.
			if pkg.Module.Main {
				dm.Version = "(devel)"
			}
			if pkg.Module.Replace != nil {
				dm.Replace = &debug.Module{
					Path:    pkg.Module.Replace.Path,
					Version: pkg.Module.Replace.Version,
					Sum:     pkg.Module.Replace.Sum,
				}
			}
			depsByPath[pkg.Module.Path] = dm
		}
	}

	if mainPkg == nil || mainPkg.Module == nil || !mainPkg.Module.Main {
		return false, nil
	}
	mainMod := mainPkg.Module
	delete(depsByPath, mainMod.Path)

	// Build debug.BuildInfo matching `go build` (including -trimpath omitting -ldflags).
	mainVersion := "(devel)"
	var settings []debug.BuildSetting
	settings = append(settings,
		debug.BuildSetting{Key: "-buildmode", Value: "exe"},
		debug.BuildSetting{Key: "-compiler", Value: "gc"},
	)
	if parsed.ldflags != "" && !parsed.trimpath {
		settings = append(settings, debug.BuildSetting{Key: "-ldflags", Value: parsed.ldflags})
	}
	if parsed.tags != "" {
		settings = append(settings, debug.BuildSetting{Key: "-tags", Value: parsed.tags})
	}
	if parsed.trimpath {
		settings = append(settings, debug.BuildSetting{Key: "-trimpath", Value: "true"})
	}
	settings = append(settings,
		debug.BuildSetting{Key: "CGO_ENABLED", Value: goEnv.CGOEnabled},
		debug.BuildSetting{Key: "GOARCH", Value: goEnv.GOARCH},
		debug.BuildSetting{Key: "GOOS", Value: goEnv.GOOS},
	)
	if parsed.buildVCS != "false" {
		var vcsSettings []debug.BuildSetting
		mainVersion, vcsSettings = detectMainVCS(mainMod.Dir)
		settings = append(settings, vcsSettings...)
	}
	deps := make([]*debug.Module, 0, len(depsByPath))
	for _, m := range depsByPath {
		deps = append(deps, m)
	}
	slices.SortFunc(deps, func(a, b *debug.Module) int {
		return strings.Compare(a.Path, b.Path)
	})

	bi := &debug.BuildInfo{
		GoVersion: goEnv.GoVersion,
		Path:      mainPkg.ImportPath,
		Main: debug.Module{
			Path:    mainMod.Path,
			Version: mainVersion,
		},
		Deps:     deps,
		Settings: settings,
	}

	wd, err := os.Getwd()
	if err != nil {
		return false, nil
	}
	absOut := parsed.outPath
	if !filepath.IsAbs(absOut) {
		baseDir := wd
		if parsed.chdir != "" {
			if filepath.IsAbs(parsed.chdir) {
				baseDir = parsed.chdir
			} else {
				baseDir = filepath.Join(wd, parsed.chdir)
			}
		}
		absOut = filepath.Join(baseDir, absOut)
	}

	// Persist lazy-realize recipe inside StateMountDir (outside snapshot rootfs),
	// scoped by per-RUN ID so concurrent stages writing the same path never collide.
	sum := sha256.Sum256([]byte(os.Getenv(EnvRunID) + "\x00" + absOut))
	metaPath := filepath.Join(StateMountDir, hex.EncodeToString(sum[:16])+".json")
	if _, statErr := os.Stat(StateMountDir); statErr == nil {
		recipeBytes, err := json.Marshal(realizeRecipe{
			RealGo:     realGo,
			WorkDir:    wd,
			Args:       args,
			Env:        os.Environ(),
			OutputPath: absOut,
		})
		if err == nil {
			_ = os.WriteFile(metaPath, recipeBytes, 0o600)
		}
	}

	if err := os.MkdirAll(filepath.Dir(absOut), 0o755); err != nil {
		return false, nil
	}
	if err := EmitGoBuildInfoELF(absOut, bi, EngineMountPath, metaPath, goEnv.GOARCH); err != nil {
		return false, nil
	}
	return true, nil
}

func detectMainVCS(dir string) (string, []debug.BuildSetting) {
	if dir == "" {
		return "(devel)", nil
	}
	gitOut := func(gitArgs ...string) (string, bool) {
		cmd := exec.Command("git", append([]string{"-C", dir}, gitArgs...)...)
		out, err := cmd.Output()
		if err != nil {
			return "", false
		}
		return strings.TrimSpace(string(out)), true
	}
	rev, ok := gitOut("rev-parse", "HEAD")
	if !ok || len(rev) < 12 {
		return "(devel)", nil
	}
	dirty := false
	if status, ok := gitOut("status", "--porcelain"); ok && status != "" {
		dirty = true
	}
	settings := []debug.BuildSetting{
		{Key: "vcs", Value: "git"},
		{Key: "vcs.revision", Value: rev},
	}
	var utcTime time.Time
	var hasTime bool
	if ts, ok := gitOut("show", "-s", "--format=%cI", "HEAD"); ok && ts != "" {
		if parsed, err := time.Parse(time.RFC3339, ts); err == nil {
			utcTime = parsed.UTC()
			hasTime = true
			settings = append(settings, debug.BuildSetting{Key: "vcs.time", Value: utcTime.Format(time.RFC3339)})
		} else {
			settings = append(settings, debug.BuildSetting{Key: "vcs.time", Value: ts})
		}
	}
	if dirty {
		settings = append(settings, debug.BuildSetting{Key: "vcs.modified", Value: "true"})
	} else {
		settings = append(settings, debug.BuildSetting{Key: "vcs.modified", Value: "false"})
	}
	if tag, ok := gitOut("describe", "--tags", "--exact-match", "HEAD"); ok && strings.HasPrefix(tag, "v") {
		ver := tag
		if dirty {
			ver += "+dirty"
		}
		return ver, settings
	}
	if hasTime {
		ver := fmt.Sprintf("v0.0.0-%s-%s", utcTime.Format("20060102150405"), rev[:12])
		if dirty {
			ver += "+dirty"
		}
		return ver, settings
	}
	return "(devel)", settings
}

// execRealize is invoked by the ELF64 stub trampoline when a subsequent command
// actually executes a stubbed Go binary. It compiles the real Go binary in place
// and execs it with the original argv.
func execRealize(args []string) error {
	if len(args) < 2 {
		return errors.New("realize requires recipe path and argv[0]")
	}
	metaPath := args[0]
	origArgv := args[1:]

	raw, err := os.ReadFile(metaPath)
	if err != nil {
		return fmt.Errorf("read realize recipe %s: %w", metaPath, err)
	}
	var rec realizeRecipe
	if err := json.Unmarshal(raw, &rec); err != nil {
		return fmt.Errorf("parse realize recipe: %w", err)
	}
	// Run real `go build` (with -gcflags=all=-N -l for speed) to overwrite stub.
	buildArgs := make([]string, 0, len(rec.Args)+1)
	buildArgs = append(buildArgs, rec.Args[0], "-gcflags=all=-N -l")
	buildArgs = append(buildArgs, rec.Args[1:]...)
	cmd := exec.Command(rec.RealGo, buildArgs...)
	cmd.Dir = rec.WorkDir
	cmd.Env = rec.Env
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("realize Go binary %s: %w", rec.OutputPath, err)
	}
	// Exec the newly realized real binary with the caller's exact argv & env.
	return unix.Exec(rec.OutputPath, origArgv, os.Environ())
}

// CurrentArchSupported reports whether ELF64 stubs support this CPU architecture.
func CurrentArchSupported() bool {
	return runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64"
}
