//go:build linux

package shim

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/version"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/Visorian/bomscan/engine/internal/cachefs"
	"golang.org/x/sys/unix"
)

const (
	// MountDir is the read-only mountpoint inside RUN where compiler shims live.
	MountDir = "/.bomscan-shim"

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
	if tryCargoStub(realCargo, args, env) {
		return nil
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
	if sub == "mod" {
		return unix.Exec(realGo, append([]string{realGo}, args...), moduleEnv())
	}
	if sub != "build" && sub != "install" {
		return unix.Exec(realGo, append([]string{realGo}, args...), os.Environ())
	}

	// Fast SBOM stub path for `go build` when CGO_ENABLED=0 and stubbing is allowed.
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

// moduleEnv lets cmd/go overlap more module requests than a small machine has
// CPUs. It uses GOMAXPROCS as the limit, but these requests wait on the network.
func moduleEnv() []string {
	env := os.Environ()
	if _, set := os.LookupEnv("GOMAXPROCS"); !set && runtime.GOMAXPROCS(0) < 16 {
		env = append(env, "GOMAXPROCS=16")
	}
	return env
}

func tryGoBuildStub(realGo string, args []string) (bool, error) {
	if os.Getenv("CGO_ENABLED") != "0" {
		return false, nil
	}
	effective := args
	if flags := strings.Fields(os.Getenv("GOFLAGS")); len(flags) > 0 && len(args) > 0 {
		effective = append([]string{args[0]}, flags...)
		effective = append(effective, args[1:]...)
	}
	parsed, ok := parseGoBuildArgs(effective, true)
	if !ok {
		return false, nil
	}
	implicit := parsed.outPath == ""
	if info, err := os.Stat(parsed.outPath); err == nil && info.IsDir() {
		return false, nil
	}

	// Query real Go env for GOVERSION and target GOARCH.
	envCmd := exec.Command(realGo, "env", "-json", "GOVERSION", "GOOS", "GOARCH", "CGO_ENABLED", "GOAMD64", "GOARM64", "GOFLAGS")
	envOut, err := envCmd.Output()
	if err != nil {
		return false, nil
	}
	var goEnv struct {
		GoVersion  string `json:"GOVERSION"`
		GoFlags    string `json:"GOFLAGS"`
		GOOS       string `json:"GOOS"`
		GOARCH     string `json:"GOARCH"`
		GOAMD64    string `json:"GOAMD64"`
		GOARM64    string `json:"GOARM64"`
		CGOEnabled string `json:"CGO_ENABLED"`
	}
	if json.Unmarshal(envOut, &goEnv) != nil {
		return false, nil
	}
	// GOFLAGS stored by go env -w can supply an unseen -o or -n.
	if implicit && goEnv.GoFlags != os.Getenv("GOFLAGS") {
		return false, nil
	}
	in := GoBuild{
		Args:       effective,
		GoVersion:  goEnv.GoVersion,
		GOOS:       goEnv.GOOS,
		GOARCH:     goEnv.GOARCH,
		GOAMD64:    goEnv.GOAMD64,
		GOARM64:    goEnv.GOARM64,
		CGOEnabled: goEnv.CGOEnabled,
		RunID:      os.Getenv(EnvRunID),
	}
	if !in.supported() {
		return false, nil
	}

	listCmd := exec.Command(realGo, parsed.listArgs(true)...)
	listCmd.Stderr = os.Stderr
	listCmd.Env = moduleEnv()
	listOut, err := listCmd.Output()
	if err != nil {
		return false, nil
	}

	mainPkg, deps, err := parsed.readGoList(listOut)
	if err != nil {
		return false, nil
	}
	if implicit {
		// cmd/go uses the executable basename of Target, including its
		// handling of major-version suffixes such as example.org/tool/v3.
		parsed.outPath = filepath.Base(mainPkg.Target)
		if len(mainPkg.GoFiles) == 0 || !filepath.IsAbs(mainPkg.Target) ||
			!filepath.IsLocal(parsed.outPath) || parsed.outPath == "." {
			return false, nil
		}
	}
	in.WorkDir, err = os.Getwd()
	if err != nil {
		return false, nil
	}
	if mainPkg.Module != nil && parsed.buildVCS != "false" && !in.detectMainVCS(mainPkg.Module, implicit) {
		return false, nil
	}
	absOut, metaPath := parsed.paths(in)
	elf, err := parsed.elf(in, mainPkg, deps, metaPath)
	if err != nil {
		return false, nil
	}

	if err := os.MkdirAll(filepath.Dir(absOut), 0o755); err != nil {
		return false, nil
	}
	if implicit {
		// Leave existing files, directories and symlinks to the real tool.
		f, err := os.OpenFile(absOut, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
		if err != nil {
			return false, nil
		}
		_, err = f.Write(elf)
		if closeErr := f.Close(); err != nil || closeErr != nil {
			return false, nil
		}
	} else if err := os.WriteFile(absOut, elf, 0o755); err != nil {
		return false, nil
	}

	// Persist the lazy-realize recipe outside the snapshot rootfs.
	if _, statErr := os.Stat(StateMountDir); statErr == nil {
		recipeBytes, err := json.Marshal(realizeRecipe{
			RealGo:     realGo,
			WorkDir:    in.WorkDir,
			Args:       args,
			Env:        os.Environ(),
			OutputPath: absOut,
		})
		if err == nil {
			_ = os.WriteFile(metaPath, recipeBytes, 0o600)
		}
	}

	return true, nil
}

func (in *GoBuild) detectMainVCS(mod *goListModule, implicit bool) bool {
	dir := mod.Dir
	if dir == "" {
		return true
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
		return true
	}
	status, ok := gitOut("status", "--porcelain")
	if implicit && !ok {
		return false
	}
	dirty := status != ""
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
	in.VCS = settings
	if implicit {
		root, ok := gitOut("rev-parse", "--show-toplevel")
		rel, err := filepath.Rel(dir, in.WorkDir)
		if !ok || root != dir || err != nil || !filepath.IsLocal(rel) {
			return false
		}
	}
	// Go 1.24 started embedding main module versions. Leave unfamiliar
	// toolchain versions to Go instead of treating them as old releases.
	if !version.IsValid(in.GoVersion) {
		return false
	}
	if version.Compare(in.GoVersion, "go1.24") < 0 {
		return true
	}
	if implicit {
		// Tags on ancestors can affect cmd/go's pseudo-version, even
		// without a tag at HEAD.
		if tag, ok := gitOut("for-each-ref", "--count=1", "refs/tags"); !ok || tag != "" || strings.HasPrefix(mod.Path, "gopkg.in/") {
			return false
		}
		// A newly added or renamed module can yield (devel) even when
		// cmd/go records the Git revision.
		atHead, ok := gitOut("show", "HEAD:go.mod")
		current, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if !ok || err != nil || atHead != strings.TrimSpace(string(current)) {
			return false
		}
	} else if tag, ok := gitOut("describe", "--tags", "--exact-match", "HEAD"); ok && strings.HasPrefix(tag, "v") {
		in.MainVersion = tag
	}
	if in.MainVersion == "" {
		if !hasTime {
			return !implicit
		}
		major := "v0"
		if i := strings.LastIndex(mod.Path, "/v"); i >= 0 {
			if digits := mod.Path[i+2:]; digits != "" && strings.Trim(digits, "0123456789.") == "" {
				// cmd/go can build a main module with an invalid major
				// suffix but cannot derive its pseudo-version.
				if digits[0] == '0' || digits == "1" || strings.Contains(digits, ".") {
					return false
				}
				major = mod.Path[i+1:]
			}
		}
		in.MainVersion = fmt.Sprintf("%s.0.0-%s-%s", major, utcTime.Format("20060102150405"), rev[:12])
	}
	if dirty {
		in.MainVersion += "+dirty"
	}
	return true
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
