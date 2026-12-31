//go:build linux

package shim

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/version"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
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

	EnvGoStub = "BOMSCAN_SHIM_GO_STUB"
	EnvRunID  = "BOMSCAN_SHIM_RUN_ID"
)

// PrepareToolsDir ensures a shim directory exists containing ONLY the
// requested tool shims so images lacking a tool never see phantom
// executables on PATH. Safe to call concurrently.
func PrepareToolsDir(cacheRoot string, tools []string) (string, error) {
	dir := filepath.Join(cacheRoot, "shims", "v2", strings.Join(tools, "-"))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	for _, name := range tools {
		target := filepath.Join(dir, name)
		// The kernel appends the path of the script and its arguments.
		body := "#!" + EngineMountPath + " __shim\n"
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
	switch name := filepath.Base(args[0]); name {
	case "go":
		return execGoShim(args[1:])
	case "cargo":
		return execCargoShim(args[1:])
	case "started":
		return stubStarted(args[1:])
	default:
		if slices.Contains(ELFReaders, name) {
			return execELFReader(name, args[1:])
		}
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

	// Fast SBOM stub path for `go build` when stubbing is allowed.
	if sub == "build" && os.Getenv(EnvGoStub) == "1" {
		if handled, err := tryGoBuildStub(realGo, args); handled {
			return err
		}
	}

	return unix.Exec(realGo, append([]string{realGo}, unoptimized(args)...), os.Environ())
}

// unoptimized disables Go SSA optimizations and inlining (-gcflags=all=-N -l)
// of a build or install that the caller compiles, unless args set -gcflags.
func unoptimized(args []string) []string {
	for _, a := range args[1:] {
		if a == "-gcflags" || strings.HasPrefix(a, "-gcflags=") || a == "--gcflags" || strings.HasPrefix(a, "--gcflags=") {
			return args
		}
	}
	chdir, rest := splitChdir(args[1:])
	return slices.Concat(args[:1], chdir, []string{"-gcflags=all=-N -l"}, rest)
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
	// Quotes keep spaces inside a flag, which strings.Fields would split.
	if strings.ContainsAny(os.Getenv("GOFLAGS"), `'"`) {
		return false, nil
	}
	chdir, rest := splitChdir(args[1:])
	effective := slices.Concat(args[:1], chdir, strings.Fields(os.Getenv("GOFLAGS")), rest)
	parsed, ok := parseGoBuildArgs(effective, true)
	if !ok || (parsed.chdir != "" && len(chdir) == 0) {
		return false, nil
	}
	implicit := parsed.outPath == ""
	// Without this, a tag on an ancestor of HEAD gives another version than cmd/go.
	exact := implicit || parsed.buildMode == "pie" || os.Getenv("CGO_ENABLED") != "0"
	if info, err := os.Stat(parsed.outPath); err == nil && info.IsDir() {
		return false, nil
	}

	// Query real Go env for GOVERSION and target GOARCH.
	envCmd := exec.Command(realGo, slices.Concat([]string{"env"}, chdir, []string{"-json", "GOVERSION", "GOOS", "GOARCH", "CGO_ENABLED", "GOAMD64", "GOARM64", "GOFLAGS", "GOEXPERIMENT"})...)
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
		Experiment string `json:"GOEXPERIMENT"`
	}
	// A program names the experiments in its Go version.
	if json.Unmarshal(envOut, &goEnv) != nil || goEnv.Experiment != "" {
		return false, nil
	}
	// GOFLAGS stored by go env -w can supply an unseen -o, -n or -buildmode.
	if (exact || strings.Contains(goEnv.GoFlags, "buildmode")) && goEnv.GoFlags != os.Getenv("GOFLAGS") {
		return false, nil
	}
	// -ldflags can set the Go version that the program reports.
	if strings.Contains(strings.Join(args, " ")+goEnv.GoFlags, "runtime.buildVersion") {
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
	// Only a dynamic program has libraries or a loader that an ELF reader could miss.
	dynamic := in.CGOEnabled == "1" || parsed.buildMode == "pie"
	if !in.supported() || dynamic && readersBypassShim() {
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
	if mainPkg.Module != nil && parsed.buildVCS != "false" && !in.detectMainVCS(mainPkg.Module, exact) {
		return false, nil
	}
	elf, err := parsed.elf(in, mainPkg, deps)
	if err != nil {
		return false, nil
	}
	absOut := parsed.output(in.WorkDir)
	if markStub() != nil {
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
	} else {
		// Like go build, replace a link, or a file with hard links or another mode, but
		// not /dev/null.
		if info, err := os.Lstat(absOut); err == nil && info.Mode().Type()&^os.ModeSymlink == 0 && os.Remove(absOut) != nil {
			return false, nil
		}
		if err := os.WriteFile(absOut, elf, 0o755); err != nil {
			return false, nil
		}
	}

	return true, nil
}

// detectMainVCS adds what cmd/go records about the repository. With exact it
// returns false where the version of the main module could differ.
func (in *GoBuild) detectMainVCS(mod *goListModule, exact bool) bool {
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
	if exact && !ok {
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
	if exact {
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
	if exact {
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
	} else if tags, ok := gitOut("tag", "--points-at", "HEAD", "--list", "v[0-9]*"); !ok {
		return false
	} else if tags != "" {
		root, ok := gitOut("rev-parse", "--show-toplevel")
		if !ok || root != dir || !releaseTag(tags, mod.Path) {
			return false
		}
		in.MainVersion = tags
	} else if _, ok := gitOut("describe", "--tags", "--match", "v[0-9]*", "--match", "*/v[0-9]*", "--abbrev=0", "HEAD"); ok {
		return false // cmd/go derives the version from this earlier tag.
	}
	if in.MainVersion == "" {
		if !hasTime {
			return !exact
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

var release = regexp.MustCompile(`^(v0|v[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}(-[a-zA-Z][0-9a-zA-Z]*(\.(0|[1-9][0-9]*))*)?$`)

// releaseTag reports whether tag is the version that cmd/go gives a module at the root
// of its repository. It is not if there are several tags or the major version differs.
func releaseTag(tag, modulePath string) bool {
	match := release.FindStringSubmatch(tag)
	if match == nil || strings.HasPrefix(modulePath, "gopkg.in/") {
		return false
	}
	low := match[1] == "v0" || match[1] == "v1"
	if major := path.Base(modulePath); regexp.MustCompile(`^v[0-9.]+$`).MatchString(major) {
		return match[1] == major && !low
	}
	return low
}

// CurrentArchSupported reports whether ELF64 stubs support this CPU architecture.
func CurrentArchSupported() bool {
	return runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64"
}
