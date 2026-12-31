//go:build linux

package shim

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// EnvCargoUses is a JSON list of what the rest of the recipe takes from the stage that
	// runs Cargo, as absolute paths or relative to where Cargo runs. They can have the
	// wildcards of path.Match. Without the variable, the Cargo shim compiles.
	EnvCargoUses = "BOMSCAN_SHIM_CARGO_USES"
	// envCargoReport is a directory for what a stub build tells the Cargo shim.
	envCargoReport = "BOMSCAN_SHIM_CARGO_REPORT"
	// envCargoInstall is the directory of the programs that `cargo install` writes.
	envCargoInstall = "BOMSCAN_SHIM_CARGO_INSTALL"
	// envCargoTarget is the target directory. Cargo can compile in another one.
	envCargoTarget = "BOMSCAN_SHIM_CARGO_TARGET"
	// envCargoUnlocked is set if the versions can be others than those of Cargo.lock.
	envCargoUnlocked = "BOMSCAN_SHIM_CARGO_UNLOCKED"
	// envCargoAdded names the variables that the shim adds for Cargo.
	envCargoAdded = "BOMSCAN_SHIM_CARGO_ADDED"
	// envRustcWrapper is the wrapper of the project, if it has one.
	envRustcWrapper = "BOMSCAN_SHIM_RUSTC_WRAPPER"
	// rustcWrapper is the name of the shim that Cargo runs instead of rustc. It is
	// on PATH, so it must not be called rustc.
	rustcWrapper = "bomscan-rustc"
	// CargoStubID marks the artifacts and snapshots of a stub build. Bump it when the
	// Cargo stub changes.
	CargoStubID = "bomscan-stub-2"
)

func execCargoShim(args []string) error {
	realCargo, err := findRealExecutable("cargo")
	if err != nil {
		return err
	}
	env := os.Environ()
	command, local := cargoCommand(args)
	builds := os.Getenv(EnvCompile) == "" && (command == "build" || command == "install" || command == "chef")
	if builds {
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
	env = append(env, cratesEnv(realCargo, args, StateMountDir)...)
	// A Cargo command below one with the wrapper belongs to that one.
	if _, nested := os.LookupEnv(envCargoReport); (local || command == "fetch") && !nested {
		if done, err := runCargoStub(realCargo, args, env, allowsShallowGit(realCargo, args)); done || err != nil {
			return err
		}
	}
	if !builds {
		return unix.Exec(realCargo, append([]string{realCargo}, args...), env)
	}
	cmd := exec.Command(realCargo, args...)
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = cmd.Run()
	if exit := (*exec.ExitError)(nil); errors.As(err, &exit) {
		// The project can need its own profile, which the engine uses in the next attempt.
		if err := markStub(); err != nil {
			return err
		}
		os.Exit(exit.ExitCode())
	}
	return err
}

// cargoCommand returns the subcommand, and whether it only builds programs of the
// project. An install from a registry gives later commands a tool to run.
func cargoCommand(args []string) (command string, local bool) {
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; {
		case arg == "--config" || arg == "--color" || arg == "-Z":
			i++
		case strings.HasPrefix(arg, "+") || strings.HasPrefix(arg, "-") && arg != "-C":
		case arg == "build" || arg == "b":
			return "build", true
		case arg == "install":
			return arg, slices.ContainsFunc(args[i+1:], func(a string) bool { return a == "--path" || strings.HasPrefix(a, "--path=") })
		case arg == "chef":
			return arg, slices.Contains(args[i+1:], "cook")
		default:
			return arg, false
		}
	}
	return "", false
}

var configuredWrapper = regexp.MustCompile(`^build\.rustc-wrapper = (?:"([^"\\]*)"|'([^']*)') # (.+)\n$`)

// projectWrapper returns the wrapper that Cargo runs without the shim, or "". It is
// not ok if Cargo does not tell.
func projectWrapper(realCargo string, args []string) (wrapper string, ok bool) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", false
	}
	// As in Cargo, a path is relative to its origin and a name is on PATH.
	resolve := func(value, base string) (string, bool) {
		if strings.Contains(value, "/") && !filepath.IsAbs(value) {
			value = filepath.Join(base, value)
		}
		return value, true
	}
	if value, set := os.LookupEnv("RUSTC_WRAPPER"); set {
		return resolve(value, cwd)
	}
	cmd := cargoQuery(realCargo, args, "config", "get", "--show-origin", "build.rustc-wrapper")
	out, err := cmd.Output()
	if exit := (*exec.ExitError)(nil); errors.As(err, &exit) {
		return "", bytes.Contains(exit.Stderr, []byte("`build.rustc-wrapper` is not set"))
	}
	match := configuredWrapper.FindSubmatch(out)
	if err != nil || match == nil {
		return "", false
	}
	base := cwd
	if origin := string(match[3]); filepath.IsAbs(origin) {
		base = filepath.Dir(filepath.Dir(origin))
	}
	return resolve(string(match[1])+string(match[2]), base)
}

// cargoQuery asks Cargo about the project that args build. It does not run rustc.
func cargoQuery(realCargo string, args []string, question ...string) *exec.Cmd {
	query := []string{"-Z", "unstable-options"}
	if strings.HasPrefix(args[0], "+") {
		query = slices.Insert(query, 0, args[0])
	}
	for i, arg := range args {
		if strings.HasPrefix(arg, "--config=") {
			query = append(query, arg)
		} else if arg == "--config" && i+1 < len(args) {
			query = append(query, arg, args[i+1])
		}
	}
	// An install reads the configuration of the package. -C keeps the toolchain
	// that rustup selects for the working directory.
	if dir := flagValue(args, "--path"); dir != "" {
		query = append(query, "-C", dir)
	}
	cmd := exec.Command(realCargo, append(query, question...)...)
	cmd.Env = append(os.Environ(), "RUSTC_BOOTSTRAP=1") // For the options above and `cargo config`.
	return cmd
}

// cargoTargetDir returns where Cargo leaves programs, or "" if the project does not
// exist yet, as for `cargo chef cook`.
func cargoTargetDir(realCargo string, args []string) (string, error) {
	if dir := flagValue(args, "--target-dir"); dir != "" {
		return filepath.Abs(dir)
	}
	question := []string{"metadata", "--no-deps", "--format-version", "1"}
	if manifest := flagValue(args, "--manifest-path"); manifest != "" {
		question = append(question, "--manifest-path", manifest)
	}
	var metadata struct {
		TargetDirectory string `json:"target_directory"`
	}
	out, err := cargoQuery(realCargo, args, question...).Output()
	if err == nil {
		err = json.Unmarshal(out, &metadata)
	}
	if exit := (*exec.ExitError)(nil); errors.As(err, &exit) {
		return "", nil
	}
	return metadata.TargetDirectory, err
}

func flagValue(args []string, flag string) (value string) {
	for i, arg := range args {
		if v, ok := strings.CutPrefix(arg, flag+"="); ok {
			value = v
		} else if arg == flag && i+1 < len(args) {
			value = args[i+1]
		}
	}
	return value
}

// cargoInstallDir returns where `cargo install` puts programs, unless a
// configuration file changes it.
func cargoInstallDir(args []string) (string, error) {
	root := cmp.Or(flagValue(args, "--root"), os.Getenv("CARGO_INSTALL_ROOT"), cargoHome())
	return filepath.Abs(filepath.Join(root, "bin"))
}

func cargoHome() string {
	return cmp.Or(os.Getenv("CARGO_HOME"), filepath.Join(os.Getenv("HOME"), ".cargo"))
}

// runCargoStub runs Cargo with a wrapper that writes lists of crates instead of
// compiling. It is not done if the real compiler has to do the build. A fetch only
// needs it for shallow clones. The RUN then counts as one with stubs, because a compiled
// offline build needs the engine to repeat it with full clones.
func runCargoStub(realCargo string, args, env []string, shallow bool) (done bool, err error) {
	var uses []string
	command, local := cargoCommand(args)
	if json.Unmarshal([]byte(os.Getenv(EnvCargoUses)), &uses) != nil || !local && !shallow {
		return false, nil
	}
	wrapper, err := exec.LookPath(rustcWrapper)
	if err != nil {
		return false, nil
	}
	dir := ""
	if inRun() {
		if readersBypassShim() {
			return false, nil
		}
		dir = StateMountDir
	}
	if local {
		if err := markUses(); err != nil {
			return false, err
		}
	}
	for i, name := range uses {
		if uses[i], err = filepath.Abs(name); err != nil {
			return false, nil
		}
	}
	usesEnv, err := json.Marshal(uses)
	if err != nil {
		return false, nil
	}
	installDir, err := cargoInstallDir(args)
	if err != nil {
		return false, nil
	}
	own, ok := projectWrapper(realCargo, args)
	if !ok {
		return false, nil
	}
	targetDir, err := cargoTargetDir(realCargo, args)
	if err != nil {
		return false, nil
	}
	// The name tells the engine that the RUN has stubs, also if Cargo finds fresh ones.
	report, err := os.MkdirTemp(dir, stubFile)
	if err != nil {
		return false, nil
	}
	if dir == "" {
		defer os.RemoveAll(report)
	}

	// The real Cargo repeats what this one prints for other programs, and an error.
	var stdout bytes.Buffer
	stderr := &heldErrors{out: os.Stderr}
	cmd := exec.Command(realCargo, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, &stdout, stderr
	cmd.WaitDelay = time.Second // A wrapper can leave a server behind.
	// Cargo hashes the last variable into every file name, also where the version of
	// rustc does not count: for a nightly and for a cdylib of the project. A build
	// script that is fresh for one recipe can write what another one copies.
	stubID := fmt.Sprintf("%s %q", CargoStubID, uses)
	cmd.Env = append(env, "RUSTC_WRAPPER="+wrapper, envRustcWrapper+"="+own, envCargoReport+"="+report, envCargoInstall+"="+installDir,
		envCargoTarget+"="+targetDir, EnvCargoUses+"="+string(usesEnv),
		// A cached answer of rustc does not depend on the wrapper of the project.
		"CARGO_CACHE_RUSTC_INFO=0", "__CARGO_DEFAULT_LIB_METADATA="+stubID)
	// Before Cargo 1.100, such an install ignores Cargo.lock.
	if command == "install" && !slices.Contains(args, "--locked") && !slices.Contains(args, "--frozen") {
		cmd.Env = append(cmd.Env, envCargoUnlocked+"=1")
	}
	if shallow {
		cmd.Env = append(cmd.Env, shallowGitEnv...)
	}
	var added []string
	for _, entry := range cmd.Env[len(os.Environ()):] {
		name, _, _ := strings.Cut(entry, "=")
		added = append(added, name)
	}
	cmd.Env = append(cmd.Env, envCargoAdded+"="+strings.Join(added, " "))
	if err = cmd.Run(); errors.Is(err, exec.ErrWaitDelay) {
		err = nil
	}
	reason, readErr := os.ReadFile(filepath.Join(report, reasonFile))
	if !os.IsNotExist(readErr) {
		fmt.Fprintf(os.Stderr, "bomscan: Cargo compiles this build: %s\n", reason)
		return false, errors.Join(removeStubs(report), os.RemoveAll(report))
	}
	if shallow && err != nil { // Not every Git server hands out a single commit.
		return runCargoStub(realCargo, args, env, false)
	}
	_, writeErr := os.Stdout.Write(stdout.Bytes())
	_, heldErr := os.Stderr.Write(stderr.held)
	if exit := (*exec.ExitError)(nil); errors.As(err, &exit) {
		// The engine tries again with the compiler if a stub could be the reason.
		if _, err := os.Stat(filepath.Join(report, writtenFile)); err != nil || dir == "" {
			os.RemoveAll(report)
		}
		os.Exit(exit.ExitCode())
	}
	return true, errors.Join(err, writeErr, heldErr)
}

// heldErrors passes on the output of Cargo until a line can be an error.
type heldErrors struct {
	out  io.Writer
	held []byte
	hold bool
}

func (w *heldErrors) Write(p []byte) (int, error) {
	w.held = append(w.held, p...)
	for !w.hold {
		end := bytes.IndexByte(w.held, '\n') + 1
		if end == 0 {
			break
		}
		if w.hold = bytes.Contains(w.held[:end], []byte("error")); w.hold {
			break
		}
		if _, err := w.out.Write(w.held[:end]); err != nil {
			return 0, err
		}
		w.held = w.held[end:]
	}
	return len(p), nil
}

const (
	reasonFile  = "reason"
	writtenFile = "written"
)

// needCompiler reports that stubs cannot describe the build that a Cargo command
// started. The caller has to fail with the returned error. The command then runs
// again as the project wrote it, even if it ignored the failure.
//
// Before that, the shim removes the stubs of the failed run, so no COPY of the
// target directory gets one. What remains are empty directories, and stubs from an
// earlier Cargo command that succeeded.
func needCompiler(reason error) error {
	return errors.Join(reason, os.WriteFile(filepath.Join(os.Getenv(envCargoReport), reasonFile), []byte(reason.Error()), 0o600))
}

// recordStubs notes files and directories for removeStubs.
func recordStubs(names ...string) error {
	f, err := os.OpenFile(filepath.Join(os.Getenv(envCargoReport), writtenFile), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(strings.Join(names, "\n") + "\n")
	return errors.Join(err, f.Close())
}

func removeStubs(report string) error {
	data, err := os.ReadFile(filepath.Join(report, writtenFile))
	if os.IsNotExist(err) {
		return nil
	}
	for name := range strings.Lines(string(data)) {
		name = strings.TrimSuffix(name, "\n")
		err = errors.Join(err, os.RemoveAll(name))
		// Cargo keeps its notes on build/dep-0123 in .fingerprint/dep-0123.
		if build := filepath.Dir(name); filepath.Base(build) == "build" {
			err = errors.Join(err, os.RemoveAll(filepath.Join(filepath.Dir(build), ".fingerprint", filepath.Base(name))))
		}
	}
	return err
}
