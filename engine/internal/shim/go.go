package shim

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"go/version"
	"io"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
)

const (
	// StateMountDir is where the shims of one RUN report to the engine. It is not
	// part of the image.
	StateMountDir = "/.bomscan-shim-state"
	// EngineMountPath is the static bomscan-engine executable mounted inside RUN.
	// Mounted at root (outside read-only MountDir) to avoid nested bind mounts.
	EngineMountPath = "/.bomscan-engine"
)

// RunID identifies a command by its zero-based position in the parsed Dockerfile.
// A stub contains it, so that the engine knows what to compile if a command needs
// the program.
func RunID(stageIndex, commandIndex int) string {
	return fmt.Sprintf("%d:%d", stageIndex, commandIndex)
}

// GoBuild describes the resolved inputs for a scan-only Go executable.
// Args starts with "build" and includes any effective GOFLAGS. WorkDir is
// the working directory inside the build stage, before applying -C.
type GoBuild struct {
	Args        []string
	GoVersion   string
	GOOS        string
	GOARCH      string
	GOAMD64     string
	GOARM64     string
	CGOEnabled  string
	WorkDir     string
	RunID       string
	MainVersion string
	VCS         []debug.BuildSetting
}

func (in GoBuild) supported() bool {
	return in.GoVersion != "" && (in.CGOEnabled == "0" || in.CGOEnabled == "1") && in.GOOS == "linux" &&
		(in.GOARCH == "amd64" || in.GOARCH == "arm64")
}

// GoListArgs returns the go list arguments used to resolve the actual dependency
// graph for a go build command. Both argument lists omit the go executable.
func GoListArgs(args []string) ([]string, error) {
	parsed, ok := parseGoBuildArgs(args, false)
	if !ok {
		return nil, errors.New("unsupported go build arguments")
	}
	return parsed.listArgs(false), nil
}

// GoBuildELF encodes the same executable as the native Go shim from
// the unmodified output of go list invoked with GoListArgs.
func GoBuildELF(in GoBuild, listing []byte) ([]byte, error) {
	parsed, ok := parseGoBuildArgs(in.Args, false)
	if !ok || !in.supported() {
		return nil, errors.New("unsupported Go build")
	}
	if !filepath.IsAbs(in.WorkDir) || in.RunID == "" {
		return nil, errors.New("Go build requires a stage working directory and RUN identity")
	}
	mainPkg, deps, err := parsed.readGoList(listing)
	if err != nil {
		return nil, err
	}
	return parsed.elf(in, mainPkg, deps)
}

type parsedGoBuild struct {
	outPath   string
	chdir     string
	tags      string
	ldflags   string
	gcflags   string
	asmflags  string
	buildVCS  string
	buildMode string
	trimpath  bool
	listFlags []string
	pkgArgs   []string
}

// splitChdir separates a leading -C from the other flags of a command, because
// Go accepts -C only as the first flag.
func splitChdir(flags []string) (chdir, rest []string) {
	n := 0
	if len(flags) > 0 {
		switch name, _, hasValue := strings.Cut(flags[0], "="); {
		case name != "-C" && name != "--C":
		case hasValue:
			n = 1
		case len(flags) > 1:
			n = 2
		}
	}
	return flags[:n], flags[n:]
}

// parseGoBuildArgs reads the arguments of go build. With native, the result stands for a
// real command, so it refuses flags that it does not know.
func parseGoBuildArgs(args []string, native bool) (parsedGoBuild, bool) {
	var res parsedGoBuild
	allowImplicit := native
	if len(args) == 0 || args[0] != "build" {
		return res, false
	}
	// Flags taking a separate value argument in `go build`.
	valueFlags := map[string]bool{
		"o": true, "C": true, "asmflags": true, "buildmode": true,
		"compiler": true, "covermode": true, "coverpkg": true, "gccgoflags": true,
		"gcflags": true, "installsuffix": true, "ldflags": true, "mod": true,
		"modfile": true, "overlay": true, "p": true, "pgo": true, "pkgdir": true,
		"tags": true, "toolexec": true,
	}
	// Without -n, which writes nothing.
	boolFlags := map[string]bool{
		"a": true, "asan": true, "cover": true, "modcacherw": true, "msan": true,
		"race": true, "trimpath": true, "v": true, "work": true, "x": true,
		"buildvcs": true,
	}
	// Flags that affect package resolution and must be forwarded to `go list`.
	forwardListFlags := map[string]bool{
		"tags": true, "mod": true, "modfile": true, "overlay": true,
	}
	allArgs := args[1:]
	i := 0
	for i < len(allArgs) {
		a := allArgs[i]
		if native && len(res.pkgArgs) != 0 && strings.HasPrefix(a, "-") {
			return res, false // Go takes it for a package.
		}
		if a == "--" {
			allowImplicit = false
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
		if native && (strings.HasPrefix(a, "---") || !valueFlags[name] && !boolFlags[name]) {
			return res, false
		}
		// Only infer an output for a single package and known build flags.
		// In particular, never turn a dry run or a different build mode
		// into a successful executable write.
		switch name {
		case "a", "v", "trimpath":
			allowImplicit = allowImplicit && !hasEq
		case "buildvcs":
			// Only a value after "=" belongs to this flag.
			if on, err := strconv.ParseBool(val); err == nil || !hasEq {
				val = strconv.FormatBool(on || !hasEq)
			} else if val != "" && val != "auto" {
				return res, false
			}
			allowImplicit = allowImplicit && val != "true"
		case "ldflags", "tags", "mod", "buildmode":
		default:
			allowImplicit = false
		}
		if len(res.pkgArgs) != 0 {
			allowImplicit = false
		}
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
			case "asmflags":
				res.asmflags = val
			case "gcflags":
				res.gcflags = val
			case "ldflags":
				res.ldflags = val
			case "buildmode":
				switch val {
				case "", "default", "exe":
					val = "exe"
				case "pie":
				default:
					return res, false
				}
				res.buildMode = val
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
			on, err := strconv.ParseBool(val)
			if hasEq && err != nil {
				return res, false
			}
			res.trimpath = !hasEq || on
		}
		if name == "buildvcs" {
			res.buildVCS = val
		}
		i++
	}
	if res.outPath != "" {
		return res, !strings.HasSuffix(res.outPath, "/")
	}
	if !allowImplicit || len(res.pkgArgs) > 1 || res.namedFiles() {
		return res, false
	}
	if len(res.pkgArgs) == 1 {
		arg := res.pkgArgs[0]
		if arg == "all" || arg == "std" || arg == "cmd" || strings.Contains(arg, "...") {
			return res, false
		}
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
	ImportPath     string        `json:"ImportPath"`
	Target         string        `json:"Target"`
	GoFiles        []string      `json:"GoFiles"`
	Name           string        `json:"Name"`
	DefaultGODEBUG string        `json:"DefaultGODEBUG"`
	Module         *goListModule `json:"Module"`
	Error          *struct {
		Err string `json:"Err"`
	} `json:"Error"`
}

func (parsed parsedGoBuild) namedFiles() bool {
	for _, arg := range parsed.pkgArgs {
		if !strings.HasSuffix(arg, ".go") {
			return false
		}
	}
	return len(parsed.pkgArgs) != 0
}

func (parsed parsedGoBuild) listArgs(checkEmbeds bool) []string {
	listArgs := make([]string, 0, len(parsed.listFlags)+len(parsed.pkgArgs)+5)
	fields := "-json=ImportPath,Name,Module,Error"
	// Native builds must reject missing assets. Browser scans resolve
	// dependencies before generated frontend files are available.
	if checkEmbeds {
		fields += ",EmbedFiles"
	}
	if parsed.outPath == "" {
		fields += ",Target,GoFiles"
	}
	if parsed.namedFiles() {
		fields += ",DefaultGODEBUG"
	}
	listArgs = append(listArgs, "list")
	if parsed.chdir != "" {
		listArgs = append(listArgs, "-C="+parsed.chdir)
	}
	listArgs = append(listArgs, "-deps", fields)
	listArgs = append(listArgs, parsed.listFlags...)
	if len(parsed.pkgArgs) == 0 {
		listArgs = append(listArgs, ".")
	} else {
		listArgs = append(listArgs, parsed.pkgArgs...)
	}
	return listArgs
}

func (parsed parsedGoBuild) readGoList(listOut []byte) (*goListPkg, []*debug.Module, error) {
	var mainPkg *goListPkg
	depsByPath := make(map[string]*debug.Module)

	dec := json.NewDecoder(bytes.NewReader(listOut))
	for {
		var pkg goListPkg
		if err := dec.Decode(&pkg); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, nil, fmt.Errorf("parse go list: %w", err)
		}
		if pkg.Error != nil {
			return nil, nil, fmt.Errorf("go list %s: %s", pkg.ImportPath, pkg.Error.Err)
		}
		if pkg.Name == "main" {
			if mainPkg != nil {
				return nil, nil, errors.New("go list returned multiple main packages")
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

	if mainPkg == nil {
		return nil, nil, errors.New("go list requires a main package")
	}
	// When invoked with .go files, cmd/go builds a synthetic package with
	// no module. Imports from the enclosing module remain dependencies.
	if mainPkg.Module != nil && mainPkg.Module.Main {
		delete(depsByPath, mainPkg.Module.Path)
	} else if mainPkg.Module != nil || mainPkg.ImportPath != "command-line-arguments" || !parsed.namedFiles() {
		return nil, nil, errors.New("go list requires a main module or named Go files")
	}

	deps := make([]*debug.Module, 0, len(depsByPath))
	for _, m := range depsByPath {
		if m.Replace != nil && m.Replace.Version == "" {
			m.Replace.Version = "(devel)"
		}
		deps = append(deps, m)
	}
	slices.SortFunc(deps, func(a, b *debug.Module) int {
		return strings.Compare(a.Path, b.Path)
	})

	return mainPkg, deps, nil
}

func (parsed parsedGoBuild) elf(in GoBuild, mainPkg *goListPkg, deps []*debug.Module) ([]byte, error) {
	// Build debug.BuildInfo matching `go build` (including -trimpath omitting -ldflags).
	var main debug.Module
	var settings []debug.BuildSetting
	if mainPkg.Module == nil && parsed.asmflags != "" {
		settings = append(settings, debug.BuildSetting{Key: "-asmflags", Value: parsed.asmflags})
	}
	settings = append(settings,
		debug.BuildSetting{Key: "-buildmode", Value: cmp.Or(parsed.buildMode, "exe")},
		debug.BuildSetting{Key: "-compiler", Value: "gc"},
	)
	if mainPkg.Module == nil && parsed.gcflags != "" {
		settings = append(settings, debug.BuildSetting{Key: "-gcflags", Value: parsed.gcflags})
	}
	if parsed.ldflags != "" && !parsed.trimpath {
		settings = append(settings, debug.BuildSetting{Key: "-ldflags", Value: parsed.ldflags})
	}
	if parsed.tags != "" {
		settings = append(settings, debug.BuildSetting{Key: "-tags", Value: parsed.tags})
	}
	if parsed.trimpath {
		settings = append(settings, debug.BuildSetting{Key: "-trimpath", Value: "true"})
	}
	if mainPkg.DefaultGODEBUG != "" {
		settings = append(settings, debug.BuildSetting{Key: "DefaultGODEBUG", Value: mainPkg.DefaultGODEBUG})
	}
	settings = append(settings,
		debug.BuildSetting{Key: "CGO_ENABLED", Value: in.CGOEnabled},
		debug.BuildSetting{Key: "GOARCH", Value: in.GOARCH},
		debug.BuildSetting{Key: "GOOS", Value: in.GOOS},
	)
	if mainPkg.Module == nil {
		// Use the effective target tuning from go env, or Go's defaults
		// for the browser driver when no tuning was requested.
		switch in.GOARCH {
		case "amd64":
			settings = append(settings, debug.BuildSetting{Key: "GOAMD64", Value: cmp.Or(in.GOAMD64, "v1")})
		case "arm64":
			if in.GOARM64 != "" || version.Compare(in.GoVersion, "go1.23") >= 0 {
				settings = append(settings, debug.BuildSetting{Key: "GOARM64", Value: cmp.Or(in.GOARM64, "v8.0")})
			}
		}
	} else {
		main = debug.Module{Path: mainPkg.Module.Path, Version: "(devel)"}
		if parsed.buildVCS != "false" {
			main.Version = cmp.Or(in.MainVersion, main.Version)
			settings = append(settings, in.VCS...)
		}
	}
	bi := &debug.BuildInfo{
		GoVersion: in.GoVersion,
		Path:      mainPkg.ImportPath,
		Main:      main,
		Deps:      deps,
		Settings:  settings,
	}

	return encodeGoBuildInfoELF(bi, EngineMountPath, in.RunID, in.GOARCH)
}

// output returns the absolute path that the command writes to.
func (parsed parsedGoBuild) output(workDir string) string {
	for _, p := range []string{parsed.chdir, parsed.outPath} {
		if filepath.IsAbs(p) {
			workDir = p
		} else {
			workDir = filepath.Join(workDir, p)
		}
	}
	return workDir
}
