package shim

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/version"
	"io"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
)

const (
	// StateMountDir is a read-write mountpoint for lazy-realize build recipes;
	// it is unmounted after RUN so zero metadata leaks into image snapshots.
	StateMountDir = "/.bomscan-shim-state"
	// EngineMountPath is the static bomscan-engine executable mounted inside RUN.
	// Mounted at root (outside read-only MountDir) to avoid nested bind mounts.
	EngineMountPath = "/.bomscan-engine"
)

// RunID identifies a command by its zero-based position in the parsed Dockerfile.
// Every build has its own recipe directory. These coordinates separate commands
// even when concurrent stages build the same output path.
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
	return in.GoVersion != "" && in.CGOEnabled == "0" && in.GOOS == "linux" &&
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

// GoBuildELF encodes the same executable as the native lazy Go shim from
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
	_, metaPath := parsed.paths(in)
	return parsed.elf(in, mainPkg, deps, metaPath)
}

type parsedGoBuild struct {
	outPath   string
	chdir     string
	tags      string
	ldflags   string
	gcflags   string
	asmflags  string
	buildVCS  string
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

func parseGoBuildArgs(args []string, allowImplicit bool) (parsedGoBuild, bool) {
	var res parsedGoBuild
	if len(args) == 0 || args[0] != "build" {
		return res, false
	}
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
		"tags": true, "mod": true, "modfile": true, "overlay": true,
	}
	allArgs := args[1:]
	i := 0
	for i < len(allArgs) {
		a := allArgs[i]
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
		// Only infer an output for a single package and known build flags.
		// In particular, never turn a dry run or a different build mode
		// into a successful executable write.
		switch name {
		case "a", "v", "trimpath":
			allowImplicit = allowImplicit && !hasEq
		case "buildvcs":
			allowImplicit = allowImplicit && (val == "false" || val == "auto")
		case "ldflags", "tags", "mod":
		default:
			allowImplicit = false
		}
		if len(res.pkgArgs) != 0 || strings.HasPrefix(a, "---") {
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
		if mainPkg.Module == nil && m.Replace != nil && m.Replace.Version == "" {
			m.Replace.Version = "(devel)"
		}
		deps = append(deps, m)
	}
	slices.SortFunc(deps, func(a, b *debug.Module) int {
		return strings.Compare(a.Path, b.Path)
	})

	return mainPkg, deps, nil
}

func (parsed parsedGoBuild) elf(in GoBuild, mainPkg *goListPkg, deps []*debug.Module, metaPath string) ([]byte, error) {
	// Build debug.BuildInfo matching `go build` (including -trimpath omitting -ldflags).
	var main debug.Module
	var settings []debug.BuildSetting
	if mainPkg.Module == nil && parsed.asmflags != "" {
		settings = append(settings, debug.BuildSetting{Key: "-asmflags", Value: parsed.asmflags})
	}
	settings = append(settings,
		debug.BuildSetting{Key: "-buildmode", Value: "exe"},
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

	return encodeGoBuildInfoELF(bi, EngineMountPath, metaPath, in.GOARCH)
}

func (parsed parsedGoBuild) paths(in GoBuild) (string, string) {
	absOut := parsed.outPath
	if !filepath.IsAbs(absOut) {
		baseDir := in.WorkDir
		if parsed.chdir != "" {
			if filepath.IsAbs(parsed.chdir) {
				baseDir = parsed.chdir
			} else {
				baseDir = filepath.Join(in.WorkDir, parsed.chdir)
			}
		}
		absOut = filepath.Join(baseDir, absOut)
	}

	// The recipe path is embedded in the ELF trampoline, so it must also
	// be reproducible when the same command runs outside the native engine.
	sum := sha256.Sum256([]byte(in.RunID + "\x00" + absOut))
	metaPath := filepath.Join(StateMountDir, hex.EncodeToString(sum[:16])+".json")
	return absOut, metaPath
}
