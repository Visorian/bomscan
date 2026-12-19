package recipe

import (
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
)

// RunnerPnpm describes a final-stage install or a copied standalone server.
// Only resolved registry inputs cross into the guest.
type RunnerPnpm struct {
	Base       string   `json:"base"`
	Version    string   `json:"version"`
	Packages   []string `json:"packages"`
	WorkDir    string   `json:"workdir"`
	Overrides  string   `json:"overrides,omitempty"`
	Global     bool     `json:"global,omitempty"`
	RemoveNpm  bool     `json:"removeNpm,omitempty"`
	APK        []string `json:"apk,omitempty"`
	Standalone bool     `json:"standalone,omitempty"`
}

type runnerInstall struct {
	RunnerPnpm
	empty                bool
	workspace, temporary string
}

var (
	alpineNode       = regexp.MustCompile(`^(?:(?:index\.)?docker\.io/)?(?:library/)?node:(?:[\w.-]+-)?alpine(?:\d+\.\d+)?(?:@sha256:[a-f0-9]{64})?$`)
	pnpmRelease      = regexp.MustCompile(`^pnpm@(\d+\.\d+\.\d+)$`)
	registryPackage  = regexp.MustCompile(`(?i)^(?:@[a-z\d][\w.-]*/)?[a-z\d][\w.-]*(?:@[~^]?[a-z\d][a-z\d.+-]*)?$`)
	runnerDir        = regexp.MustCompile(`^/(?:[\w+-][\w.+-]*)(?:/[\w+-][\w.+-]*)*$`)
	runnerSetup      = regexp.MustCompile(`^(?:(?:adduser|addgroup) [-\w .+]+|set -[eux]+)$`)
	runnerPermission = regexp.MustCompile(`^ +(?:'[@\w./+-]+'|"[@\w./+-]+"|[@\w./+-]+): (?:true|false)$`)
	runnerCheck      = regexp.MustCompile(`^ls +[-\w.@*/+${}]+(?: +\|\| +\(echo +"[^"\\$\x60]*" +&& +exit +1\))?$`)
)

func sourceRunner(lex *shell.Lex, globals []instructions.ArgCommand, stages []instructions.Stage) *RunnerPnpm {
	last := len(stages) - 1
	stage := stages[last]
	recipe := Recipe{Stages: stages}
	if _, inherited := recipe.BaseStage(last); inherited || stage.Platform != "" || !alpineNode.MatchString(stage.BaseName) {
		return nil
	}
	var r runnerInstall
	var assets bool
	r.Base = stage.BaseName
	for i, op := range stage.Commands {
		switch c := op.(type) {
		case *instructions.WorkdirCommand:
			dir := strings.TrimSuffix(c.Path, "/")
			if r.WorkDir != "" || !runnerDir.MatchString(dir) {
				return nil
			}
			r.WorkDir = dir
		case *instructions.CopyCommand:
			from, staged := recipe.StageIndex(c.From)
			if c.From != "" && (!staged || from >= last) {
				return nil
			}
			if r.WorkDir != "" && len(c.SourcePaths) == 1 && len(c.SourceContents) == 0 && !c.Parents && len(c.ExcludePatterns) == 0 {
				src := strings.TrimSuffix(c.SourcePaths[0], "/")
				dest := strings.TrimSuffix(c.DestPath, "/")
				switch {
				case c.From != "" && runtimePath(src) && strings.HasSuffix(src, "/.next/standalone") && (dest == "." || dest == r.WorkDir):
					if r.Standalone {
						return nil
					}
					if r.Packages == nil {
						version, ok := standaloneBuilder(stages[from], src)
						if !ok || r.Global || r.empty || r.workspace != "" {
							return nil
						}
						r.Version = version
					}
					r.Standalone = true
					continue
				case r.Packages != nil && c.From != "":
					// The separate runner install also allows staged application files.
					continue
				case c.From != "" && runtimePath(src) && strings.HasSuffix(src, "/.next/static") && (dest == "./.next/static" || dest == r.WorkDir+"/.next/static"),
					c.From == "" && (src == "/public" || src == "public" || src == "./public") && (dest == "./public" || dest == r.WorkDir+"/public"),
					c.From == "" && dest == "/usr/local/bin" && strings.HasSuffix(src, ".sh") && sourcePath.MatchString(src) && fs.ValidPath(src):
					assets = true
					continue
				}
			}
			if r.Packages != nil && c.From != "" {
				continue
			}
			if r.Packages != nil || !singleCopy(c) || c.From != "" || r.workspace != "" || !runtimePath(c.DestPath) || r.WorkDir == "" || strings.HasPrefix(c.DestPath, r.WorkDir+"/") {
				return nil
			}
			src := strings.TrimPrefix(c.SourcePaths[0], "./")
			if !sourcePath.MatchString(src) || !fs.ValidPath(src) || path.Base(src) != "pnpm-workspace.yaml" {
				return nil
			}
			r.workspace, r.temporary = src, c.DestPath
		case *instructions.RunCommand:
			if !c.PrependShell || len(c.CmdLine) != 1 || len(c.FlagsUsed) != 0 || len(c.Files) != 0 {
				return nil
			}
			if r.Packages != nil && runnerCheck.MatchString(c.CmdLine[0]) {
				continue
			}
			env := scriptEnv(lex, globals, stage.Commands[:i], scriptValues{})
			if !r.run(c.CmdLine[0], env) {
				return nil
			}
		case *instructions.EnvCommand, *instructions.ArgCommand, *instructions.LabelCommand, *instructions.MaintainerCommand,
			*instructions.UserCommand, *instructions.EntrypointCommand, *instructions.CmdCommand,
			*instructions.ExposeCommand, *instructions.HealthCheckCommand, *instructions.StopSignalCommand:
		default:
			return nil
		}
	}
	if r.Packages == nil {
		if !r.Standalone || r.Global || r.empty || r.workspace != "" {
			return nil
		}
		r.Packages = []string{}
	} else if assets {
		return nil
	}
	return &r.RunnerPnpm
}

// Identify literal command separators before expanding arguments. A quoted
// "&&" or a value supplied by an ARG must never introduce a new command.
func (r *runnerInstall) run(line string, env scriptValues) bool {
	for key := range env {
		name := strings.ToLower(key)
		if strings.HasPrefix(name, "npm_config_") || strings.HasPrefix(name, "pnpm_config_") {
			return false
		}
	}
	raw := shell.NewLex('\\')
	raw.RawQuotes, raw.RawEscapes, raw.SkipUnsetEnv = true, true, true
	words, err := raw.ProcessWords(line, scriptValues{})
	if err != nil || len(words) == 0 {
		return false
	}
	lex := shell.NewLex('\\')
	for {
		end := slices.Index(words, "&&")
		if end < 0 {
			end = len(words)
		}
		if end == 0 || r.Packages != nil {
			return false
		}
		step := strings.Join(words[:end], " ")
		if !runnerSetup.MatchString(step) {
			args, err := lex.ProcessWordWithMatches(step, env)
			if err != nil || len(args.Unmatched) != 0 || len(args.Words) != end || args.Words[0] != words[0] {
				return false
			}
			for i, word := range args.Words {
				if (word == ">" || word == ">>") && word != words[i] {
					return false
				}
			}
			if !r.step(args.Words) {
				return false
			}
		}
		if end == len(words) {
			return true
		}
		words = words[end+1:]
	}
}

func (r *runnerInstall) step(args []string) bool {
	switch args[0] {
	case "apk":
		var rt SourceRuntime
		if r.APK != nil || !rt.step(args) || rt.Upgrade {
			return false
		}
		r.APK = rt.Packages
	case "npm":
		if len(args) != 4 || r.Global || r.Standalone || args[1] != "install" || (args[2] != "-g" && args[2] != "--global") {
			return false
		}
		m := pnpmRelease.FindStringSubmatch(args[3])
		if m == nil {
			return false
		}
		r.Version, r.Global = m[1], true
	case "rm":
		if len(args) == 2 && args[1] == r.temporary && r.Overrides != "" {
			return true
		}
		if !r.Global || len(args) < 3 || args[1] != "-rf" {
			return false
		}
		for _, name := range args[2:] {
			switch strings.TrimSuffix(name, "/") {
			case "/usr/local/lib/node_modules/npm":
				r.RemoveNpm = true
			case "/usr/local/bin/npm", "/usr/local/bin/npx":
			default:
				return false
			}
		}
	case "echo", "printf":
		if len(args) != 4 || r.WorkDir == "" || args[2] != ">" {
			return false
		}
		switch strings.TrimPrefix(args[3], "./") {
		case "package.json":
			if r.empty || args[1] != "{}" {
				return false
			}
			r.empty = true
		case "pnpm-workspace.yaml":
			if r.workspace == "" || r.Overrides != "" || !runnerSettings(args[1]) {
				return false
			}
		default:
			return false
		}
	case "awk":
		if len(args) != 5 || r.WorkDir == "" || r.workspace == "" || r.Overrides != "" || args[2] != r.temporary ||
			args[3] != ">>" || args[4] != "pnpm-workspace.yaml" || !extractsOverrides(args[1]) {
			return false
		}
		r.Overrides = r.workspace
	case "pnpm":
		if len(args) < 3 || len(args) > 66 || args[1] != "add" || !r.Global || !r.empty || r.workspace != r.Overrides {
			return false
		}
		for _, pkg := range args[2:] {
			if len(pkg) >= 300 || !registryPackage.MatchString(pkg) {
				return false
			}
		}
		r.Packages = args[2:]
	default:
		return false
	}
	return true
}

// Script permissions don't affect the selected versions. Other workspace
// configuration might, so decline unrecognized settings.
func runnerSettings(text string) bool {
	var permissions bool
	for line := range strings.SplitSeq(text, `\n`) {
		switch line {
		case "":
		case "allowBuilds:":
			permissions = true
		case "verifyDepsBeforeRun: false":
			permissions = false
		default:
			if !permissions || !runnerPermission.MatchString(line) {
				return false
			}
		}
	}
	return true
}

// Recognize an awk range that copies the top-level overrides mapping until
// the next non-comment key. The guest reads the checked-in YAML itself.
var overrideRange = regexp.MustCompile(`^/\^overrides:/\{(\w+)=1;print;next\}\s+(\w+)&&/\^\[\^ #\]/\{(\w+)=0\}\s+(\w+)$`)

func extractsOverrides(program string) bool {
	m := overrideRange.FindStringSubmatch(program)
	return m != nil && m[1] == m[2] && m[2] == m[3] && m[3] == m[4]
}

// A builder can guard its install with a CI condition. Read only literal
// Corepack and pnpm invocations. No shell text is forwarded to the browser.
func standaloneBuilder(stage instructions.Stage, source string) (string, bool) {
	lex := shell.NewLex('\\')
	lex.RawQuotes, lex.RawEscapes, lex.SkipUnsetEnv = true, true, true
	var version, dir string
	var install, prepared bool
	for _, cmd := range stage.Commands {
		switch c := cmd.(type) {
		case *instructions.WorkdirCommand:
			dir = strings.TrimSuffix(c.Path, "/")
		case *instructions.RunCommand:
			if !c.PrependShell || len(c.CmdLine) != 1 || len(c.Files) != 0 {
				continue
			}
			words, err := lex.ProcessWords(c.CmdLine[0], scriptValues{})
			if err != nil {
				return "", false
			}
			for i, word := range words {
				if i > 0 && words[i-1] != "&&" && words[i-1] != "then" && !strings.HasSuffix(words[i-1], ";") {
					continue
				}
				args := words[i:]
				switch {
				case word == "corepack" && len(args) >= 4 && args[1] == "prepare" && strings.TrimSuffix(args[3], ";") == "--activate":
					if prepared || install || (args[2] != "pnpm@latest" && !pnpmRelease.MatchString(args[2])) {
						return "", false
					}
					version, prepared = strings.TrimPrefix(args[2], "pnpm@"), true
				case word == "pnpm" && len(args) >= 2 && args[1] == "install":
					if install || source != dir+"/.next/standalone" {
						return "", false
					}
					install = true
				}
			}
		}
	}
	return version, install && prepared
}
