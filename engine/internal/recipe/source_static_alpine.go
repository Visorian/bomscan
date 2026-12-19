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

// StaticAlpine describes an Alpine final stage that serves static frontend
// build output with only validated Alpine package changes.
type StaticAlpine struct {
	Base     string   `json:"base"`
	Packages []string `json:"packages"`
	Upgrade  bool     `json:"upgrade,omitempty"`
}

var staticLocalExt = map[string]bool{
	".conf": true,
	".sh":   true,
	".yml":  true,
	".yaml": true,
	".html": true,
	".css":  true,
	".txt":  true,
}

var staticDirNames = map[string]bool{
	"build":  true,
	"dist":   true,
	"docs":   true,
	"out":    true,
	"public": true,
}

var staticChown = regexp.MustCompile(`^(?:[\w${}-]+)(?::[\w${}-]+)?$`)

// A directory named dist can just as easily contain an application server.
// Only recognize site output directories published at a web document root.
func staticSiteCopy(src, dest, root string) bool {
	src = strings.TrimSuffix(src, "/")
	if !runtimePath(src) || slices.Contains(strings.Split(src, "/"), "node_modules") {
		return false
	}
	if root == "" {
		switch dest {
		case "/www", "/var/www/html", "/var/www/localhost/htdocs", "/usr/share/nginx/html", "/usr/share/caddy":
			return staticDirNames[path.Base(src)]
		}
		return false
	}
	return path.Base(src) == "assets" && staticDirNames[path.Base(path.Dir(src))] && strings.HasPrefix(dest, root+"/")
}

func isSafeStaticDestination(dest string) bool {
	clean := path.Clean(dest)
	if !runtimePath(clean) {
		return false
	}
	for _, blocked := range []string{"/lib/apk", "/usr/lib/apk", "/etc/apk", "/var/lib/dpkg", "/usr/share/sbom"} {
		if clean == blocked || strings.HasPrefix(clean, blocked+"/") {
			return false
		}
	}
	return true
}

func expandPlainAccountEnv(line string, env scriptValues) string {
	if !strings.HasPrefix(line, "adduser ") && !strings.HasPrefix(line, "addgroup ") {
		return line
	}
	for key, val := range env {
		if plainName.MatchString(val) {
			line = strings.ReplaceAll(line, `"${`+key+`}"`, val)
			line = strings.ReplaceAll(line, `${`+key+`}`, val)
			line = strings.ReplaceAll(line, `$`+key, val)
		}
	}
	return line
}

// staticAlpine recognizes a multi-stage frontend build whose final Alpine
// stage installs only validated APK packages and copies static build output
// plus plain server configuration or startup scripts.
func staticAlpine(lex *shell.Lex, globals []instructions.ArgCommand, stages []instructions.Stage, builder int) *StaticAlpine {
	last := len(stages) - 1
	final := stages[last]
	recipe := Recipe{Stages: stages}
	if builder >= last || final.Platform != "" || len(final.Reset) != 0 || !alpineRuntime.MatchString(final.BaseName) {
		return nil
	}
	if _, inherited := recipe.BaseStage(last); inherited {
		return nil
	}
	plan := &StaticAlpine{Base: final.BaseName, Packages: []string{}}
	dir := "/"
	var root string
	for i, cmd := range final.Commands {
		switch c := cmd.(type) {
		case *instructions.WorkdirCommand:
			d := strings.TrimSuffix(c.Path, "/")
			if c.Path != "/" && !runtimePath(d) {
				return nil
			}
			if c.Path == "/" {
				dir = "/"
			} else {
				dir = d
			}
		case *instructions.CopyCommand:
			if len(c.SourcePaths) != 1 || len(c.SourceContents) != 0 || c.Link || c.Parents || len(c.ExcludePatterns) != 0 {
				return nil
			}
			if c.Chown != "" && !staticChown.MatchString(c.Chown) {
				return nil
			}
			dest, _ := copyDestination(dir, c.DestPath)
			if dest == "" || !isSafeStaticDestination(dest) {
				return nil
			}
			if c.From == "" {
				if c.Chmod != "" && c.Chmod != "644" && c.Chmod != "0644" && c.Chmod != "755" && c.Chmod != "0755" {
					return nil
				}
				src := strings.TrimPrefix(c.SourcePaths[0], "./")
				if !fs.ValidPath(src) || !sourcePath.MatchString(src) || strings.Contains(src, "node_modules") {
					return nil
				}
				if !staticLocalExt[strings.ToLower(path.Ext(path.Base(src)))] {
					return nil
				}
				continue
			}
			from, ok := recipe.StageIndex(c.From)
			if !ok || from != builder || !staticSiteCopy(c.SourcePaths[0], dest, root) {
				return nil
			}
			if root == "" {
				root = dest
			}
		case *instructions.RunCommand:
			if !c.PrependShell || len(c.FlagsUsed) != 0 || len(c.Files) != 0 || len(c.CmdLine) != 1 {
				return nil
			}
			env := scriptEnv(lex, globals, final.Commands[:i], scriptValues{})
			if !applyStaticAlpineRun(plan, c.CmdLine[0], dir, env) {
				return nil
			}
		case *instructions.LabelCommand, *instructions.MaintainerCommand, *instructions.UserCommand, *instructions.ExposeCommand,
			*instructions.CmdCommand, *instructions.EntrypointCommand, *instructions.HealthCheckCommand,
			*instructions.EnvCommand, *instructions.ArgCommand, *instructions.StopSignalCommand, *instructions.VolumeCommand:
		default:
			return nil
		}
	}
	if root == "" {
		return nil
	}
	return plan
}

func applyStaticAlpineRun(plan *StaticAlpine, cmdLine, dir string, env scriptValues) bool {
	virtuals := map[string]bool{}
	for step := range strings.SplitSeq(cmdLine, "&&") {
		for part := range strings.SplitSeq(step, ";") {
			line := expandPlainAccountEnv(strings.TrimSpace(part), env)
			if line == "" {
				return false
			}
			if accountStep.MatchString(line) {
				if strings.HasPrefix(line, "chown ") && !strings.HasSuffix(line, " "+dir) {
					return false
				}
				continue
			}
			if line == "apk update" {
				continue
			}
			args := strings.Fields(line)
			if !applyAPKCommand(args, &plan.Packages, &plan.Upgrade, virtuals) {
				return false
			}
		}
	}
	return len(virtuals) == 0
}
