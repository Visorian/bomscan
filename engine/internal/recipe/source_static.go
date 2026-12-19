package recipe

import (
	"path"
	"regexp"
	"strings"

	"github.com/moby/buildkit/frontend/dockerfile/instructions"
)

var (
	nginxImage = regexp.MustCompile(`^(?:docker\.io/)?(?:library/)?nginx:(?:[\w.-]+-)?alpine[\w.-]*(?:@sha256:[a-f0-9]{64})?$`)
	// A literal Nginx template written by a shell builtin can't install packages.
	nginxTemplate = regexp.MustCompile(`^mkdir -p /etc/nginx/templates && echo '[^'\n]+' > /etc/nginx/templates/[a-zA-Z0-9_.-]+\.template$`)
)

// staticBase recognizes a static site published into an unmodified Nginx
// package environment. The inventory covers only the base, never the web assets.
func staticBase(stages []instructions.Stage, builder int) string {
	last := len(stages) - 1
	final := stages[last]
	if builder >= last || final.Platform != "" || !nginxImage.MatchString(final.BaseName) {
		return ""
	}
	recipe := Recipe{Stages: stages}
	if _, inherited := recipe.BaseStage(last); inherited {
		return ""
	}
	copied := false
	for _, cmd := range final.Commands {
		switch c := cmd.(type) {
		case *instructions.CopyCommand:
			from, ok := recipe.StageIndex(c.From)
			if copied || !ok || from != builder || !singleCopy(c) || strings.TrimSuffix(c.DestPath, "/") != "/usr/share/nginx/html" {
				return ""
			}
			src := strings.TrimSuffix(c.SourcePaths[0], "/")
			if !runtimePath(src) {
				return ""
			}
			switch path.Base(src) {
			case "build", "dist", "out", "public":
				copied = true
			default:
				return ""
			}
		case *instructions.RunCommand:
			if !c.PrependShell || len(c.FlagsUsed) != 0 || len(c.Files) != 0 || !nginxTemplate.MatchString(strings.Join(c.CmdLine, " ")) {
				return ""
			}
		case *instructions.LabelCommand, *instructions.MaintainerCommand, *instructions.UserCommand, *instructions.ExposeCommand,
			*instructions.CmdCommand, *instructions.EntrypointCommand, *instructions.HealthCheckCommand,
			*instructions.EnvCommand, *instructions.ArgCommand, *instructions.StopSignalCommand:
		default:
			return ""
		}
	}
	if !copied {
		return ""
	}
	return final.BaseName
}
