package recipe

import (
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
)

// RuntimeDownload describes a public HTTPS executable or file fetched by a
// validated final-stage RUN command. The browser still requires explicit user
// approval for every URL before fetching.
type RuntimeDownload struct {
	URL        string `json:"url"`
	Path       string `json:"path"`
	Executable bool   `json:"executable,omitempty"`
}

var (
	virtualPkgName   = regexp.MustCompile(`^[.a-zA-Z0-9][a-zA-Z0-9_.+-]*$`)
	curlShortFlags   = regexp.MustCompile(`^-[fsSL]+$`)
	wgetShortFlags   = regexp.MustCompile(`^-[qnv]+$`)
	setcapReadlinkRe = regexp.MustCompile(`^setcap +cap_[a-z0-9_]+(?:=\+?|\+)[epi]+ +(?:"\$\(readlink -f "\$\(command -v [a-zA-Z0-9._+-]+\)"\)"|/[a-zA-Z0-9_./+-]+)$`)
	safeHTTPSHost    = regexp.MustCompile(`^(?:[a-z0-9-]+\.)+[a-z]{2,}$`)
)

// applyAPKCommand parses a single apk command into permanent packages, upgrade
// state, and temporary virtual packages that must be deleted in the same RUN.
func applyAPKCommand(args []string, packages *[]string, upgrade *bool, virtuals map[string]bool) bool {
	if len(args) < 2 || args[0] != "apk" {
		return false
	}
	rest := args[1:]
	for len(rest) > 0 && (rest[0] == "--no-cache" || rest[0] == "--update" || rest[0] == "-U") {
		rest = rest[1:]
	}
	if len(rest) == 0 {
		return false
	}
	action := rest[0]
	rest = rest[1:]
	switch action {
	case "update":
		return len(rest) == 0
	case "upgrade":
		for len(rest) > 0 && (rest[0] == "--no-cache" || rest[0] == "--available") {
			if rest[0] == "--available" {
				return false
			}
			rest = rest[1:]
		}
		if len(rest) != 0 || *upgrade {
			return false
		}
		*upgrade = true
		return true
	case "add":
		var virtual string
		var names []string
		for i := 0; i < len(rest); i++ {
			tok := rest[i]
			switch tok {
			case "--no-cache", "--update", "-U":
				continue
			case "-t", "--virtual":
				if virtual != "" || i+1 >= len(rest) || !virtualPkgName.MatchString(rest[i+1]) {
					return false
				}
				virtual = rest[i+1]
				i++
			default:
				if strings.HasPrefix(tok, "-") || !plainName.MatchString(tok) {
					return false
				}
				names = append(names, tok)
			}
		}
		if len(names) == 0 {
			return false
		}
		if virtual != "" {
			if virtuals[virtual] {
				return false
			}
			virtuals[virtual] = true
			return true
		}
		*packages = append(*packages, names...)
		return true
	case "del":
		var names []string
		for _, tok := range rest {
			switch tok {
			case "--no-cache", "--purge":
				continue
			default:
				if strings.HasPrefix(tok, "-") || !virtualPkgName.MatchString(tok) {
					return false
				}
				names = append(names, tok)
			}
		}
		if len(names) == 0 {
			return false
		}
		for _, name := range names {
			if !virtuals[name] {
				return false
			}
			delete(virtuals, name)
		}
		return true
	default:
		return false
	}
}

func validPublicDownloadURL(raw string) bool {
	if len(raw) == 0 || len(raw) > 2048 || strings.ContainsAny(raw, " \t\r\n?#") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if !safeHTTPSHost.MatchString(host) {
		return false
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".lan", ".home", ".arpa", ".onion"} {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	return u.Path != "" && u.Path != "/"
}

// parseRuntimeDownload recognizes a plain curl or wget download to an absolute
// destination path after expanding literal stage ARG/ENV variables.
func parseRuntimeDownload(rawStep string, env scriptValues) (RuntimeDownload, bool) {
	rawLex := shell.NewLex('\\')
	rawLex.RawQuotes, rawLex.RawEscapes, rawLex.SkipUnsetEnv = true, true, true
	rawWords, err := rawLex.ProcessWords(rawStep, scriptValues{})
	if err != nil || len(rawWords) < 3 {
		return RuntimeDownload{}, false
	}
	lex := shell.NewLex('\\')
	expanded, err := lex.ProcessWordWithMatches(rawStep, env)
	if err != nil || len(expanded.Unmatched) != 0 || len(expanded.Words) != len(rawWords) || expanded.Words[0] != rawWords[0] {
		return RuntimeDownload{}, false
	}
	args := expanded.Words
	var rawURL, dest string
	switch args[0] {
	case "curl":
		for i := 1; i < len(args); i++ {
			tok := args[i]
			switch {
			case tok == "-o" || tok == "--output":
				if dest != "" || i+1 >= len(args) {
					return RuntimeDownload{}, false
				}
				dest = args[i+1]
				i++
			case tok == "--fail" || tok == "--silent" || tok == "--show-error" || tok == "--location" || curlShortFlags.MatchString(tok):
				continue
			case strings.HasPrefix(tok, "-"):
				return RuntimeDownload{}, false
			default:
				if rawURL != "" {
					return RuntimeDownload{}, false
				}
				rawURL = tok
			}
		}
	case "wget":
		for i := 1; i < len(args); i++ {
			tok := args[i]
			switch {
			case tok == "-O" || tok == "--output-document":
				if dest != "" || i+1 >= len(args) {
					return RuntimeDownload{}, false
				}
				dest = args[i+1]
				i++
			case tok == "--quiet" || tok == "--no-verbose" || wgetShortFlags.MatchString(tok):
				continue
			case strings.HasPrefix(tok, "-"):
				return RuntimeDownload{}, false
			default:
				if rawURL != "" {
					return RuntimeDownload{}, false
				}
				rawURL = tok
			}
		}
	default:
		return RuntimeDownload{}, false
	}
	if !validPublicDownloadURL(rawURL) || !runtimePath(dest) || !isSafeStaticDestination(dest) {
		return RuntimeDownload{}, false
	}
	return RuntimeDownload{URL: rawURL, Path: path.Clean(dest)}, true
}

// applyChmodDownload marks a previously downloaded path as executable.
func applyChmodDownload(args []string, downloads []RuntimeDownload) bool {
	if len(args) != 3 || args[0] != "chmod" {
		return false
	}
	switch args[1] {
	case "+x", "a+x", "u+x", "755", "0755", "555", "0555":
	default:
		return false
	}
	target := path.Clean(args[2])
	for i := range downloads {
		if downloads[i].Path == target {
			downloads[i].Executable = true
			return true
		}
	}
	return false
}

// isMakeToolInstall checks whether a preceding shell step only installs make
// (and optional plain build tools) via apk add before running make.
func isMakeToolInstall(step string) bool {
	args := strings.Fields(step)
	var pkgs []string
	var upgrade bool
	virtuals := map[string]bool{}
	if !applyAPKCommand(args, &pkgs, &upgrade, virtuals) || upgrade || len(virtuals) != 0 || len(pkgs) == 0 {
		return false
	}
	return slices.Contains(pkgs, "make")
}

// applyInventoryExtendedRun handles an Alpine final-stage RUN that may combine
// apk add/upgrade, temporary virtual apk packages, validated curl/wget
// downloads, and chmod on downloaded executables.
func (rt *SourceRuntime) applyInventoryExtendedRun(c *instructions.RunCommand, dir string, env scriptValues) bool {
	if !c.PrependShell || len(c.FlagsUsed) != 0 || len(c.Files) != 0 || len(c.CmdLine) != 1 {
		return false
	}
	beforeCopy := rt.Binary == ""
	installed := rt.Upgrade || len(rt.Packages) != 0
	if len(rt.Links) != 0 || (installed && rt.InstallBeforeCopy != beforeCopy) {
		return false
	}
	packages := slices.Clone(rt.Packages)
	upgrade := rt.Upgrade
	downloads := slices.Clone(rt.Downloads)
	links := slices.Clone(rt.Links)
	updateCerts := rt.UpdateCertificates
	virtuals := map[string]bool{}
	apkTouched := false
	for step := range strings.SplitSeq(c.CmdLine[0], "&&") {
		for part := range strings.SplitSeq(step, ";") {
			line := expandPlainAccountEnv(strings.TrimSpace(part), env)
			if line == "" {
				return false
			}
			if banner.MatchString(line) || line == `echo "user_allow_other" >> /etc/fuse.conf` || profileStep.MatchString(line) {
				continue
			}
			if accountStep.MatchString(line) {
				if strings.HasPrefix(line, "chown ") && !strings.HasSuffix(line, " "+dir) {
					return false
				}
				continue
			}
			args := strings.Fields(line)
			if len(args) == 1 && args[0] == "update-ca-certificates" && !updateCerts && slices.Contains(packages, "ca-certificates") {
				updateCerts = true
				continue
			}
			if len(args) > 0 && args[0] == "apk" {
				if !applyAPKCommand(args, &packages, &upgrade, virtuals) {
					return false
				}
				apkTouched = true
				continue
			}
			if len(args) > 0 && (args[0] == "curl" || args[0] == "wget") {
				dl, ok := parseRuntimeDownload(line, env)
				if !ok || (rt.Binary != "" && conflictingPaths(dl.Path, rt.Binary)) {
					return false
				}
				for _, prev := range downloads {
					if conflictingPaths(prev.Path, dl.Path) {
						return false
					}
				}
				for _, link := range links {
					if conflictingPaths(link.Path, dl.Path) {
						return false
					}
				}
				downloads = append(downloads, dl)
				continue
			}
			if len(args) > 0 && args[0] == "chmod" {
				if !applyChmodDownload(args, downloads) {
					return false
				}
				continue
			}
			if len(args) == 4 && args[0] == "ln" && (args[1] == "-sf" || args[1] == "-s") && rt.Binary != "" && args[2] == rt.Binary && runtimePath(args[3]) {
				if conflictingPaths(args[3], rt.Binary) {
					return false
				}
				for _, link := range links {
					if conflictingPaths(link.Path, args[3]) {
						return false
					}
				}
				for _, dl := range downloads {
					if conflictingPaths(dl.Path, args[3]) {
						return false
					}
				}
				links = append(links, SourceLink{Path: args[3], Target: rt.Binary})
				continue
			}
			return false
		}
	}
	if len(virtuals) != 0 {
		return false
	}
	if apkTouched {
		rt.InstallBeforeCopy = beforeCopy
	}
	rt.Packages = packages
	rt.Upgrade = upgrade
	rt.Downloads = downloads
	rt.Links = links
	rt.UpdateCertificates = updateCerts
	return true
}
