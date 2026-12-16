package catalog

import (
	"bufio"
	"bytes"
	"path"
	"strconv"
	"strings"
)

// parseOSRelease parses /etc/os-release or /usr/lib/os-release content.
func parseOSRelease(data []byte) *OSInfo {
	var info OSInfo
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if strings.HasPrefix(v, "\"") && strings.HasSuffix(v, "\"") {
			if unq, err := strconv.Unquote(v); err == nil {
				v = unq
			}
		} else {
			v = strings.Trim(v, "'")
		}
		switch k {
		case "ID":
			info.ID = v
		case "VERSION_ID":
			info.VersionID = v
		case "PRETTY_NAME":
			info.PrettyName = v
		}
	}
	if info.ID == "" {
		return nil
	}
	return &info
}

// parseDebianVersion parses /etc/debian_version (e.g., "13.7\n") into a numeric
// point version when present.
func parseDebianVersion(data []byte) string {
	v := strings.TrimSpace(string(data))
	if v == "" || v[0] < '0' || v[0] > '9' {
		return ""
	}
	if i := strings.IndexAny(v, " \t\r\n/"); i >= 0 {
		v = v[:i]
	}
	return v
}

// dpkgFiles records evidence paths, with a target for shared documentation
// directories. Resolve links only against paths visible in the final image.
type dpkgFiles map[string]string

const docDir = "/usr/share/doc/"

func (files dpkgFiles) record(name, link string) {
	switch {
	case (strings.HasPrefix(name, "/usr/lib/") || strings.HasPrefix(name, "/lib/")) && strings.Contains(name, ".so."):
		files[name] = ""
	case strings.HasPrefix(name, docDir):
		if link != "" && path.Dir(name) == "/usr/share/doc" {
			if !path.IsAbs(link) {
				link = path.Join(docDir, link)
			}
			files[name] = path.Clean(link)
		} else if strings.HasSuffix(name, "/copyright") {
			files[name] = ""
		}
	case strings.HasPrefix(name, "/var/lib/dpkg/info/"),
		strings.HasPrefix(name, "/var/lib/dpkg/status.d/") && strings.HasSuffix(name, ".md5sums"):
		files[name] = ""
	}
}

func (files dpkgFiles) locations(f Finding) []string {
	paths := []string{f.Path}
	add := func(name string) {
		if _, ok := files[name]; ok {
			paths = append(paths, name)
		}
	}
	doc := docDir + f.Name
	if shared := files[doc]; shared != "" {
		doc = shared
	}
	add(doc + "/copyright")
	if strings.HasPrefix(f.Path, "/var/lib/dpkg/status.d/") {
		add(f.Path + ".md5sums")
		return paths
	}
	stem := "/var/lib/dpkg/info/" + f.Name
	for _, ext := range []string{".conffiles", ".md5sums", ".list", ".postinst", ".postrm", ".preinst", ".prerm", ".triggers", ".config", ".templates", ".shlibs", ".symbols"} {
		add(stem + ext)
	}
	if f.Arch != "" {
		add(stem + ":" + f.Arch + ".conffiles")
		add(stem + ":" + f.Arch + ".md5sums")
	}
	return paths
}

// Executable init scripts often share a name with a runtime binary. Retain
// their package ownership so they don't trigger the unowned-binary check.
func runtimeFile(name string) bool {
	return strings.Contains(name, "/lib") || strings.Contains(name, "/bin/") ||
		strings.Contains(name, "/sbin/") || strings.HasPrefix(name, "/etc/init.d/")
}

// Distroless images use status.d/<package>.md5sums instead of dpkg .list
// files. Only the paths are needed to identify shared library providers.
func parseDpkgFileList(name string, data []byte) []string {
	checksums := strings.HasSuffix(name, ".md5sums")
	var files []string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if checksums {
			sum, file, ok := strings.Cut(line, "  ")
			if ok && len(sum) == 32 && strings.Contains(file, ".so.") {
				files = append(files, "/"+file)
			}
			continue
		}
		if !strings.HasPrefix(line, "/") || len(line) <= 1 {
			continue
		}
		clean := strings.TrimPrefix(line, "/")
		base := line[strings.LastIndexByte(line, '/')+1:]
		if base == "" {
			continue
		}
		if runtimeFile(line) && isPotentialELFPath(clean, base, 0o755) {
			files = append(files, line)
		}
	}
	return files
}

// parseAPKInstalled parses Alpine's /lib/apk/db/installed database, returning
// both installed package findings and ELF-candidate file paths owned by APK.
func parseAPKInstalled(filePath string, data []byte) ([]Finding, []string) {
	var findings []Finding
	var owned []string
	var name, ver, arch, origin, license string
	var curDir string
	var deps, provides []string

	flush := func() {
		if name == "" || ver == "" {
			name, ver, arch, origin, license, curDir = "", "", "", "", "", ""
			deps, provides = nil, nil
			return
		}
		f := Finding{
			Path:         filePath,
			Type:         "library",
			Ecosystem:    "apk",
			PackageType:  "apk",
			FoundBy:      "apk-db-cataloger",
			Name:         name,
			Version:      ver,
			Arch:         arch,
			UpstreamName: origin,
			Deps:         deps,
			Provides:     provides,
		}
		if license != "" {
			f.Licenses = []string{license}
		}
		findings = append(findings, f)
		name, ver, arch, origin, license, curDir = "", "", "", "", "", ""
		deps, provides = nil, nil
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 8192), 2*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			flush()
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		val := line[2:]
		switch line[0] {
		case 'P':
			name = val
		case 'V':
			ver = val
		case 'A':
			arch = val
		case 'o':
			origin = val
		case 'L':
			license = strings.TrimSpace(val)
		case 'F':
			curDir = strings.Trim(val, "/")
		case 'R':
			fileName := strings.TrimSpace(val)
			if fileName != "" {
				var full string
				if curDir == "" {
					full = "/" + fileName
				} else {
					full = "/" + curDir + "/" + fileName
				}
				if runtimeFile(full) {
					owned = append(owned, full)
				}
			}
		case 'D':
			for tok := range strings.FieldsSeq(val) {
				if strings.HasPrefix(tok, "!") {
					continue
				}
				dep := stripAPKConstraint(tok)
				if dep != "" {
					deps = append(deps, dep)
				}
			}
		case 'p':
			for tok := range strings.FieldsSeq(val) {
				prov := stripAPKConstraint(tok)
				if prov != "" {
					provides = append(provides, prov)
				}
			}
		}
	}
	flush()
	return findings, owned
}

func stripAPKConstraint(tok string) string {
	for i := 0; i < len(tok); i++ {
		switch tok[i] {
		case '=', '<', '>', '~':
			return tok[:i]
		}
	}
	return tok
}

// parseDpkgStatus parses Debian /var/lib/dpkg/status or distroless status.d/* files.
func parseDpkgStatus(filePath string, data []byte, distroless bool) []Finding {
	var findings []Finding
	fields := make(map[string]string, 12)

	flush := func() {
		if len(fields) == 0 {
			return
		}
		defer clear(fields)
		if !distroless {
			st := strings.Fields(fields["Status"])
			if len(st) != 3 || st[1] != "ok" || st[2] != "installed" {
				return
			}
		}
		name := fields["Package"]
		ver := fields["Version"]
		arch := fields["Architecture"]
		if name == "" || ver == "" {
			return
		}
		var srcName, srcVer string
		if src := fields["Source"]; src != "" {
			n, v, explicit := strings.Cut(src, " (")
			srcName = strings.TrimSpace(n)
			if explicit && strings.HasSuffix(v, ")") {
				srcVer = strings.TrimSpace(strings.TrimSuffix(v, ")"))
			}
		}
		var deps []string
		for _, field := range []string{fields["Pre-Depends"], fields["Depends"]} {
			if field == "" {
				continue
			}
			for group := range strings.SplitSeq(field, ",") {
				for alt := range strings.SplitSeq(group, "|") {
					dep := parseDpkgDepName(alt)
					if dep != "" {
						deps = append(deps, dep)
					}
				}
			}
		}
		var provides []string
		if provField := fields["Provides"]; provField != "" {
			for item := range strings.SplitSeq(provField, ",") {
				prov := parseDpkgDepName(item)
				if prov != "" {
					provides = append(provides, prov)
				}
			}
		}
		f := Finding{
			Path:            filePath,
			Type:            "library",
			Ecosystem:       "deb",
			PackageType:     "deb",
			FoundBy:         "dpkg-db-cataloger",
			Name:            name,
			Version:         ver,
			Arch:            arch,
			UpstreamName:    srcName,
			UpstreamVersion: srcVer,
			Deps:            deps,
			Provides:        provides,
		}
		findings = append(findings, f)
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 8192), 2*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields[k] = strings.TrimSpace(v)
	}
	flush()
	return findings
}

func parseDpkgDepName(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, '('); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if idx := strings.IndexByte(s, ':'); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return s
}
