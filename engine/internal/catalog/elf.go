package catalog

import (
	"bytes"
	"compress/zlib"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"io"
	"path"
	"regexp"
	"strings"
	"time"
)

var (
	// Official Microsoft.NET.HostModel single-file bundle signature (32 bytes).
	dotnetBundleSig = []byte{
		0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38,
		0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
		0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18,
		0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
	}
	nodeVersions    = versionMarkers("node.js/v", "https://nodejs.org/download/release/v")
	bunVersions     = versionMarkers("Bun/", "bun-v", "Bun v")
	ldFlagSemverRe  = regexp.MustCompile(`^v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z._-]+)?)$`)
	ldFlagVarNameRe = regexp.MustCompile(`(?i)(^|[._-])(version|ver|tag|release)$`)
)

// inspectELF extracts all SBOM metadata from an ELF binary in a single open:
//   - Go buildinfo (.go.buildinfo) -> stdlib, main module, deps
//   - FDO .note.package ELF note (0xcafe1a7e) -> Debian/RPM/etc. source package
//   - Rust cargo-auditable (.dep-v0 zlib JSON)
//   - .NET single-file bundle (.data signature -> embedded *.deps.json)
//   - Runtime binary classifiers (node, bun, helm)
func inspectELF(filePath string, ra io.ReaderAt, size int64, isExecutable bool) []Finding {
	if size < 64 {
		return nil
	}
	ef, err := elf.NewFile(ra)
	if err != nil {
		return nil
	}
	var findings []Finding
	base := path.Base(filePath)

	// 1. Go module buildinfo (only if Go binary section/symbols present).
	isGo := ef.Section(".go.buildinfo") != nil || ef.Section(".gopclntab") != nil
	if isGo {
		goFindings, helmVersion := parseGoBuildInfo(filePath, ra)
		findings = append(findings, goFindings...)
		if base == "helm" && helmVersion != "" {
			findings = append(findings, Finding{
				Path:         filePath,
				Type:         "library",
				Ecosystem:    "golang",
				PackageType:  "go-module",
				FoundBy:      "binary-classifier-cataloger",
				Name:         "helm",
				Version:      helmVersion,
				PURLOverride: "pkg:golang/helm.sh/helm@" + purlVersionEscape(helmVersion),
			})
		}
	}

	// 2. Rust cargo-auditable (.dep-v0 zlib-compressed JSON).
	if depSec := ef.Section(".dep-v0"); depSec != nil && depSec.Size > 0 && depSec.Size <= 32<<20 {
		findings = append(findings, parseRustAuditable(filePath, depSec)...)
	}

	// 3. FDO ELF package note (.note.package / SHT_NOTE type 0xcafe1a7e).
	findings = append(findings, parseELFPackageNotes(filePath, ef)...)

	// 4. .NET single-file ELF bundle (only on non-Go executables with a .data/.rodata section).
	if isExecutable && !isGo && size > 1<<20 {
		findings = append(findings, parseDotnetSingleFileELF(filePath, ef, ra, size)...)
	}

	// 5. Targeted runtime binary classifiers (node, bun).
	if isExecutable && !isGo {
		switch base {
		case "node":
			if ver := scanELFVersionMarker(ef, nodeVersions); ver != "" {
				findings = append(findings, Finding{
					Path:        filePath,
					Type:        "application",
					Ecosystem:   "generic",
					PackageType: "binary",
					FoundBy:     "binary-classifier-cataloger",
					Name:        "node",
					Version:     ver,
				})
			}
		case "bun":
			if ver := scanELFVersionMarker(ef, bunVersions); ver != "" {
				findings = append(findings, Finding{
					Path:        filePath,
					Type:        "application",
					Ecosystem:   "generic",
					PackageType: "binary",
					FoundBy:     "binary-classifier-cataloger",
					Name:        "bun",
					Version:     ver,
				})
			}
		}
	}

	return findings
}

func parseGoBuildInfo(filePath string, ra io.ReaderAt) ([]Finding, string) {
	info, err := buildinfo.Read(ra)
	if err != nil || info == nil {
		return nil, ""
	}
	var findings []Finding
	var helmVer string

	// stdlib component.
	if info.GoVersion != "" {
		findings = append(findings, Finding{
			Path:        filePath,
			Type:        "library",
			Ecosystem:   "golang",
			PackageType: "go-module",
			FoundBy:     "go-module-binary-cataloger",
			Name:        "stdlib",
			Version:     info.GoVersion,
		})
	}

	// Main module (derive from VCS settings, or -ldflags -X version injection,
	// when Main.Version is "(devel)").
	mainIndex := -1
	if info.Main.Path != "" {
		mainIndex = len(findings)
		var props []Property
		mainVer := info.Main.Version
		if mainVer == "" || mainVer == "(devel)" {
			if derived := deriveVCSPseudoVersion(info); derived != "" {
				mainVer = derived
				// Syft identifies the commit by its pseudo-version. Preserve
				// local modifications as evidence without changing the PURL.
				for _, setting := range info.Settings {
					if setting.Key == "vcs.modified" && setting.Value == "true" {
						props = append(props, Property{Name: "bomscan:go:vcs.modified", Value: "true"})
					}
				}
			} else if ldVer := deriveVersionFromLDFlags(info); ldVer != "" {
				mainVer = ldVer
			} else {
				mainVer = "UNKNOWN"
			}
		}
		if strings.HasPrefix(info.Main.Path, "helm.sh/helm") && strings.HasPrefix(mainVer, "v") {
			helmVer = strings.TrimPrefix(mainVer, "v")
		}
		findings = append(findings, Finding{
			Path:        filePath,
			Type:        "library",
			Ecosystem:   "golang",
			PackageType: "go-module",
			FoundBy:     "go-module-binary-cataloger",
			Name:        info.Main.Path,
			Version:     mainVer,
			ExtraProps:  props,
		})
	}

	// Dependencies (respecting replace directives, keeping original module path
	// when a local relative/absolute filesystem replacement is used).
	for _, dep := range info.Deps {
		if dep == nil {
			continue
		}
		modPath := dep.Path
		ver := dep.Version
		if dep.Replace != nil {
			if strings.HasPrefix(dep.Replace.Path, ".") || strings.HasPrefix(dep.Replace.Path, "/") {
				ver = dep.Replace.Version
			} else if dep.Replace.Path != "" {
				modPath = dep.Replace.Path
				ver = dep.Replace.Version
			}
		}
		if modPath == "" {
			continue
		}
		if ver == "" || ver == "(devel)" {
			ver = "UNKNOWN"
		}
		findings = append(findings, Finding{
			Path:        filePath,
			Type:        "library",
			Ecosystem:   "golang",
			PackageType: "go-module",
			FoundBy:     "go-module-binary-cataloger",
			Name:        modPath,
			Version:     ver,
		})
	}
	// Build info lists the modules linked into this binary, including
	// transitive imports. It doesn't describe edges between those modules.
	if mainIndex >= 0 {
		for i := range findings {
			if i != mainIndex {
				findings[mainIndex].Deps = append(findings[mainIndex].Deps, findings[i].BuildPURL(nil))
			}
		}
	}
	return findings, helmVer
}

func deriveVCSPseudoVersion(info *buildinfo.BuildInfo) string {
	var rev, ts string
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.time":
			ts = s.Value
		}
	}
	if len(rev) < 12 || len(ts) < 19 {
		return ""
	}
	var cleanTime string
	if parsed, err := time.Parse(time.RFC3339, ts); err == nil {
		cleanTime = parsed.UTC().Format("20060102150405")
	} else {
		cleanTime = strings.NewReplacer("-", "", "T", "", ":", "", "Z", "").Replace(ts)
		if len(cleanTime) > 14 {
			cleanTime = cleanTime[:14]
		}
	}
	if len(cleanTime) != 14 {
		return ""
	}
	return "v0.0.0-" + cleanTime + "-" + rev[:12]
}

// deriveVersionFromLDFlags extracts a main-module semver version stamped via
// `-ldflags "-X pkg.version=1.2.3"` (matching Syft's default from-ld-flags).
func deriveVersionFromLDFlags(info *buildinfo.BuildInfo) string {
	for _, s := range info.Settings {
		if s.Key != "-ldflags" || s.Value == "" {
			continue
		}
		tokens := splitLDFlags(s.Value)
		for i := 0; i < len(tokens); i++ {
			var kv string
			switch {
			case tokens[i] == "-X" && i+1 < len(tokens):
				kv = tokens[i+1]
				i++
			case strings.HasPrefix(tokens[i], "-X="):
				kv = strings.TrimPrefix(tokens[i], "-X=")
			default:
				continue
			}
			varName, val, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			val = strings.Trim(strings.TrimSpace(val), `"'`)
			sym := varName
			if idx := strings.LastIndexAny(sym, "./"); idx >= 0 {
				sym = sym[idx+1:]
			}
			if !ldFlagVarNameRe.MatchString(sym) {
				continue
			}
			if m := ldFlagSemverRe.FindStringSubmatch(val); len(m) == 2 {
				return "v" + m[1]
			}
		}
	}
	return ""
}

func splitLDFlags(raw string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case ' ', '\t', '\n', '\r':
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

type fdoPackageNote struct {
	Type      string `json:"type"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	OS        string `json:"os"`
	OSVersion string `json:"osVersion"`
}

func parseELFPackageNotes(filePath string, ef *elf.File) []Finding {
	const fdoNoteType = 0xcafe1a7e
	var findings []Finding
	seen := make(map[string]struct{})

	parseNoteData := func(data []byte) {
		var order binary.ByteOrder = binary.LittleEndian
		if ef.ByteOrder == binary.BigEndian {
			order = binary.BigEndian
		}
		off := 0
		for off+12 <= len(data) {
			namesz := int(order.Uint32(data[off : off+4]))
			descsz := int(order.Uint32(data[off+4 : off+8]))
			noteType := order.Uint32(data[off+8 : off+12])
			off += 12
			nameEnd := off + namesz
			nameAligned := (namesz + 3) &^ 3
			descStart := off + nameAligned
			descEnd := descStart + descsz
			descAligned := (descsz + 3) &^ 3
			if descEnd > len(data) || namesz < 0 || descsz < 0 {
				break
			}
			noteName := strings.TrimRight(string(data[off:nameEnd]), "\x00")
			if noteType == fdoNoteType && noteName == "FDO" {
				payload := bytes.TrimRight(data[descStart:descEnd], "\x00")
				var note fdoPackageNote
				if json.Unmarshal(payload, &note) == nil && note.Name != "" && note.Version != "" {
					eco := note.Type
					if eco == "" {
						eco = "deb"
					}
					key := eco + "|" + note.OS + "|" + note.Name + "|" + note.Version
					if _, dup := seen[key]; !dup {
						seen[key] = struct{}{}
						findings = append(findings, Finding{
							Path:          filePath,
							Type:          "library",
							Ecosystem:     eco,
							PackageType:   eco,
							FoundBy:       "elf-binary-package-cataloger",
							Name:          note.Name,
							Version:       note.Version,
							DistroID:      note.OS,
							DistroVersion: note.OSVersion,
						})
					}
				}
			}
			off = descStart + descAligned
		}
	}

	for _, sec := range ef.Sections {
		if sec.Type != elf.SHT_NOTE || sec.Size == 0 || sec.Size > 1<<20 {
			continue
		}
		data, err := sec.Data()
		if err == nil {
			parseNoteData(data)
		}
	}
	if len(findings) > 0 {
		libs, _ := ef.ImportedLibraries()
		for i := range findings {
			for _, lib := range libs {
				findings[i].Deps = append(findings[i].Deps, "so:"+lib)
			}
		}
	}
	return findings
}

func parseRustAuditable(filePath string, sec *elf.Section) []Finding {
	raw, err := sec.Data()
	if err != nil {
		return nil
	}
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	defer zr.Close()
	decompressed, err := io.ReadAll(io.LimitReader(zr, 32<<20))
	if err != nil {
		return nil
	}
	var audit struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Source  string `json:"source"`
			// Only stubs of the engine name the commit of a Git crate.
			Revision string `json:"revision"`
		} `json:"packages"`
	}
	if json.Unmarshal(decompressed, &audit) != nil {
		return nil
	}
	findings := make([]Finding, 0, len(audit.Packages))
	index := make(map[[2]string]int, len(audit.Packages))
	for _, pkg := range audit.Packages {
		if pkg.Name == "" || pkg.Version == "" {
			continue
		}
		// A purl without qualifiers means crates.io. The section does not record
		// where a local, Git or private crate comes from.
		ecosystem := "cargo"
		if pkg.Source != "crates.io" {
			ecosystem = "cargo-unregistered"
		}
		var props []Property
		if pkg.Revision != "" {
			props = append(props, Property{Name: "bomscan:cargo:git.revision", Value: pkg.Revision})
		}
		key := [2]string{pkg.Name, pkg.Version}
		if i, ok := index[key]; ok {
			if ecosystem == "cargo" {
				findings[i].Ecosystem = ecosystem
			}
			findings[i].ExtraProps = append(findings[i].ExtraProps, props...)
			continue
		}
		index[key] = len(findings)
		findings = append(findings, Finding{
			Path:        filePath,
			Type:        "library",
			Ecosystem:   ecosystem,
			PackageType: "rust-crate",
			FoundBy:     "rust-audit-binary-cataloger",
			Name:        pkg.Name,
			Version:     pkg.Version,
			ExtraProps:  props,
		})
	}
	return findings
}

// parseDotnetSingleFileELF finds the .NET single-file bundle signature in the
// binary's .data (or .rodata) section, jumps directly to the appended bundle
// manifest, extracts the embedded *.deps.json, and parses NuGet packages.
func parseDotnetSingleFileELF(filePath string, ef *elf.File, ra io.ReaderAt, fileSize int64) []Finding {
	var hdrOffset int64 = -1
	for _, secName := range []string{".data", ".rodata"} {
		sec := ef.Section(secName)
		if sec == nil || sec.Size < 40 || sec.Size > 32<<20 {
			continue
		}
		data, err := sec.Data()
		if err != nil {
			continue
		}
		idx := bytes.Index(data, dotnetBundleSig)
		if idx >= 8 {
			off := int64(binary.LittleEndian.Uint64(data[idx-8 : idx]))
			if off > 0 && off < fileSize {
				hdrOffset = off
				break
			}
		}
	}
	if hdrOffset <= 0 {
		return nil
	}

	// Read bundle header + manifest table (bounded to 4 MiB).
	readLen := min(fileSize-hdrOffset, 4<<20)
	if readLen < 16 {
		return nil
	}
	buf := make([]byte, readLen)
	n, err := ra.ReadAt(buf, hdrOffset)
	if n < 16 && err != nil {
		return nil
	}
	buf = buf[:n]

	r := bytes.NewReader(buf)
	var major, minor uint32
	var fileCount int32
	if binary.Read(r, binary.LittleEndian, &major) != nil ||
		binary.Read(r, binary.LittleEndian, &minor) != nil ||
		binary.Read(r, binary.LittleEndian, &fileCount) != nil {
		return nil
	}
	if fileCount <= 0 || fileCount > 100_000 {
		return nil
	}
	// BundleID string (7-bit LEB128 length prefix).
	if _, err := readDotnetString(r); err != nil {
		return nil
	}
	var depsOff, depsSize int64
	if major >= 2 {
		var rtOff, rtSize int64
		var flags uint64
		if binary.Read(r, binary.LittleEndian, &depsOff) != nil ||
			binary.Read(r, binary.LittleEndian, &depsSize) != nil ||
			binary.Read(r, binary.LittleEndian, &rtOff) != nil ||
			binary.Read(r, binary.LittleEndian, &rtSize) != nil ||
			binary.Read(r, binary.LittleEndian, &flags) != nil {
			return nil
		}
	}

	var findings []Finding
	parseDepsAt := func(off, rawSize, compSize int64) bool {
		if off <= 0 || rawSize <= 0 || rawSize > 32<<20 {
			return false
		}
		toRead := rawSize
		if compSize > 0 {
			toRead = compSize
		}
		if off+toRead > fileSize {
			return false
		}
		raw := make([]byte, toRead)
		if _, err := io.ReadFull(io.NewSectionReader(ra, off, toRead), raw); err != nil {
			return false
		}
		if compSize > 0 {
			zr, err := zlib.NewReader(bytes.NewReader(raw))
			if err != nil {
				return false
			}
			defer zr.Close()
			uncomp, err := io.ReadAll(io.LimitReader(zr, 32<<20))
			if err != nil {
				return false
			}
			raw = uncomp
		}
		findings = append(findings, parseDotnetDepsJSON(filePath, raw, "dotnet-deps-binary-cataloger")...)
		return len(findings) > 0
	}

	// Scan file entries for *.deps.json (compressedSize is only present in entry table for v6+).
	for range fileCount {
		var off, sz, compSz int64
		if binary.Read(r, binary.LittleEndian, &off) != nil ||
			binary.Read(r, binary.LittleEndian, &sz) != nil {
			break
		}
		if major >= 6 {
			if binary.Read(r, binary.LittleEndian, &compSz) != nil {
				break
			}
		}
		var entryType byte
		if binary.Read(r, binary.LittleEndian, &entryType) != nil {
			break
		}
		relPath, err := readDotnetString(r)
		if err != nil {
			break
		}
		if strings.HasSuffix(relPath, ".deps.json") || entryType == 2 {
			if parseDepsAt(off, sz, compSz) {
				return findings
			}
		}
	}
	if depsOff > 0 && depsSize > 0 {
		parseDepsAt(depsOff, depsSize, 0)
	}
	return findings
}

func readDotnetString(r *bytes.Reader) (string, error) {
	var length int
	var shift uint
	for {
		b, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		length |= int(b&0x7f) << shift
		if b&0x80 == 0 {
			break
		}
		shift += 7
		if shift > 28 {
			return "", io.ErrUnexpectedEOF
		}
	}
	if length < 0 || length > 64*1024 {
		return "", io.ErrUnexpectedEOF
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(r, data); err != nil {
		return "", err
	}
	return string(data), nil
}

// Separate patterns let regexp skip straight to each literal prefix in large
// binary sections. An alternation without a common prefix scans every byte.
func versionMarkers(prefixes ...string) []*regexp.Regexp {
	markers := make([]*regexp.Regexp, len(prefixes))
	for i, prefix := range prefixes {
		markers[i] = regexp.MustCompile(regexp.QuoteMeta(prefix) + `(\d+\.\d+\.\d+)`)
	}
	return markers
}

func scanELFVersionMarker(ef *elf.File, markers []*regexp.Regexp) string {
	for _, secName := range []string{".rodata", ".data.rel.ro", ".data"} {
		sec := ef.Section(secName)
		if sec == nil || sec.Size == 0 || sec.Size > 128<<20 {
			continue
		}
		sr := sec.Open()
		buf := make([]byte, 256*1024)
		overlap := 128
		carry := 0
		for {
			n, err := sr.Read(buf[carry:])
			if n > 0 {
				window := buf[:carry+n]
				// Keep the first match in file order, regardless of prefix.
				var first []int
				for _, marker := range markers {
					if m := marker.FindSubmatchIndex(window); m != nil && (first == nil || m[0] < first[0]) {
						first = m
					}
				}
				if first != nil {
					return string(window[first[2]:first[3]])
				}
				keep := min(len(window), overlap)
				copy(buf, window[len(window)-keep:])
				carry = keep
			}
			if err != nil {
				break
			}
		}
	}
	return ""
}
