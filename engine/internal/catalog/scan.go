package catalog

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"

	"github.com/Visorian/bomscan/engine/internal/bundle"
	"github.com/Visorian/bomscan/engine/internal/coverage"
	"github.com/Visorian/bomscan/engine/internal/errcode"
)

const (
	maxMetadataFileBytes = 32 << 20
	maxInMemELFBytes     = 16 << 20
	maxJavaArchiveBytes  = 64 << 20
)

type fileKind uint8

const (
	kindNone fileKind = iota
	kindOSRelease
	kindDebianVersion
	kindAPKInstalled
	kindDpkgStatus
	kindDpkgStatusD
	kindDpkgFileList
	kindPackageJSON
	kindDotnetDeps
	kindEmbeddedSBOM
	kindPythonMetadata
	kindJavaArchive
	kindGemspec
	kindPHPComposer
	kindPotentialELF
)

// classifyPath maps a clean relative path (no leading slash) to its parser kind.
func classifyPath(rel string, mode fs.FileMode, size int64) fileKind {
	clean := strings.TrimPrefix(rel, "/")
	base := path.Base(clean)

	switch clean {
	case "etc/os-release", "usr/lib/os-release":
		return kindOSRelease
	case "etc/debian_version":
		return kindDebianVersion
	case "lib/apk/db/installed", "usr/lib/apk/db/installed":
		return kindAPKInstalled
	case "var/lib/dpkg/status":
		return kindDpkgStatus
	}
	if strings.HasPrefix(clean, "var/lib/dpkg/info/") && strings.HasSuffix(base, ".list") && !strings.Contains(strings.TrimPrefix(clean, "var/lib/dpkg/info/"), "/") {
		return kindDpkgFileList
	}
	if strings.HasPrefix(clean, "var/lib/dpkg/status.d/") && !strings.Contains(strings.TrimPrefix(clean, "var/lib/dpkg/status.d/"), "/") {
		if strings.HasSuffix(base, ".list") || strings.HasSuffix(base, ".md5sums") {
			return kindDpkgFileList
		}
		return kindDpkgStatusD
	}
	switch base {
	case "package.json":
		return kindPackageJSON
	case "METADATA":
		if strings.Contains(clean, ".dist-info/") {
			return kindPythonMetadata
		}
	case "PKG-INFO":
		if strings.Contains(clean, ".egg-info/") {
			return kindPythonMetadata
		}
	case "installed.json":
		if strings.HasSuffix(clean, "vendor/composer/installed.json") {
			return kindPHPComposer
		}
	}
	if strings.HasSuffix(base, ".deps.json") {
		return kindDotnetDeps
	}
	if strings.HasSuffix(base, ".cdx.json") || (strings.HasPrefix(clean, "usr/share/sbom/") && strings.HasSuffix(base, ".json")) {
		return kindEmbeddedSBOM
	}
	if strings.HasSuffix(base, ".gemspec") {
		return kindGemspec
	}
	switch path.Ext(base) {
	case ".egg-info":
		return kindPythonMetadata
	case ".jar", ".war", ".ear":
		return kindJavaArchive
	}
	if size >= 64 && (strings.EqualFold(path.Ext(base), ".exe") || isPotentialELFPath(clean, base, mode)) {
		return kindPotentialELF
	}
	return kindNone
}

// detectUnsupportedMarker flags artifacts belonging to Syft image catalogers
// that the native cataloger does not yet match at full parity, enabling
// fail-closed fallback to Syft in auto mode.
func detectUnsupportedMarker(rel string, mode fs.FileMode) (UnsupportedMarker, bool) {
	clean := strings.TrimPrefix(rel, "/")
	base := path.Base(clean)
	lowerBase := strings.ToLower(base)
	ext := strings.ToLower(path.Ext(base))
	leading := "/" + clean

	switch clean {
	case "var/lib/rpm/Packages", "var/lib/rpm/Packages.db", "var/lib/rpm/rpmdb.sqlite",
		"usr/lib/sysimage/rpm/Packages", "usr/lib/sysimage/rpm/Packages.db", "usr/lib/sysimage/rpm/rpmdb.sqlite",
		"var/lib/rpm-state/rpmdb.sqlite":
		return UnsupportedMarker{Path: leading, Reason: "rpm-db"}, true
	}
	if strings.HasPrefix(clean, "var/lib/pacman/local/") && base == "desc" {
		return UnsupportedMarker{Path: leading, Reason: "alpm-db"}, true
	}
	if strings.HasPrefix(clean, "var/db/pkg/") && base == "PF" {
		return UnsupportedMarker{Path: leading, Reason: "portage-db"}, true
	}
	if strings.HasPrefix(clean, "nix/store/") {
		return UnsupportedMarker{Path: leading, Reason: "nix-store"}, true
	}
	if strings.HasPrefix(clean, "boot/vmlinuz") || (strings.HasPrefix(clean, "lib/modules/") && base == "modules.builtin") {
		return UnsupportedMarker{Path: leading, Reason: "linux-kernel"}, true
	}
	if strings.HasSuffix(clean, ".ko") || strings.HasSuffix(clean, ".ko.xz") || strings.HasSuffix(clean, ".ko.zst") || strings.HasSuffix(clean, ".ko.gz") {
		return UnsupportedMarker{Path: leading, Reason: "linux-kernel"}, true
	}
	switch ext {
	case ".jar", ".war", ".ear", ".jpi", ".hpi", ".par", ".sar", ".nar":
		return UnsupportedMarker{Path: leading, Reason: "java-archive"}, true
	case ".exe", ".dll":
		return UnsupportedMarker{Path: leading, Reason: peReason}, true
	case ".spdx":
		return UnsupportedMarker{Path: leading, Reason: "bitnami-spdx"}, true
	case ".rockspec":
		return UnsupportedMarker{Path: leading, Reason: "lua-rock"}, true
	case ".gguf", ".safetensors":
		return UnsupportedMarker{Path: leading, Reason: "ml-model"}, true
	}
	switch lowerBase {
	case "packages.lock.json":
		return UnsupportedMarker{Path: leading, Reason: "dotnet-lock"}, true
	case "conaninfo.txt":
		return UnsupportedMarker{Path: leading, Reason: "conan-info"}, true
	case "native-image.properties":
		return UnsupportedMarker{Path: leading, Reason: "graalvm"}, true
	case "rock_manifest":
		return UnsupportedMarker{Path: leading, Reason: "lua-rock"}, true
	case ".packlist":
		return UnsupportedMarker{Path: leading, Reason: "perl-cpan"}, true
	case "install_receipt.json":
		if strings.Contains(clean, "Cellar/") {
			return UnsupportedMarker{Path: leading, Reason: "homebrew"}, true
		}
	case "snap.yaml":
		if strings.HasSuffix(clean, "meta/snap.yaml") {
			return UnsupportedMarker{Path: leading, Reason: "snap"}, true
		}
	case "description":
		if strings.Contains(clean, "/library/") {
			return UnsupportedMarker{Path: leading, Reason: "r-package"}, true
		}
	case "info.plist":
		if strings.Contains(clean, ".app/Contents/") {
			return UnsupportedMarker{Path: leading, Reason: "apple-app-bundle"}, true
		}
	}
	if strings.Contains(clean, "wp-content/plugins/") && ext == ".php" {
		return UnsupportedMarker{Path: leading, Reason: "wordpress-plugins"}, true
	}
	// Source-built / unowned runtime binaries handled by Syft's binary-classifier
	// or php-interpreter catalogers (ignored when owned by dpkg/apk).
	if mode&0o111 != 0 || strings.HasSuffix(path.Dir(clean), "/bin") || strings.HasSuffix(path.Dir(clean), "/sbin") {
		switch lowerBase {
		case "java", "php", "php-fpm", "ruby", "redis-server", "httpd", "apache2",
			"nginx", "haproxy", "postgres", "mysqld", "mariadbd", "memcached",
			"envoy", "traefik", "caddy", "consul", "vault", "nomad", "etcd", "perl":
			return UnsupportedMarker{Path: leading, Reason: coverage.Classifier + lowerBase, RequiresUnowned: true}, true
		}
		if strings.HasPrefix(lowerBase, "python") && !strings.HasSuffix(lowerBase, "-config") && ext == "" &&
			(strings.HasPrefix(clean, "usr/local/bin/") || strings.HasPrefix(clean, "opt/")) {
			return UnsupportedMarker{Path: leading, Reason: coverage.Classifier + "python", RequiresUnowned: true}, true
		}
	}
	return UnsupportedMarker{}, false
}

func isPotentialELFPath(clean, base string, mode fs.FileMode) bool {
	// Shared objects, including Node native addons, need no execute bit.
	if strings.Contains(base, ".so.") || strings.HasSuffix(base, ".so") || strings.HasSuffix(base, ".node") {
		return true
	}
	// Skip obvious non-binary extensions quickly.
	switch strings.ToLower(path.Ext(base)) {
	case ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".map", ".json", ".txt", ".md", ".markdown",
		".html", ".htm", ".css", ".scss", ".less", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp",
		".ico", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".yaml", ".yml", ".toml", ".xml", ".sh",
		".bash", ".zsh", ".fish", ".py", ".pyc", ".pyo", ".pyi", ".rb", ".php", ".go", ".rs", ".c",
		".h", ".cc", ".cpp", ".hpp", ".java", ".class", ".kt", ".swift", ".d.ts", ".gz", ".bz2",
		".xz", ".zst", ".zip", ".tar", ".tgz", ".crt", ".cer", ".pem", ".key", ".pub", ".conf",
		".cfg", ".ini", ".env", ".sql", ".wasm", ".wat", ".proto", ".graphql", ".gql", ".lock",
		".log", ".csv", ".tsv", ".pdf", ".po", ".mo", ".1", ".2", ".3", ".4", ".5", ".6", ".7", ".8",
		".list", ".md5sums", ".shlibs", ".symbols", ".triggers", ".postinst", ".prerm", ".postrm",
		".preinst", ".conffiles", ".templates", ".control", ".pc", ".cmake", ".mk", ".am", ".in",
		".m4", ".ac", ".a", ".la", ".o", ".h2", ".rst", ".tex", ".vim", ".el", ".elc", ".lua",
		".pl", ".pm", ".pod", ".tcl", ".awk", ".sed", ".patch", ".diff", ".sample", ".example":
		return false
	}
	if mode&0o111 != 0 {
		return true
	}
	// Non-executable extensionless files (e.g. 0600 Go binaries) are also probed
	// by 4-byte \x7fELF magic, excluding common documentation filenames and /etc /usr/share docs.
	if path.Ext(base) != "" {
		return false
	}
	switch strings.ToUpper(base) {
	case "LICENSE", "LICENCE", "COPYING", "README", "CHANGELOG", "CHANGES", "HISTORY",
		"NOTICE", "AUTHORS", "CONTRIBUTORS", "PATENTS", "NEWS", "TODO", "INSTALL",
		"MAKEFILE", "DOCKERFILE", "PROCFILE", "GEMFILE", "RAKEFILE", "OWNERS", "VERSION":
		return false
	}
	if strings.HasPrefix(clean, "usr/share/doc/") || strings.HasPrefix(clean, "usr/share/man/") ||
		strings.HasPrefix(clean, "usr/share/zoneinfo/") || strings.HasPrefix(clean, "usr/share/locale/") ||
		strings.HasPrefix(clean, "usr/share/terminfo/") || strings.HasPrefix(clean, "etc/") ||
		strings.HasPrefix(clean, "var/lib/dpkg/") || strings.HasPrefix(clean, "lib/apk/") {
		return false
	}
	return true
}

// ScanLayerTar catalogs an uncompressed filesystem layer through EOF. The
// caller owns decoding and closing the stream, and verifying any digests.
func ScanLayerTar(ctx context.Context, rc io.Reader) (*LayerSummary, error) {
	return scanLayerTar(ctx, rc, false)
}

func scanLayerTar(ctx context.Context, rc io.Reader, replayable bool) (*LayerSummary, error) {
	summary, err := scanLayerEntries(ctx, tar.NewReader(rc), replayable)
	if err != nil {
		return nil, err
	}
	// Drain any trailing tar padding / compression trailer so verifying readers
	// reach EOF and validate the full layer digest before caching.
	if _, err := io.Copy(io.Discard, rc); err != nil {
		return nil, fmt.Errorf("verify layer stream: %w", err)
	}
	return summary, nil
}

// LayerEntries reads one file at a time. Next skips any unread content.
// If it implements io.ReaderAt, offsets are relative to the current file.
type LayerEntries interface {
	io.Reader
	Next() (*tar.Header, error)
}

// ScanLayerEntries catalogs a layer in walk order, including indexed files
// that the browser can read directly without spooling them to disk.
func ScanLayerEntries(ctx context.Context, tr LayerEntries) (*LayerSummary, error) {
	return scanLayerEntries(ctx, tr, false)
}

func scanLayerEntries(ctx context.Context, tr LayerEntries, replayable bool) (*LayerSummary, error) {
	summary := &LayerSummary{SchemaVersion: LayerCacheSchemaVersion, DpkgFiles: make(dpkgFiles)}
	// Bun can install the same package at several paths as hard links. Keep
	// each observation independent so an upper layer can replace just one.
	packages := make(map[string]int)
	var osPath string
	var js bundle.Scanner
	scanBundle := func(name string, size int64, src io.Reader) error {
		artifact, err := js.Scan(ctx, name, size, src)
		if err != nil {
			return fmt.Errorf("scan bundled JavaScript in /%s: %w", name, err)
		}
		if artifact != nil {
			if summary.Bundles == nil {
				summary.Bundles = make(map[string]*bundle.Artifact)
			}
			summary.Bundles[name] = artifact
		}
		return nil
	}

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read layer tar: %w", err)
		}
		clean := strings.TrimPrefix(path.Clean("/"+h.Name), "/")
		if clean == "" || clean == "." {
			continue
		}
		base := path.Base(clean)
		if strings.HasPrefix(base, ".wh.") {
			parent := path.Dir(clean)
			if base == ".wh..wh..opq" {
				if parent == "." {
					summary.OpaqueDirs = append(summary.OpaqueDirs, "/")
				} else {
					summary.OpaqueDirs = append(summary.OpaqueDirs, "/"+parent)
				}
			} else {
				target := strings.TrimPrefix(base, ".wh.")
				if target != "" && target != "." && target != ".." {
					if parent == "." {
						summary.Whiteouts = append(summary.Whiteouts, "/"+target)
					} else {
						summary.Whiteouts = append(summary.Whiteouts, "/"+parent+"/"+target)
					}
				}
			}
			continue
		}
		leadingPath := "/" + clean
		delete(summary.Bundles, clean)
		if h.Typeflag == tar.TypeLink {
			target := strings.TrimPrefix(path.Clean("/"+h.Linkname), "/")
			if a := summary.Bundles[target]; a != nil && strings.HasSuffix(target, ".map") == strings.HasSuffix(clean, ".map") {
				summary.Bundles[clean] = a
			}
		}
		if h.Typeflag == tar.TypeDir {
			summary.Directories = append(summary.Directories, leadingPath)
			continue
		}
		// Record every non-directory entry so upper files/symlinks hide both
		// exact paths and any replaced lower-layer directory subtrees.
		summary.ShadowPaths = append(summary.ShadowPaths, leadingPath)
		if h.Typeflag == tar.TypeSymlink {
			summary.DpkgFiles.record(leadingPath, h.Linkname)
		} else if h.Typeflag == tar.TypeReg || h.Typeflag == tar.TypeRegA || h.Typeflag == tar.TypeLink {
			summary.DpkgFiles.record(leadingPath, "")
		}
		if h.Typeflag == tar.TypeLink && base == "package.json" {
			if idx, ok := packages[path.Clean("/"+h.Linkname)]; ok {
				linked := summary.Findings[idx]
				linked.Path = leadingPath
				packages[leadingPath] = idx
				summary.Findings = append(summary.Findings, linked)
			}
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA {
			continue
		}
		mode := h.FileInfo().Mode()
		if marker, ok := detectUnsupportedMarker(clean, mode); ok {
			summary.Unsupported = append(summary.Unsupported, marker)
		}
		k := classifyPath(clean, mode, h.Size)
		if k == kindNone {
			if err := scanBundle(clean, h.Size, tr); err != nil {
				return nil, err
			}
			continue
		}

		switch k {
		case kindOSRelease:
			data, err := io.ReadAll(io.LimitReader(tr, 256*1024))
			if err == nil {
				if info := parseOSRelease(data); info != nil {
					if summary.OSRelease == nil || leadingPath == "/etc/os-release" || osPath != "/etc/os-release" {
						summary.OSRelease = info
						osPath = leadingPath
					}
				}
			}
		case kindDebianVersion:
			data, err := io.ReadAll(io.LimitReader(tr, 4*1024))
			if err == nil {
				if dv := parseDebianVersion(data); dv != "" {
					summary.DebianVersion = dv
				}
			}
		case kindDpkgFileList:
			data, err := io.ReadAll(io.LimitReader(tr, 4<<20))
			if err == nil {
				if files := parseDpkgFileList(leadingPath, data); len(files) > 0 {
					summary.OwnedFiles = append(summary.OwnedFiles, OwnedFileList{ListPath: leadingPath, Files: files})
				}
			}
		case kindAPKInstalled:
			data, err := io.ReadAll(io.LimitReader(tr, maxMetadataFileBytes))
			if err == nil {
				findings, owned := parseAPKInstalled(leadingPath, data)
				summary.Findings = append(summary.Findings, findings...)
				if len(owned) > 0 {
					summary.OwnedFiles = append(summary.OwnedFiles, OwnedFileList{ListPath: leadingPath, Files: owned})
				}
			}
		case kindDpkgStatus:
			data, err := io.ReadAll(io.LimitReader(tr, maxMetadataFileBytes))
			if err == nil {
				summary.Findings = append(summary.Findings, parseDpkgStatus(leadingPath, data, false)...)
			}
		case kindDpkgStatusD:
			data, err := io.ReadAll(io.LimitReader(tr, maxMetadataFileBytes))
			if err == nil {
				summary.Findings = append(summary.Findings, parseDpkgStatus(leadingPath, data, true)...)
			}
		case kindPackageJSON:
			data, err := io.ReadAll(io.LimitReader(tr, 4<<20))
			if err == nil {
				if findings := parsePackageJSON(leadingPath, data); len(findings) > 0 {
					packages[leadingPath] = len(summary.Findings)
					summary.Findings = append(summary.Findings, findings...)
				}
			}
		case kindDotnetDeps:
			data, err := io.ReadAll(io.LimitReader(tr, maxMetadataFileBytes))
			if err == nil {
				summary.Findings = append(summary.Findings, parseDotnetDepsJSON(leadingPath, data, "dotnet-deps-cataloger")...)
			}
		case kindEmbeddedSBOM:
			data, err := io.ReadAll(io.LimitReader(tr, maxMetadataFileBytes))
			if err == nil {
				summary.Findings = append(summary.Findings, parseEmbeddedCycloneDX(leadingPath, data)...)
			}
		case kindPythonMetadata:
			data, err := io.ReadAll(io.LimitReader(tr, 4<<20))
			if err == nil {
				summary.Findings = append(summary.Findings, parsePythonMetadata(leadingPath, data)...)
			}
		case kindJavaArchive:
			if h.Size > 0 && h.Size <= maxJavaArchiveBytes {
				data, err := io.ReadAll(io.LimitReader(tr, maxJavaArchiveBytes))
				if err == nil {
					summary.Findings = append(summary.Findings, parseJavaArchive(leadingPath, bytes.NewReader(data), int64(len(data)))...)
				}
			}
		case kindGemspec:
			data, err := io.ReadAll(io.LimitReader(tr, 256*1024))
			if err == nil {
				summary.Findings = append(summary.Findings, parseGemspec(leadingPath, data)...)
			}
		case kindPHPComposer:
			data, err := io.ReadAll(io.LimitReader(tr, maxMetadataFileBytes))
			if err == nil {
				summary.Findings = append(summary.Findings, parsePHPComposer(leadingPath, data)...)
			}
		case kindPotentialELF:
			var magic [4]byte
			if _, err := io.ReadFull(tr, magic[:]); err != nil {
				return nil, err
			}
			if string(magic[:2]) == "MZ" {
				found, err := inspectPE(leadingPath, io.MultiReader(bytes.NewReader(magic[:]), tr), h.Size)
				if err != nil {
					return nil, err
				}
				if last := len(summary.Unsupported) - 1; found != nil && summary.Unsupported[last].Reason == peReason {
					summary.Unsupported = summary.Unsupported[:last]
				}
				summary.Findings = append(summary.Findings, found...)
				continue
			}
			if string(magic[:]) != "\x7fELF" {
				// Executable scripts need the same evidence checks as plain files.
				if err := scanBundle(clean, h.Size, io.MultiReader(bytes.NewReader(magic[:]), tr)); err != nil {
					return nil, err
				}
				continue
			}
			isExec := mode&0o111 != 0
			if file, ok := tr.(io.ReaderAt); ok {
				summary.Findings = append(summary.Findings, inspectELF(leadingPath, file, h.Size, isExec)...)
				continue
			}
			// A browser worker has no temporary filesystem. Bound the allocation
			// before trusting a size from the tar header.
			if runtime.GOOS == "js" && h.Size > 160<<20 {
				return nil, fmt.Errorf("%s exceeds the browser executable limit of 160 MiB", leadingPath)
			}
			if runtime.GOOS == "js" || h.Size <= maxInMemELFBytes {
				buf := make([]byte, h.Size)
				copy(buf[:4], magic[:])
				if _, err := io.ReadFull(tr, buf[4:]); err == nil {
					summary.Findings = append(summary.Findings, inspectELF(leadingPath, bytes.NewReader(buf), h.Size, isExec)...)
				}
			} else {
				found, err := inspectLargeELF(ctx, leadingPath, tr, magic[:], h.Size, isExec, replayable)
				if err != nil {
					return nil, err
				}
				summary.Findings = append(summary.Findings, found...)
			}
		}
	}

	slices.Sort(summary.ShadowPaths)
	slices.Sort(summary.Directories)
	slices.Sort(summary.Whiteouts)
	slices.Sort(summary.OpaqueDirs)
	return summary, nil
}

func inspectLargeELF(ctx context.Context, path string, src io.Reader, prefix []byte, size int64, isExec, replayable bool) ([]Finding, error) {
	if replayable {
		first := make([]byte, elfPageSize)
		copy(first, prefix)
		if _, err := io.ReadFull(src, first[len(prefix):]); err != nil {
			return nil, err
		}
		if pages := goELFPages(first); pages != nil {
			if err := pages.readRest(ctx, src, size); err != nil {
				return nil, err
			}
			found := inspectELF(path, pages, size, isExec)
			if pages.missed {
				return nil, errELFPageMiss
			}
			return found, nil
		}
		prefix = first
	}
	tmp, err := os.CreateTemp("", "bomscan-elf-*")
	if err != nil {
		return nil, tempError(fmt.Errorf("spool %s: %w", path, err))
	}
	defer os.Remove(tmp.Name())
	var found []Finding
	err = spoolELF(ctx, tmp, io.MultiReader(bytes.NewReader(prefix), src), size)
	if err == nil {
		found = inspectELF(path, tmp, size, isExec)
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return nil, fmt.Errorf("spool %s: %w", path, err)
	}
	return found, nil
}

func tempError(err error) error {
	return &errcode.Failure{Code: errcode.TempUnavailable, Err: err}
}

// spoolELF overlaps decompression with writing a large executable. The handoff
// is unbuffered: when the writer accepts a chunk it has finished the previous
// one, so the reader can reuse that buffer. Always join before seeking or closing.
func spoolELF(ctx context.Context, dst io.Writer, src io.Reader, size int64) error {
	chunks := make(chan []byte)
	done := make(chan error, 1)
	go func() {
		for chunk := range chunks {
			n, err := dst.Write(chunk)
			if err != nil {
				done <- tempError(err)
				return
			}
			if n != len(chunk) {
				done <- tempError(io.ErrShortWrite)
				return
			}
		}
		done <- nil
	}()

	const blockSize = 256 << 10
	buf, next := make([]byte, blockSize), make([]byte, blockSize)
	var readErr error
	for size > 0 {
		if readErr = ctx.Err(); readErr != nil {
			break
		}
		chunk := buf[:min(size, blockSize)]
		if _, readErr = io.ReadFull(src, chunk); readErr != nil {
			break
		}
		select {
		case chunks <- chunk:
			size -= int64(len(chunk))
			buf, next = next, buf
		case err := <-done:
			return err
		}
	}
	close(chunks)
	return errors.Join(readErr, <-done)
}
