// Package provenance records stage-reported Debian ownership for final ELF files.
// Matching bytes establish the stage owner, not distribution package integrity:
// a build can modify an owned file without updating its dpkg version metadata.
package provenance

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Visorian/bomscan/engine/internal/kernel"
	"github.com/Visorian/bomscan/engine/internal/rootfs"
	"golang.org/x/sys/unix"
)

const evidencePath = "usr/share/sbom/bomscan-native.cdx.json"

type fileEvidence struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	SourcePath string `json:"sourcePath"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type occurrence struct {
	Location string `json:"location"`
}

type componentEvidence struct {
	Occurrences []occurrence `json:"occurrences"`
}

type component struct {
	Type       string            `json:"type"`
	BOMRef     string            `json:"bom-ref"`
	Name       string            `json:"name"`
	Version    string            `json:"version"`
	PURL       string            `json:"purl"`
	Evidence   componentEvidence `json:"evidence"`
	Properties []property        `json:"properties"`
}

type document struct {
	BOMFormat   string      `json:"bomFormat"`
	SpecVersion string      `json:"specVersion"`
	Version     int         `json:"version"`
	Components  []component `json:"components"`
}

type packageEvidence struct {
	component component
	files     map[fileEvidence]struct{}
}

// Stage identifies a completed, quiescent build stage.
// When Layers is provided in top-to-bottom overlayfs order (newest upper first,
// base root last), RecordWithOptions may reuse proven-unchanged file observations
// from an ancestor stage whose Layers is a suffix of this stage's Layers.
type Stage struct {
	Root   string
	Layers []string
}

// Options configures RecordWithOptions.
type Options struct {
	Stages []Stage
	// ValidateFinalDistro enforces etc/os-release validation on finalRoot when
	// finalRoot has installed packages in var/lib/dpkg/status, preserving the
	// check previously performed when the final stage was included in stageRoots.
	ValidateFinalDistro bool
}

type elfIndex struct {
	root       *rootfs.FS
	candidates map[int64][]string
	digests    map[int64]map[string][]string
	hashBuf    []byte
}

type packageIdentity struct {
	name, version, architecture string
}

// Record supplements final dpkg metadata with a deterministic CycloneDX document
// for matching stage-owned ELF bytes. Roots must be completed, quiescent snapshots.
// Symlinks are not ELF evidence. Missing package owners are retained with their
// evidence; byte equality alone cannot distinguish a file shared by package versions.
func Record(ctx context.Context, finalRoot string, stageRoots []string) error {
	stages := make([]Stage, len(stageRoots))
	for i, root := range stageRoots {
		stages[i] = Stage{Root: root}
	}
	return RecordWithOptions(ctx, finalRoot, Options{Stages: stages})
}

// LayersHaveDpkgStatus quickly checks whether any overlay layer in layers
// contains var/lib/dpkg/status without mounting the stage overlayfs.
func LayersHaveDpkgStatus(layers []string) bool {
	for _, layer := range layers {
		info, err := os.Lstat(filepath.Join(layer, "var", "lib", "dpkg", "status"))
		if err == nil {
			if info.Mode()&os.ModeCharDevice != 0 {
				return false
			}
			return true
		}
	}
	return false
}

// CollectDocument evaluates native ELF provenance against finalRoot and
// options.Stages, returning the encoded CycloneDX JSON document without
// writing into finalRoot.
func CollectDocument(ctx context.Context, finalRoot string, options Options) ([]byte, error) {
	final, err := rootfs.Open(finalRoot)
	if err != nil {
		return nil, fmt.Errorf("open final image: %w", err)
	}
	defer final.Close()
	resolvedEvidence, err := final.Resolve(evidencePath, false)
	if err != nil {
		return nil, fmt.Errorf("resolve reserved native evidence: %w", err)
	}
	if _, err := final.Root.Lstat(resolvedEvidence); !errors.Is(err, fs.ErrNotExist) {
		if err != nil {
			return nil, fmt.Errorf("inspect reserved native evidence: %w", err)
		}
		return nil, fmt.Errorf("reserved native evidence already exists: /%s", evidencePath)
	}
	return collectDocumentFromFS(ctx, final, finalRoot, options)
}

// RecordWithOptions records native ELF provenance using optional overlayfs layer
// stacks and final-stage distribution validation.
func RecordWithOptions(ctx context.Context, finalRoot string, options Options) error {
	final, err := rootfs.Open(finalRoot)
	if err != nil {
		return fmt.Errorf("open final image: %w", err)
	}
	defer final.Close()
	resolvedEvidence, err := final.Resolve(evidencePath, false)
	if err != nil {
		return fmt.Errorf("resolve reserved native evidence: %w", err)
	}
	if _, err := final.Root.Lstat(resolvedEvidence); !errors.Is(err, fs.ErrNotExist) {
		if err != nil {
			return fmt.Errorf("inspect reserved native evidence: %w", err)
		}
		return fmt.Errorf("reserved native evidence already exists: /%s", evidencePath)
	}
	data, err := collectDocumentFromFS(ctx, final, finalRoot, options)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := final.MkdirAllExact(path.Dir(evidencePath), 0o755); err != nil {
		return fmt.Errorf("create native SBOM directory: %w", err)
	}
	kernel.ForkLock.RLock()
	defer kernel.ForkLock.RUnlock()
	output, err := final.Root.OpenFile(resolvedEvidence, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("create native SBOM: %w", err)
	}
	chmodErr := output.Chmod(0o644)
	_, writeErr := output.Write(data)
	closeErr := output.Close()
	if err := errors.Join(chmodErr, writeErr, closeErr); err != nil {
		return fmt.Errorf("write native SBOM: %w", err)
	}
	return nil
}

func collectDocumentFromFS(ctx context.Context, final *rootfs.FS, finalRoot string, options Options) ([]byte, error) {
	represented, finalHasStatusPackages, err := finalPackageIdentities(final)
	if err != nil {
		return nil, fmt.Errorf("read final package identities: %w", err)
	}
	if options.ValidateFinalDistro && finalHasStatusPackages {
		if _, err := readDistro(final); err != nil {
			return nil, fmt.Errorf("native provenance for %q: %w", finalRoot, err)
		}
	}
	var hashBuf []byte
	var index *elfIndex
	loadFinal := func() (*elfIndex, error) {
		if index == nil {
			hashBuf = make([]byte, 128*1024)
			var err error
			index, err = finalELF(ctx, final, hashBuf)
			if err != nil {
				return nil, err
			}
		}
		return index, nil
	}
	packages := make(map[string]*packageEvidence)
	var snapshots []*stageSnapshot
	for stageIdx, stage := range options.Stages {
		saveSnap := hasDescendantStage(options.Stages, stageIdx)
		ancestor, _ := findAncestorSnapshot(snapshots, stage.Layers)
		snap, err := matchStage(ctx, stage, ancestor, saveSnap, loadFinal, &hashBuf, represented, packages)
		if err != nil {
			return nil, fmt.Errorf("native provenance for %q: %w", stage.Root, err)
		}
		if snap != nil {
			snapshots = append(snapshots, snap)
		}
	}
	components := make([]component, 0, len(packages))
	for _, entry := range packages {
		files := make([]fileEvidence, 0, len(entry.files))
		for file := range entry.files {
			files = append(files, file)
		}
		slices.SortFunc(files, compareEvidence)
		seen := make(map[string]bool)
		for _, file := range files {
			value, err := json.Marshal(file)
			if err != nil {
				return nil, fmt.Errorf("encode native file evidence: %w", err)
			}
			entry.component.Properties = append(entry.component.Properties, property{
				Name: "bomscan:elf-file", Value: string(value),
			})
			if !seen[file.Path] {
				entry.component.Evidence.Occurrences = append(entry.component.Evidence.Occurrences,
					occurrence{Location: file.Path})
				seen[file.Path] = true
			}
		}
		components = append(components, entry.component)
	}
	slices.SortFunc(components, func(a, b component) int { return strings.Compare(a.PURL, b.PURL) })
	data, err := json.MarshalIndent(document{
		BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1, Components: components,
	}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode native SBOM: %w", err)
	}
	return append(data, '\n'), nil
}

func finalELF(ctx context.Context, root *rootfs.FS, hashBuf []byte) (*elfIndex, error) {
	index := &elfIndex{
		root:       root,
		candidates: make(map[int64][]string),
		digests:    make(map[int64]map[string][]string),
		hashBuf:    hashBuf,
	}
	err := fs.WalkDir(root.Root.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Size() < 4 {
			return nil
		}
		index.candidates[info.Size()] = append(index.candidates[info.Size()], name)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("inspect final ELF files: %w", err)
	}
	return index, nil
}

func (index *elfIndex) match(ctx context.Context, size int64, digest string) ([]string, error) {
	if digest == "" {
		return nil, nil
	}
	matches, ok := index.digests[size]
	if !ok {
		matches = make(map[string][]string)
		for _, name := range index.candidates[size] {
			hash, err := elfDigest(ctx, index.root, name, index.hashBuf)
			if err != nil {
				return nil, err
			}
			if hash != "" {
				matches[hash] = append(matches[hash], "/"+filepath.ToSlash(name))
			}
		}
		index.digests[size] = matches
	}
	return matches[digest], nil
}

func matchStage(
	ctx context.Context,
	stage Stage,
	ancestor *stageSnapshot,
	saveSnapshot bool,
	loadFinal func() (*elfIndex, error),
	hashBuf *[]byte,
	represented map[packageIdentity]bool,
	packages map[string]*packageEvidence,
) (*stageSnapshot, error) {
	root, err := rootfs.Open(stage.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	status, err := openImageFile(root, "var/lib/dpkg/status")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open dpkg status: %w", err)
	}
	defer status.Close()
	installed, err := readPackages(status)
	if err != nil {
		return nil, err
	}
	if len(installed) == 0 {
		return nil, nil
	}
	distro, err := readDistro(root)
	if err != nil {
		return nil, err
	}
	unrepresented := make([]debPackage, 0, len(installed))
	for _, pkg := range installed {
		if !represented[packageIdentity{name: pkg.name, version: pkg.version, architecture: pkg.architecture}] {
			unrepresented = append(unrepresented, pkg)
		}
	}
	if len(unrepresented) == 0 {
		return nil, nil
	}
	index, err := loadFinal()
	if err != nil {
		return nil, err
	}
	directory, err := root.Root.Open(".")
	if err != nil {
		return nil, err
	}
	defer directory.Close()

	lookup := newAncestorLookup(stage.Layers, ancestor)
	var snap *stageSnapshot
	var tracer *stageTracer
	if saveSnapshot {
		snap = &stageSnapshot{
			layers: stage.Layers,
			parent: ancestor,
			files:  make(map[string]observedFile),
			lists:  make(map[packageIdentity]observedList),
		}
		tracer = newStageTracer(root)
	}

	hashed := make(map[string]string)
	for _, pkg := range unrepresented {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pkgID := packageIdentity{name: pkg.name, version: pkg.version, architecture: pkg.architecture}
		var files []string
		reusedList := false
		if lookup != nil {
			if prevList, ok := lookup.lookupList(pkgID); ok {
				files = prevList.files
				reusedList = true
			}
		}
		if !reusedList {
			var listObserved observedList
			var listErr error
			files, listObserved, listErr = readPackageFiles(root, pkg, tracer)
			if listErr != nil {
				return nil, listErr
			}
			if snap != nil && len(listObserved.deps) > 0 {
				snap.lists[pkgID] = listObserved
			}
		}
		if len(index.candidates) == 0 {
			continue
		}
		for _, name := range files {
			if lookup != nil {
				if prevFile, ok := lookup.lookupFile(name); ok {
					if !prevFile.exists || !prevFile.regular || len(index.candidates[prevFile.size]) == 0 {
						continue
					}
					digest := prevFile.digest
					if !prevFile.digestComputed {
						digest, err = elfDigest(ctx, root, name, *hashBuf)
						if err != nil {
							return nil, err
						}
						prevFile.digest = digest
						prevFile.digestComputed = true
						if snap != nil {
							snap.files[name] = prevFile
						}
					}
					hashed[name] = digest
					if err := recordMatches(ctx, index, packages, distro, pkg, name, prevFile.size, digest); err != nil {
						return nil, err
					}
					continue
				}
			}

			var obs observedFile
			var cacheable bool
			var exists, regular bool
			var size int64
			if tracer != nil {
				obs, cacheable = tracer.tracePath(name, false)
			}
			if cacheable {
				exists, regular, size = obs.exists, obs.regular, obs.size
			} else {
				info, statErr := statImagePath(root, directory, name)
				if errors.Is(statErr, fs.ErrNotExist) {
					continue
				}
				if statErr != nil {
					return nil, statErr
				}
				exists = true
				regular = info.Mode&unix.S_IFMT == unix.S_IFREG
				size = info.Size
			}
			if !exists || !regular || len(index.candidates[size]) == 0 {
				if snap != nil && cacheable {
					snap.files[name] = obs
				}
				continue
			}
			digest, ok := hashed[name]
			if !ok {
				digest, err = elfDigest(ctx, root, name, *hashBuf)
				if err != nil {
					return nil, err
				}
				hashed[name] = digest
			}
			if snap != nil && cacheable {
				obs.digest = digest
				obs.digestComputed = true
				snap.files[name] = obs
			}
			if err := recordMatches(ctx, index, packages, distro, pkg, name, size, digest); err != nil {
				return nil, err
			}
		}
	}
	return snap, nil
}

func recordMatches(
	ctx context.Context,
	index *elfIndex,
	packages map[string]*packageEvidence,
	distro distribution,
	pkg debPackage,
	sourceName string,
	size int64,
	digest string,
) error {
	paths, err := index.match(ctx, size, digest)
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		return nil
	}
	purl := pkg.purl(distro)
	if packages[purl] == nil {
		packages[purl] = &packageEvidence{
			component: component{
				Type: "library", BOMRef: purl, Name: pkg.name, Version: pkg.version, PURL: purl,
				Evidence: componentEvidence{Occurrences: []occurrence{}},
				Properties: []property{
					{Name: "bomscan:provenance", Value: "dpkg-owned-byte-identical-elf"},
					{Name: "syft:package:metadataType", Value: "dpkg-db-entry"},
					{Name: "syft:metadata:source", Value: pkg.sourceName},
					{Name: "syft:metadata:sourceVersion", Value: pkg.sourceVersion},
				},
			},
			files: make(map[fileEvidence]struct{}),
		}
	}
	for _, finalPath := range paths {
		packages[purl].files[fileEvidence{Path: finalPath, SHA256: digest, SourcePath: "/" + sourceName}] = struct{}{}
	}
	return nil
}

func finalPackageIdentities(root *rootfs.FS) (map[packageIdentity]bool, bool, error) {
	identities := make(map[packageIdentity]bool)
	addFile := func(name string, perPackage bool) (int, error) {
		file, err := openImageFile(root, name)
		if errors.Is(err, fs.ErrNotExist) {
			return 0, nil
		}
		if err != nil {
			return 0, err
		}
		defer file.Close()
		var reader io.Reader = file
		if perPackage {
			// Distroless status.d stores one installed package per file without Status.
			reader = io.MultiReader(strings.NewReader("Status: install ok installed\n"), file)
		}
		packages, err := readPackages(reader)
		if err != nil {
			return 0, fmt.Errorf("read %s: %w", name, err)
		}
		for _, pkg := range packages {
			identities[packageIdentity{name: pkg.name, version: pkg.version, architecture: pkg.architecture}] = true
		}
		return len(packages), nil
	}
	statusCount, err := addFile("var/lib/dpkg/status", false)
	if err != nil {
		return nil, false, err
	}
	directory, err := openImageFile(root, "var/lib/dpkg/status.d")
	if errors.Is(err, fs.ErrNotExist) {
		return identities, statusCount > 0, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer directory.Close()
	entries, err := directory.ReadDir(-1)
	if err != nil {
		return nil, false, err
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || strings.HasSuffix(entry.Name(), ".md5sums") {
			continue
		}
		if _, err := addFile("var/lib/dpkg/status.d/"+entry.Name(), true); err != nil {
			return nil, false, err
		}
	}
	return identities, statusCount > 0, nil
}

func elfDigest(ctx context.Context, root *rootfs.FS, name string, buffer []byte) (string, error) {
	file, err := openImageFile(root, name)
	if err != nil {
		return "", err
	}
	defer file.Close()
	var header [4]byte
	if _, err := io.ReadFull(file, header[:]); err != nil {
		return "", err
	}
	if string(header[:]) != "\x7fELF" {
		return "", nil
	}
	hash := sha256.New()
	_, _ = hash.Write(header[:])
	if len(buffer) == 0 {
		buffer = make([]byte, 128*1024)
	}
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := file.Read(buffer)
		_, _ = hash.Write(buffer[:n])
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func compareEvidence(a, b fileEvidence) int {
	if diff := strings.Compare(a.Path, b.Path); diff != 0 {
		return diff
	}
	if diff := strings.Compare(a.SHA256, b.SHA256); diff != 0 {
		return diff
	}
	return strings.Compare(a.SourcePath, b.SourcePath)
}

type debPackage struct {
	name          string
	version       string
	architecture  string
	sourceName    string
	sourceVersion string
}

func readPackages(reader io.Reader) ([]debPackage, error) {
	packages := []debPackage{}
	fields := make(map[string]string)
	flush := func() error {
		status := strings.Fields(fields["Status"])
		installed := len(status) == 3 && status[1] == "ok" && status[2] == "installed"
		if !installed {
			clear(fields)
			return nil
		}
		pkg := debPackage{
			name: fields["Package"], version: fields["Version"], architecture: fields["Architecture"],
		}
		valid := safeName(pkg.name) && safeName(pkg.architecture) && pkg.version != ""
		if !valid {
			return fmt.Errorf("dpkg status has invalid installed package identity %q", pkg.name)
		}
		pkg.sourceName, pkg.sourceVersion = pkg.name, pkg.version
		if source := fields["Source"]; source != "" {
			name, version, explicit := strings.Cut(source, " (")
			pkg.sourceName = name
			if explicit {
				if !strings.HasSuffix(version, ")") || len(version) < 2 {
					return fmt.Errorf("invalid dpkg source identity %q", source)
				}
				pkg.sourceVersion = strings.TrimSuffix(version, ")")
			}
			if !safeName(pkg.sourceName) {
				return fmt.Errorf("invalid dpkg source name %q", pkg.sourceName)
			}
		}
		packages = append(packages, pkg)
		clear(fields)
		return nil
	}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("invalid dpkg control line %q", line)
		}
		fields[key] = strings.TrimSpace(value)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read dpkg status: %w", err)
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return packages, nil
}

func readPackageFiles(root *rootfs.FS, pkg debPackage, tracer *stageTracer) ([]string, observedList, error) {
	base := "var/lib/dpkg/info/" + pkg.name
	primary := base + ":" + pkg.architecture + ".list"
	fallback := base + ".list"
	var deps []observedFile
	trace := func(p string, expectExists bool) {
		if tracer == nil {
			return
		}
		if obs, ok := tracer.tracePath(p, true); ok && obs.exists == expectExists {
			deps = append(deps, obs)
		} else {
			deps = nil
		}
	}
	usedFallback := false
	file, err := openImageFile(root, primary)
	if errors.Is(err, fs.ErrNotExist) {
		usedFallback = true
		file, err = openImageFile(root, fallback)
	}
	if errors.Is(err, fs.ErrNotExist) {
		trace(primary, false)
		if len(deps) > 0 {
			if obs, ok := tracer.tracePath(fallback, true); ok && !obs.exists {
				deps = append(deps, obs)
			} else {
				deps = nil
			}
		}
		return []string{}, observedList{files: []string{}, deps: deps}, nil
	}
	if err != nil {
		return nil, observedList{}, err
	}
	defer file.Close()
	files := []string{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		name := strings.TrimPrefix(scanner.Text(), "/")
		if name == "." || name == "" {
			continue
		}
		if !filepath.IsLocal(name) {
			return nil, observedList{}, fmt.Errorf("dpkg file list escapes image root: %q", scanner.Text())
		}
		files = append(files, name)
	}
	if err := scanner.Err(); err != nil {
		return nil, observedList{}, fmt.Errorf("read dpkg file list: %w", err)
	}
	if tracer != nil {
		trace(primary, !usedFallback)
		if usedFallback && len(deps) > 0 {
			if obs, ok := tracer.tracePath(fallback, true); ok && obs.exists {
				deps = append(deps, obs)
			} else {
				deps = nil
			}
		}
	}
	return files, observedList{files: files, deps: deps}, nil
}

type distribution struct {
	id      string
	version string
}

func readDistro(root *rootfs.FS) (distribution, error) {
	file, err := openImageFile(root, "etc/os-release")
	if err != nil {
		return distribution{}, fmt.Errorf("read package distribution: %w", err)
	}
	defer file.Close()
	values := make(map[string]string)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok || (key != "ID" && key != "VERSION_ID") {
			continue
		}
		if strings.HasPrefix(value, "\"") {
			value, err = strconv.Unquote(value)
			if err != nil {
				return distribution{}, fmt.Errorf("read os-release %s: %w", key, err)
			}
		}
		values[key] = strings.Trim(value, "'")
	}
	if err := scanner.Err(); err != nil {
		return distribution{}, err
	}
	if values["ID"] == "" || values["VERSION_ID"] == "" {
		return distribution{}, fmt.Errorf("dpkg stage has no os-release ID or VERSION_ID")
	}
	return distribution{id: values["ID"], version: values["VERSION_ID"]}, nil
}

func openImageFile(root *rootfs.FS, name string) (*os.File, error) {
	resolved, err := root.Resolve(name, true)
	if err != nil {
		return nil, err
	}
	return root.Root.Open(resolved)
}

func (pkg debPackage) purl(distro distribution) string {
	qualifiers := url.Values{
		"arch":     {pkg.architecture},
		"distro":   {distro.id + "-" + distro.version},
		"upstream": {pkg.sourceName + "@" + pkg.sourceVersion},
	}
	return "pkg:deb/" + url.PathEscape(distro.id) + "/" + url.PathEscape(pkg.name) +
		"@" + url.QueryEscape(pkg.version) + "?" + qualifiers.Encode()
}

func safeName(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		letter := char >= 'a' && char <= 'z'
		digit := char >= '0' && char <= '9'
		punctuation := char == '+' || char == '-' || char == '.'
		if !letter && !digit && !punctuation {
			return false
		}
	}
	return value != "." && value != ".."
}
