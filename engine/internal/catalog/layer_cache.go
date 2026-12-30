//go:build linux

package catalog

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/Visorian/bomscan/engine/internal/bundle"
	"github.com/Visorian/bomscan/engine/internal/cachefs"
	"github.com/Visorian/bomscan/engine/internal/coverage"
	"github.com/Visorian/bomscan/engine/internal/oci"
	"github.com/Visorian/bomscan/engine/internal/rootfs"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	kgzip "github.com/klauspost/compress/gzip"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sys/unix"
)

// LayerCache persists gzip-compressed LayerSummary entries under
// <cacheRoot>/layer-catalogs/v1/<version>/<key>.json.gz so engine/parser
// updates automatically invalidate cached layer summaries.
type LayerCache struct {
	Root    string
	Version string
}

func (c LayerCache) entryPath(key string) string {
	verDir := "default"
	if c.Version != "" {
		if len(c.Version) > 16 {
			verDir = c.Version[:16]
		} else {
			verDir = c.Version
		}
	}
	return filepath.Join(c.Root, "layer-catalogs", "v1", verDir, key+".json.gz")
}

func (c LayerCache) Get(key string) (*LayerSummary, bool) {
	if c.Root == "" || key == "" {
		return nil, false
	}
	f, err := os.Open(c.entryPath(key))
	if err != nil {
		return nil, false
	}
	defer f.Close()
	gr, err := kgzip.NewReader(f)
	if err != nil {
		return nil, false
	}
	defer gr.Close()
	var sum LayerSummary
	if err := json.NewDecoder(gr).Decode(&sum); err != nil {
		return nil, false
	}
	if sum.SchemaVersion != LayerCacheSchemaVersion {
		return nil, false
	}
	if c.Version != "" && sum.EngineVersion != c.Version {
		return nil, false
	}
	return &sum, true
}

// Coalesce cold scans of shared layers across services and engine processes.
// Hits need no lock because Put publishes the complete summary atomically.
func (c LayerCache) loadOrScan(ctx context.Context, key string, scan func() (*LayerSummary, error)) (*LayerSummary, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.Root == "" || key == "" {
		return scan()
	}
	if cached, ok := c.Get(key); ok {
		return cached, nil
	}
	entry := c.entryPath(key)
	if err := os.MkdirAll(filepath.Dir(entry), 0700); err != nil {
		return scan() // The layer cache is optional.
	}
	unlock, err := cachefs.Lock(ctx, entry+".lock")
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return scan()
	}
	defer unlock()
	if cached, ok := c.Get(key); ok {
		return cached, nil
	}
	sum, err := scan()
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.Put(key, sum)
	return sum, nil
}

func (c LayerCache) Put(key string, sum *LayerSummary) {
	if c.Root == "" || key == "" || sum == nil {
		return
	}
	sum.SchemaVersion = LayerCacheSchemaVersion
	sum.EngineVersion = c.Version
	dest := c.entryPath(key)
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".layer-*")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	gw := kgzip.NewWriter(tmp)
	encErr := json.NewEncoder(gw).Encode(sum)
	gzCloseErr := gw.Close()
	fileCloseErr := tmp.Close()
	if encErr != nil || gzCloseErr != nil || fileCloseErr != nil {
		_ = os.Remove(tmpPath)
		return
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		_ = os.Remove(tmpPath)
	}
}

// ScanLayerDir scans a single immutable overlay layer directory (or a full
// mounted rootfs when trackOverlayMarkers is false) in parallel.
func ScanLayerDir(ctx context.Context, dir string, trackOverlayMarkers bool) (*LayerSummary, error) {
	type scanTask struct {
		fullPath string
		relPath  string
		kind     fileKind
		size     int64
		isExec   bool
	}

	var tasks []scanTask
	debFiles := make(dpkgFiles)
	var whiteouts []string
	var opaqueDirs []string
	var shadowPaths, directories []string
	var unsupported []UnsupportedMarker
	var xattrBuf [8]byte

	err := filepath.WalkDir(dir, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, fullPath)
		if err != nil || rel == "." {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		leadingPath := "/" + relSlash

		t := d.Type()
		if trackOverlayMarkers && t&os.ModeCharDevice != 0 {
			info, err := d.Info()
			if err == nil {
				if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Rdev == 0 {
					whiteouts = append(whiteouts, leadingPath)
					return nil
				}
			}
			shadowPaths = append(shadowPaths, leadingPath)
			return nil
		}
		if t.IsDir() {
			if trackOverlayMarkers {
				directories = append(directories, leadingPath)
				n, xerr := unix.Lgetxattr(fullPath, "user.overlay.opaque", xattrBuf[:])
				if xerr == nil && n == 1 && xattrBuf[0] == 'y' {
					opaqueDirs = append(opaqueDirs, leadingPath)
				}
			}
			return nil
		}
		// Every non-directory entry (regular file, symlink, etc.) in an upper
		// layer shadows both exact paths and any lower-layer directory subtree
		// rooted at that path.
		if trackOverlayMarkers {
			shadowPaths = append(shadowPaths, leadingPath)
		}
		if !t.IsRegular() {
			if t&os.ModeSymlink != 0 && strings.HasPrefix(leadingPath, docDir) {
				link, err := os.Readlink(fullPath)
				if err != nil {
					return err
				}
				debFiles.record(leadingPath, link)
			}
			return nil
		}
		debFiles.record(leadingPath, "")
		info, err := d.Info()
		if err != nil {
			return err
		}
		if marker, ok := detectUnsupportedMarker(relSlash, info.Mode()); ok {
			// Only fingerprint the small ssh2 candidate on disk. Keep its
			// unsupported marker until the final layer view is known.
			if info.Size() == 50688 && strings.HasSuffix(marker.Path, ssh2HelperPath) {
				if f, err := os.Open(fullPath); err == nil {
					h := sha256.New()
					n, err := io.Copy(h, io.LimitReader(f, info.Size()+1))
					f.Close()
					if err == nil && n == info.Size() {
						marker.SHA256 = hex.EncodeToString(h.Sum(nil))
					}
				}
			}
			unsupported = append(unsupported, marker)
			if marker.SHA256 == ssh2HelperSHA256 {
				return nil // Compose identifies it once the npm manifests are known.
			}
		}
		k := classifyPath(relSlash, info.Mode(), info.Size())
		if k != kindNone {
			tasks = append(tasks, scanTask{
				fullPath: fullPath,
				relPath:  leadingPath,
				kind:     k,
				size:     info.Size(),
				isExec:   info.Mode()&0o111 != 0,
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	summary := &LayerSummary{
		SchemaVersion: LayerCacheSchemaVersion,
		DpkgFiles:     debFiles,
		ShadowPaths:   shadowPaths,
		Directories:   directories,
		Whiteouts:     whiteouts,
		OpaqueDirs:    opaqueDirs,
		Unsupported:   unsupported,
	}
	if len(tasks) == 0 {
		return summary, nil
	}

	type taskResult struct {
		osInfo        *OSInfo
		osPath        string
		debianVersion string
		ownedFiles    *OwnedFileList
		findings      []Finding
	}
	results := make([]taskResult, len(tasks))

	runTask := func(idx int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		t := tasks[idx]
		f, err := os.Open(t.fullPath)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
				return nil
			}
			return err
		}
		defer f.Close()

		switch t.kind {
		case kindOSRelease:
			data, err := io.ReadAll(io.LimitReader(f, 256*1024))
			if err == nil {
				results[idx].osInfo = parseOSRelease(data)
				results[idx].osPath = t.relPath
			}
		case kindDebianVersion:
			data, err := io.ReadAll(io.LimitReader(f, 4*1024))
			if err == nil {
				results[idx].debianVersion = parseDebianVersion(data)
			}
		case kindDpkgFileList:
			data, err := io.ReadAll(io.LimitReader(f, 4<<20))
			if err == nil {
				if files := parseDpkgFileList(t.relPath, data); len(files) > 0 {
					results[idx].ownedFiles = &OwnedFileList{ListPath: t.relPath, Files: files}
				}
			}
		case kindAPKInstalled:
			data, err := io.ReadAll(io.LimitReader(f, maxMetadataFileBytes))
			if err == nil {
				findings, owned := parseAPKInstalled(t.relPath, data)
				results[idx].findings = findings
				if len(owned) > 0 {
					results[idx].ownedFiles = &OwnedFileList{ListPath: t.relPath, Files: owned}
				}
			}
		case kindDpkgStatus:
			data, err := io.ReadAll(io.LimitReader(f, maxMetadataFileBytes))
			if err == nil {
				results[idx].findings = parseDpkgStatus(t.relPath, data, false)
			}
		case kindDpkgStatusD:
			data, err := io.ReadAll(io.LimitReader(f, maxMetadataFileBytes))
			if err == nil {
				results[idx].findings = parseDpkgStatus(t.relPath, data, true)
			}
		case kindPackageJSON:
			data, err := io.ReadAll(io.LimitReader(f, 4<<20))
			if err == nil {
				results[idx].findings = parsePackageJSON(t.relPath, data)
			}
		case kindDotnetDeps:
			data, err := io.ReadAll(io.LimitReader(f, maxMetadataFileBytes))
			if err == nil {
				results[idx].findings = parseDotnetDepsJSON(t.relPath, data, "dotnet-deps-cataloger")
			}
		case kindEmbeddedSBOM:
			data, err := io.ReadAll(io.LimitReader(f, maxMetadataFileBytes))
			if err == nil {
				results[idx].findings = parseEmbeddedCycloneDX(t.relPath, data)
			}
		case kindPythonMetadata:
			data, err := io.ReadAll(io.LimitReader(f, 4<<20))
			if err == nil {
				results[idx].findings = parsePythonMetadata(t.relPath, data)
			}
		case kindJavaArchive:
			if t.size <= maxJavaArchiveBytes {
				results[idx].findings = parseJavaArchive(t.relPath, f, t.size)
			}
		case kindGemspec:
			data, err := io.ReadAll(io.LimitReader(f, 256*1024))
			if err == nil {
				results[idx].findings = parseGemspec(t.relPath, data)
			}
		case kindPHPComposer:
			data, err := io.ReadAll(io.LimitReader(f, maxMetadataFileBytes))
			if err == nil {
				results[idx].findings = parsePHPComposer(t.relPath, data)
			}
		case kindPotentialELF:
			var magic [4]byte
			if _, err := io.ReadFull(f, magic[:]); err != nil {
				return nil
			}
			if string(magic[:]) == "\x7fELF" {
				results[idx].findings = inspectELF(t.relPath, f, t.size, t.isExec)
			} else if string(magic[:2]) == "MZ" {
				found, err := inspectPE(t.relPath, io.MultiReader(bytes.NewReader(magic[:]), f), t.size)
				if err != nil {
					return err
				}
				results[idx].findings = found
			}
		}
		return nil
	}

	if len(tasks) <= 8 || runtime.NumCPU() <= 1 {
		for i := range tasks {
			if err := runTask(i); err != nil {
				return nil, err
			}
		}
	} else {
		workers := min(max(runtime.NumCPU(), 2), 8)
		g, gctx := errgroup.WithContext(ctx)
		ch := make(chan int, workers*4)
		for range workers {
			g.Go(func() error {
				for idx := range ch {
					if err := runTask(idx); err != nil {
						return err
					}
				}
				return nil
			})
		}
		g.Go(func() error {
			defer close(ch)
			for i := range tasks {
				select {
				case ch <- i:
				case <-gctx.Done():
					return gctx.Err()
				}
			}
			return nil
		})
		if err := g.Wait(); err != nil {
			return nil, err
		}
	}

	programs := make(map[string]bool)
	for _, res := range results {
		if res.osInfo != nil {
			// Prefer /etc/os-release over /usr/lib/os-release within the same layer.
			if summary.OSRelease == nil || res.osPath == "/etc/os-release" {
				summary.OSRelease = res.osInfo
			}
		}
		if res.debianVersion != "" {
			summary.DebianVersion = res.debianVersion
		}
		if res.ownedFiles != nil {
			summary.OwnedFiles = append(summary.OwnedFiles, *res.ownedFiles)
		}
		if len(res.findings) > 0 {
			if res.findings[0].FoundBy == peCataloger {
				programs[res.findings[0].Path] = true
			}
			summary.Findings = append(summary.Findings, res.findings...)
		}
	}
	summary.Unsupported = slices.DeleteFunc(summary.Unsupported, func(m UnsupportedMarker) bool {
		return m.Reason == peReason && programs[m.Path]
	})
	slices.Sort(summary.ShadowPaths)
	slices.Sort(summary.Whiteouts)
	slices.Sort(summary.OpaqueDirs)
	return summary, nil
}

// ScanOCILayer can replay a verified local blob if an ELF parser needs
// more than the retained pages. A streamed layer is always read just once.
func ScanOCILayer(ctx context.Context, layer v1.Layer) (*LayerSummary, error) {
	_, local := layer.(fileLayer)
	sum, err := scanOCILayer(ctx, layer, local)
	if err == errELFPageMiss {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return scanOCILayer(ctx, layer, false)
	}
	return sum, err
}

func scanOCILayer(ctx context.Context, layer v1.Layer, replayable bool) (*LayerSummary, error) {
	rc, err := rootfs.OpenLayerTar(layer)
	if err != nil {
		return nil, err
	}
	summary, err := scanLayerTar(ctx, rc, replayable)
	if closeErr := rc.Close(); closeErr != nil {
		return nil, errors.Join(err, fmt.Errorf("close layer stream: %w", closeErr))
	}
	return summary, err
}

// ScanOverlayLayers scans (or loads from <cacheRoot>/layer-catalogs/v1/<ver>/)
// each immutable overlay layer in layers (ordered top-to-bottom).
func ScanOverlayLayers(ctx context.Context, cacheRoot, cacheVersion string, layers []string, layerKeys []string) ([]*LayerSummary, error) {
	cache := LayerCache{Root: cacheRoot, Version: cacheVersion}
	summaries := make([]*LayerSummary, len(layers))

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(4)
	for i, dir := range layers {
		var key string
		if i < len(layerKeys) {
			key = layerKeys[i]
		}
		g.Go(func() error {
			sum, err := cache.loadOrScan(gctx, key, func() (*LayerSummary, error) {
				// Only the bottom layer is a complete base filesystem.
				return ScanLayerDir(gctx, dir, i < len(layers)-1)
			})
			summaries[i] = sum
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	return summaries, nil
}

// CatalogOverlayLayers catalogs an overlayfs layer stack (top-to-bottom),
// caching each immutable layer's summary under <cacheRoot>/layer-catalogs/v1/
// so unchanged base and intermediate layers are never re-scanned.
func CatalogOverlayLayers(ctx context.Context, cacheRoot string, layers []string, layerKeys []string, outputPath string, opts ComposeOptions) (coverage.Report, error) {
	summaries, err := ScanOverlayLayers(ctx, cacheRoot, opts.CacheVersion, layers, layerKeys)
	if err != nil {
		return coverage.Report{}, err
	}
	data, report, err := Compose(summaries, opts)
	if err != nil {
		return report, err
	}
	return report, os.WriteFile(outputPath, data, 0o644)
}

// CatalogOCIImage reads compressed layers without unpacking a root filesystem.
// It verifies uncached blobs through store.EnsureLayer when a store is supplied.
func CatalogOCIImage(ctx context.Context, cacheRoot string, store *oci.Store, img v1.Image, outputPath string, opts ComposeOptions) (coverage.Report, error) {
	summaries, err := scanImageLayers(ctx, cacheRoot, store, img, opts.CacheVersion)
	if err != nil {
		return coverage.Report{}, err
	}
	if opts.SourceType == "" {
		opts.SourceType = "container"
	}
	data, report, err := Compose(summaries, opts)
	if err != nil {
		return report, err
	}
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		return report, err
	}
	return report, os.WriteFile(outputPath, data, 0o644)
}

// ImageBundleDocument supplements a registry Syft scan. Auto fallback reuses
// the layer summaries already populated by the native pass.
func ImageBundleDocument(ctx context.Context, cacheRoot string, store *oci.Store, img v1.Image, cacheVersion string) ([]byte, error) {
	layers, err := scanImageLayers(ctx, cacheRoot, store, img, cacheVersion)
	if err != nil {
		return nil, err
	}
	files := make(bundleFiles)
	for layer, hidden := range visibleLayers(layers) {
		files.collect(layer, hidden)
	}
	return bundle.Document(files)
}

func scanImageLayers(ctx context.Context, cacheRoot string, store *oci.Store, img v1.Image, cacheVersion string) ([]*LayerSummary, error) {
	manifest, err := img.Manifest()
	if err != nil {
		return nil, err
	}
	layers, err := img.Layers()
	if err != nil {
		return nil, err
	}
	if len(manifest.Layers) != len(layers) {
		return nil, fmt.Errorf("image layer count mismatch: %d vs %d", len(manifest.Layers), len(layers))
	}
	cache := LayerCache{Root: cacheRoot, Version: cacheVersion}
	// OCI manifest.Layers is bottom-to-top; Compose expects top-to-bottom.
	n := len(layers)
	summaries := make([]*LayerSummary, n)

	// Start the largest downloads and decompressions first. Preserve manifest
	// order in summaries so scheduling cannot change overlay semantics.
	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int {
		return cmp.Compare(manifest.Layers[b].Size, manifest.Layers[a].Size)
	})
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(4)
	for _, idx := range order {
		topDownIdx := n - 1 - idx
		desc := manifest.Layers[idx]
		layer := layers[idx]
		key := "oci-" + desc.Digest.Algorithm + "-" + desc.Digest.Hex
		g.Go(func() error {
			sum, err := cache.loadOrScan(gctx, key, func() (*LayerSummary, error) {
				if store != nil {
					blobPath, err := store.EnsureLayer(gctx, desc, layer)
					if err != nil {
						return nil, fmt.Errorf("verify layer %s: %w", desc.Digest, err)
					}
					layer = fileLayer{Layer: layer, path: blobPath}
				}
				return ScanOCILayer(gctx, layer)
			})
			if err != nil {
				return fmt.Errorf("catalog layer %s: %w", desc.Digest, err)
			}
			summaries[topDownIdx] = sum
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	return summaries, nil
}

type fileLayer struct {
	v1.Layer
	path string
}

func (f fileLayer) Compressed() (io.ReadCloser, error) { return os.Open(f.path) }
