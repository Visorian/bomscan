package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Visorian/bomscan/engine/internal/build"
	"github.com/Visorian/bomscan/engine/internal/bundle"
	"github.com/Visorian/bomscan/engine/internal/cachefs"
	"github.com/Visorian/bomscan/engine/internal/catalog"
	"github.com/Visorian/bomscan/engine/internal/coverage"
	"github.com/Visorian/bomscan/engine/internal/kernel"
	"github.com/Visorian/bomscan/engine/internal/rootfs"
	"golang.org/x/sync/errgroup"
)

// binaryHashReads counts cold binary hash computations (for tests verifying warm cache hits).
var binaryHashReads atomic.Int64

type toolFileIdentity struct {
	Dev      uint64 `json:"dev"`
	Ino      uint64 `json:"ino"`
	Size     int64  `json:"size"`
	MtimSec  int64  `json:"mtimSec"`
	MtimNsec int64  `json:"mtimNsec"`
	CtimSec  int64  `json:"ctimSec"`
	CtimNsec int64  `json:"ctimNsec"`
}

type cachedToolHash struct {
	Identity toolFileIdentity `json:"identity"`
	SHA256   string           `json:"sha256"`
}

type catalogMode string

const (
	catalogModeAuto   catalogMode = "auto"
	catalogModeNative catalogMode = "native"
	catalogModeSyft   catalogMode = "syft"
	// catalogModePartial is auto that returns the native inventory with its gaps
	// where auto fails.
	catalogModePartial catalogMode = "partial"
)

const allowPartialUsage = "with --cataloger auto, return the native inventory with its gaps if Syft cannot complete it"

func parseCatalogerMode(value string, allowPartial bool) (catalogMode, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "auto":
		if allowPartial {
			return catalogModePartial, nil
		}
		return catalogModeAuto, nil
	case "native":
		return catalogModeNative, nil
	case "syft":
		return catalogModeSyft, nil
	default:
		return "", &usageError{fmt.Sprintf("--cataloger must be \"auto\", \"native\", or \"syft\"; got %q", value)}
	}
}

func (m catalogMode) usesNative() bool { return m != catalogModeSyft }

func extraDocsDigest(docs [][]byte) string {
	if len(docs) == 0 {
		return ""
	}
	h := sha256.New()
	for _, d := range docs {
		fmt.Fprintf(h, "%d:", len(d))
		_, _ = h.Write(d)
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func catalogKey(ctx context.Context, cacheRoot, syft, sourceName string) (string, error) {
	return toolScopedCatalogKey(ctx, cacheRoot, syft, "bomscan-catalog-v1", sourceName, "image")
}

func fetchCatalogKey(ctx context.Context, cacheRoot, syft, sourceName string) (string, error) {
	return toolScopedCatalogKey(ctx, cacheRoot, syft, "bomscan-fetch-catalog-v2", sourceName, "squashed")
}

func nativeCatalogKey(ctx context.Context, cacheRoot, sourceName, extraSHA string, mode catalogMode, syft string) (string, error) {
	modeTag := "image"
	if mode != catalogModeNative {
		modeTag = "image-auto"
		// A scan without Syft can catalog the verified ssh2 helper
		// natively. Never reuse that result in place of Syft metadata.
		if syft == "" {
			modeTag = "image-auto-no-syft"
		}
	}
	return nativeScopedCatalogKey(ctx, cacheRoot, catalog.NativeCatalogSchemaVersion, sourceName, modeTag, extraSHA)
}

func nativeFetchCatalogKey(ctx context.Context, cacheRoot, sourceName string, failClosed bool) (string, error) {
	modeTag := "squashed"
	if failClosed {
		modeTag = "squashed-auto"
	}
	return nativeScopedCatalogKey(ctx, cacheRoot, catalog.NativeCatalogSchemaVersion+"-fetch", sourceName, modeTag, "")
}

func nativeScopedCatalogKey(ctx context.Context, cacheRoot, schema, sourceName, mode, extraSHA string) (string, error) {
	h := sha256.New()
	fmt.Fprintln(h, schema, sourceName, mode, "cyclonedx-json", extraSHA)
	var copyBuf []byte
	sum, err := cachedBinarySHA256(ctx, cacheRoot, "/proc/self/exe", &copyBuf)
	if err != nil {
		return "", err
	}
	fmt.Fprintf(h, "%s\n", sum)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func toolScopedCatalogKey(ctx context.Context, cacheRoot, syft, schema, sourceName, mode string) (string, error) {
	h := sha256.New()
	fmt.Fprintln(h, schema, sourceName, mode, catalogers, "{}", "cyclonedx-json")
	var copyBuf []byte
	for _, name := range []string{"/proc/self/exe", syft} {
		sum, err := cachedBinarySHA256(ctx, cacheRoot, name, &copyBuf)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(h, "%s\n", sum)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func statIdentity(info os.FileInfo) (toolFileIdentity, bool) {
	if !info.Mode().IsRegular() {
		return toolFileIdentity{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return toolFileIdentity{}, false
	}
	return toolFileIdentity{
		Dev:      uint64(st.Dev),
		Ino:      st.Ino,
		Size:     st.Size,
		MtimSec:  st.Mtim.Sec,
		MtimNsec: st.Mtim.Nsec,
		CtimSec:  st.Ctim.Sec,
		CtimNsec: st.Ctim.Nsec,
	}, true
}

func validSHA256Hex(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func cachedBinarySHA256(ctx context.Context, cacheRoot, name string, copyBuf *[]byte) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	f, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()

	beforeInfo, err := f.Stat()
	if err != nil {
		return "", err
	}
	beforeID, cacheable := statIdentity(beforeInfo)
	var entryPath string
	if cacheable && cacheRoot != "" {
		entryPath = filepath.Join(cacheRoot, "tool-hashes", fmt.Sprintf("%x-%x.json", beforeID.Dev, beforeID.Ino))
		if raw, err := os.ReadFile(entryPath); err == nil {
			var cached cachedToolHash
			if json.Unmarshal(raw, &cached) == nil && cached.Identity == beforeID && validSHA256Hex(cached.SHA256) {
				return cached.SHA256, nil
			}
		}
	}

	if len(*copyBuf) == 0 {
		*copyBuf = make([]byte, 32*1024)
	}
	binaryHashReads.Add(1)
	binaryHash := sha256.New()
	if _, err := io.CopyBuffer(binaryHash, &catalogReader{ctx: ctx, reader: f}, *copyBuf); err != nil {
		return "", err
	}
	sum := hex.EncodeToString(binaryHash.Sum(nil))

	if entryPath != "" {
		if afterInfo, err := f.Stat(); err == nil {
			if afterID, ok := statIdentity(afterInfo); ok && afterID == beforeID {
				writeCachedToolHash(entryPath, cachedToolHash{Identity: beforeID, SHA256: sum})
			}
		}
	}
	return sum, nil
}

func writeCachedToolHash(entryPath string, entry cachedToolHash) {
	if err := os.MkdirAll(filepath.Dir(entryPath), 0700); err != nil {
		return
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	_ = cachefs.WriteFile(entryPath, append(data, '\n'), 0600)
}

const stackDigestRecordSchema = "bomscan.stack-digest/v1"

type cachedStackDigest struct {
	SchemaVersion    string `json:"schemaVersion"`
	StackKey         string `json:"stackKey"`
	FilesystemDigest string `json:"filesystemDigest"`
	ExtraDocsSHA256  string `json:"extraDocsSha256,omitempty"`
	Cataloger        string `json:"cataloger,omitempty"`
}

func engineBinarySHA256(ctx context.Context, cacheRoot string) (string, error) {
	var copyBuf []byte
	sum, err := cachedBinarySHA256(ctx, cacheRoot, "/proc/self/exe", &copyBuf)
	if err != nil {
		return "", fmt.Errorf("hash engine binary: %w", err)
	}
	return sum, nil
}

func validFilesystemDigest(value string) bool {
	return strings.HasPrefix(value, "sha256:") && validSHA256Hex(value[len("sha256:"):])
}

func stackDigestPath(cacheRoot, stackKey string) string {
	return filepath.Join(cacheRoot, "digests", stackKey+".json")
}

func readStackDigest(cacheRoot, stackKey string) (cachedStackDigest, bool) {
	if cacheRoot == "" || !validSHA256Hex(stackKey) {
		return cachedStackDigest{}, false
	}
	path := stackDigestPath(cacheRoot, stackKey)
	raw, err := os.ReadFile(path)
	if err != nil {
		return cachedStackDigest{}, false
	}
	var entry cachedStackDigest
	if json.Unmarshal(raw, &entry) != nil ||
		entry.SchemaVersion != stackDigestRecordSchema ||
		entry.StackKey != stackKey ||
		!validFilesystemDigest(entry.FilesystemDigest) {
		_ = os.Remove(path)
		return cachedStackDigest{}, false
	}
	return entry, true
}

func writeStackDigest(cacheRoot, stackKey, digest, extraSHA, usedCataloger string) {
	if cacheRoot == "" || !validSHA256Hex(stackKey) || !validFilesystemDigest(digest) {
		return
	}
	path := stackDigestPath(cacheRoot, stackKey)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return
	}
	data, err := json.Marshal(cachedStackDigest{
		SchemaVersion:    stackDigestRecordSchema,
		StackKey:         stackKey,
		FilesystemDigest: digest,
		ExtraDocsSHA256:  extraSHA,
		Cataloger:        usedCataloger,
	})
	if err != nil {
		return
	}
	_ = cachefs.WriteFile(path, append(data, '\n'), 0600)
}

// readVerifiedCatalog can probe without locking. Published directories are
// immutable and an incomplete or corrupt read is always a miss.
func readVerifiedCatalog(directory string) ([]byte, coverage.Report) {
	var report coverage.Report
	data, err := os.ReadFile(filepath.Join(directory, "sbom.cdx.json"))
	if err != nil {
		return nil, report
	}
	encoded, err := os.ReadFile(filepath.Join(directory, "coverage.json"))
	if err != nil || json.Unmarshal(encoded, &report) != nil || report.Check() != nil {
		return nil, report
	}
	checksum, err := os.ReadFile(filepath.Join(directory, "sha256"))
	if err != nil || strings.TrimSpace(string(checksum)) != catalogChecksum(data, encoded) || validateSBOM(data) != nil {
		return nil, report
	}
	return data, report
}

func catalogChecksum(sbom, report []byte) string {
	h := sha256.New()
	_, _ = h.Write(sbom)
	_, _ = h.Write(report)
	return hex.EncodeToString(h.Sum(nil))
}

// tryWarmDigestReuse attempts to satisfy a warm build (zero reachable snapshot
// misses, --verify unset) by looking up the committed snapshot stack's recorded
// filesystem digest and verifying the corresponding cached SBOM checksum.
func tryWarmDigestReuse(
	ctx context.Context,
	cacheRoot, syft, sbom, stackKey string,
	mode catalogMode,
	stderr io.Writer,
	recordPhase func(string, float64),
) (digest string, report coverage.Report, hit bool, err error) {
	entry, ok := readStackDigest(cacheRoot, stackKey)
	if !ok {
		return "", report, false, nil
	}
	used := entry.Cataloger
	if used == "" {
		// Backward-compatibility with records written before Cataloger field existed.
		if mode == catalogModeSyft {
			used = "syft"
		} else {
			return "", report, false, nil
		}
	}
	switch mode {
	case catalogModeSyft:
		ok = used == "syft"
	case catalogModeNative:
		ok = used == "native"
	case catalogModeAuto:
		// Auto mode must never reuse a --cataloger=native SBOM, which can have gaps.
		ok = used == "auto" || used == "syft"
	case catalogModePartial:
		// With Syft at hand, a scan can still complete the inventory.
		ok = used == "auto" || used == "syft" || used == "native" && syft == ""
	}
	if !ok {
		return "", report, false, nil
	}
	catStart := time.Now()
	sourceName := "filesystem@" + entry.FilesystemDigest
	var key string
	switch used {
	case "auto":
		key, err = nativeCatalogKey(ctx, cacheRoot, sourceName, entry.ExtraDocsSHA256, catalogModeAuto, syft)
	case "native":
		key, err = nativeCatalogKey(ctx, cacheRoot, sourceName, entry.ExtraDocsSHA256, catalogModeNative, syft)
	case "syft":
		if syft == "" {
			return "", report, false, nil
		}
		key, err = catalogKey(ctx, cacheRoot, syft, sourceName)
	}
	if err != nil {
		return "", report, false, err
	}
	data, report := readVerifiedCatalog(filepath.Join(cacheRoot, "sboms", key))
	if err := ctx.Err(); err != nil {
		return "", report, false, err
	}
	if data == nil {
		return "", report, false, nil
	}
	if err := os.WriteFile(sbom, data, 0644); err != nil {
		return "", report, false, err
	}
	fmt.Fprintln(stderr, "cached production SBOM")
	if recordPhase != nil {
		recordPhase("catalog", time.Since(catStart).Seconds())
	}
	return entry.FilesystemDigest, report, true, nil
}

// cachedCatalog keeps the report of a scan beside its SBOM, so a hit has the
// same gaps as the scan had.
func cachedCatalog(ctx context.Context, root, key, output string, produce func() (coverage.Report, error)) (cached bool, report coverage.Report, err error) {
	if err := os.MkdirAll(root, 0700); err != nil {
		return false, report, err
	}
	unlock, err := cachefs.Lock(ctx, filepath.Join(root, key+".lock"))
	if err != nil {
		return false, report, err
	}
	defer unlock()
	directory := filepath.Join(root, key)
	if data, report := readVerifiedCatalog(directory); data != nil {
		if err := ctx.Err(); err != nil {
			return false, report, err
		}
		return true, report, os.WriteFile(output, data, 0644)
	}
	if err := os.RemoveAll(directory); err != nil {
		return false, report, err
	}
	report, err = produce()
	if err != nil {
		return false, report, err
	}
	data, err := os.ReadFile(output)
	if err != nil {
		return false, report, err
	}
	if err := validateSBOM(data); err != nil {
		return false, report, err
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		return false, report, err
	}
	temporary, err := os.MkdirTemp(root, ".catalog-")
	if err != nil {
		return false, report, err
	}
	defer os.RemoveAll(temporary)
	if err := os.WriteFile(filepath.Join(temporary, "sbom.cdx.json"), data, 0644); err != nil {
		return false, report, err
	}
	if err := os.WriteFile(filepath.Join(temporary, "coverage.json"), encoded, 0600); err != nil {
		return false, report, err
	}
	if err := os.WriteFile(filepath.Join(temporary, "sha256"), []byte(catalogChecksum(data, encoded)+"\n"), 0600); err != nil {
		return false, report, err
	}
	if err := ctx.Err(); err != nil {
		return false, report, err
	}
	return false, report, os.Rename(temporary, directory)
}

// syftCoverage is the report of a successful Syft scan. Syft names no gaps.
var syftCoverage = coverage.Report{Complete: true}

type catalogReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r *catalogReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func runSyft(ctx context.Context, syft, staging, source, sourceName, sbom string, imageSource bool, stderr io.Writer) error {
	configFile, err := os.CreateTemp(staging, "syft-*.yaml")
	if err != nil {
		return err
	}
	configPath := configFile.Name()
	_, writeErr := configFile.WriteString("{}\n")
	closeErr := configFile.Close()
	defer os.Remove(configPath)
	if err := errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	arguments := []string{
		"scan", source,
		"--config", configPath,
		"--select-catalogers", catalogers,
		"--source-name", sourceName,
		"--output", "cyclonedx-json=" + sbom,
		"--quiet",
	}
	if imageSource {
		arguments = append(arguments, "--scope", "squashed")
	} else {
		arguments = append(arguments, "--override-default-catalogers", "image")
	}
	command := exec.CommandContext(ctx, syft, arguments...)
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Cancel = func() error {
		if command.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	for _, variable := range os.Environ() {
		if !strings.HasPrefix(variable, "SYFT_") {
			command.Env = append(command.Env, variable)
		}
	}
	command.Env = append(command.Env, "SYFT_CHECK_FOR_APP_UPDATE=false")
	command.Stdout, command.Stderr = stderr, stderr
	if err := kernel.Start(command); err != nil {
		return fmt.Errorf("catalog production filesystem: %w", err)
	}
	if err := command.Wait(); err != nil {
		return fmt.Errorf("catalog production filesystem: %w", err)
	}
	return nil
}

func setSourceName(data []byte, sourceName string) ([]byte, error) {
	var document map[string]json.RawMessage
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("read generated SBOM: %w", err)
	}
	rawMeta, ok := document["metadata"]
	if !ok {
		return nil, fmt.Errorf("generated SBOM missing metadata")
	}
	var metadata map[string]json.RawMessage
	if err := json.Unmarshal(rawMeta, &metadata); err != nil {
		return nil, fmt.Errorf("read SBOM metadata: %w", err)
	}
	rawComp, ok := metadata["component"]
	if !ok {
		return nil, fmt.Errorf("generated SBOM missing metadata.component")
	}
	var component map[string]json.RawMessage
	if err := json.Unmarshal(rawComp, &component); err != nil {
		return nil, fmt.Errorf("read SBOM source component: %w", err)
	}
	encodedName, err := json.Marshal(sourceName)
	if err != nil {
		return nil, err
	}
	component["name"] = encodedName
	if metadata["component"], err = json.Marshal(component); err != nil {
		return nil, err
	}
	if document["metadata"], err = json.Marshal(metadata); err != nil {
		return nil, err
	}
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

// fingerprintAndCatalog computes the canonical filesystem digest for a frozen
// read-only root and obtains its verified CycloneDX SBOM. When allowSpeculate
// is true (a snapshot step missed during the build), Syft runs concurrently
// with fingerprinting and is cancelled and joined if the authoritative
// digest-keyed cache entry already exists or any step fails.
func fingerprintAndCatalog(
	ctx context.Context,
	root, cacheRoot, syft, staging, sbom string,
	allowSpeculate bool,
	stderr io.Writer,
	recordPhase func(string, float64),
) (digest string, cached bool, err error) {
	if !allowSpeculate {
		fpStart := time.Now()
		hash, err := rootfs.Digest(ctx, root)
		if err != nil {
			return "", false, err
		}
		if recordPhase != nil {
			recordPhase("fingerprint", time.Since(fpStart).Seconds())
		}
		digest = hash.String()
		sourceName := "filesystem@" + digest
		catStart := time.Now()
		key, err := catalogKey(ctx, cacheRoot, syft, sourceName)
		if err != nil {
			return "", false, err
		}
		cached, _, err = cachedCatalog(ctx, filepath.Join(cacheRoot, "sboms"), key, sbom, func() (coverage.Report, error) {
			if err := runSyft(ctx, syft, staging, "dir:"+root, sourceName, sbom, false, stderr); err != nil {
				return syftCoverage, err
			}
			return syftCoverage, bundle.Merge(ctx, root, sbom)
		})
		if err != nil {
			return "", false, err
		}
		if cached {
			fmt.Fprintln(stderr, "cached production SBOM")
		}
		if recordPhase != nil {
			recordPhase("catalog", time.Since(catStart).Seconds())
		}
		return digest, cached, nil
	}

	specCtx, cancelSpec := context.WithCancel(ctx)
	specFile, err := os.CreateTemp(staging, ".speculative-sbom-*.cdx.json")
	if err != nil {
		cancelSpec()
		return "", false, err
	}
	specOut := specFile.Name()
	if err := specFile.Close(); err != nil {
		cancelSpec()
		_ = os.Remove(specOut)
		return "", false, err
	}
	var specStderr bytes.Buffer
	specDone := make(chan error, 1)
	go func() {
		specDone <- runSyft(specCtx, syft, staging, "dir:"+root, "filesystem@pending", specOut, false, &specStderr)
	}()

	specJoined := false
	var specErr error
	joinSpec := func() error {
		if !specJoined {
			specErr = <-specDone
			specJoined = true
		}
		return specErr
	}
	defer func() {
		cancelSpec()
		_ = joinSpec()
		_ = os.Remove(specOut)
	}()

	fpStart := time.Now()
	hash, err := rootfs.Digest(ctx, root)
	if err != nil {
		return "", false, err
	}
	if recordPhase != nil {
		recordPhase("fingerprint", time.Since(fpStart).Seconds())
	}
	digest = hash.String()
	sourceName := "filesystem@" + digest

	catStart := time.Now()
	key, err := catalogKey(ctx, cacheRoot, syft, sourceName)
	if err != nil {
		return "", false, err
	}
	cached, _, err = cachedCatalog(ctx, filepath.Join(cacheRoot, "sboms"), key, sbom, func() (coverage.Report, error) {
		if err := joinSpec(); err != nil {
			if specStderr.Len() > 0 {
				_, _ = stderr.Write(specStderr.Bytes())
			}
			return syftCoverage, err
		}
		if specStderr.Len() > 0 {
			_, _ = stderr.Write(specStderr.Bytes())
		}
		if err := ctx.Err(); err != nil {
			return syftCoverage, err
		}
		raw, err := os.ReadFile(specOut)
		if err != nil {
			return syftCoverage, err
		}
		finalized, err := setSourceName(raw, sourceName)
		if err != nil {
			return syftCoverage, err
		}
		if err := os.WriteFile(sbom, finalized, 0644); err != nil {
			return syftCoverage, err
		}
		return syftCoverage, bundle.Merge(ctx, root, sbom)
	})
	if err != nil {
		return "", false, err
	}
	// Cancel and join any still-running speculative scan before returning so the
	// caller can immediately unmount the frozen root.
	cancelSpec()
	_ = joinSpec()
	if cached {
		fmt.Fprintln(stderr, "cached production SBOM")
	}
	if recordPhase != nil {
		recordPhase("catalog", time.Since(catStart).Seconds())
	}
	return digest, cached, nil
}

// catalogResult is a build's fingerprint and the origin of its SBOM.
type catalogResult struct {
	digest    string
	cached    bool
	cataloger string // As recorded in a stack digest.
	extraSHA  string
	coverage  coverage.Report
}

func catalogBuild(
	ctx context.Context,
	prepared *build.Prepared,
	cacheRoot, engineSHA, syft, staging, sbom string,
	mode catalogMode,
	stderr io.Writer,
) (catalogResult, error) {
	if mode.usesNative() {
		return fingerprintAndCatalogNative(ctx, prepared, cacheRoot, engineSHA, syft, staging, sbom, mode, stderr)
	}
	return syftResult(fingerprintAndCatalog(ctx, prepared.Root, cacheRoot, syft, staging, sbom, prepared.SnapshotMissed, stderr, prepared.RecordPhase))
}

func syftResult(digest string, cached bool, err error) (catalogResult, error) {
	return catalogResult{digest: digest, cached: cached, cataloger: "syft", coverage: syftCoverage}, err
}

// fingerprintAndCatalogNative computes the canonical filesystem digest while
// concurrently scanning uncached immutable overlay layers using Bomscan's
// native in-process layer-native cataloger. In auto mode, if surviving layers
// contain ecosystems unsupported by the native cataloger (RPM, ALPM, Portage,
// Java archives, or unowned Python/Java runtimes), it fails closed by falling
// back to Syft (or returning an explicit error when Syft is unavailable).
// Partial mode returns the native inventory with its gaps instead of failing.
func fingerprintAndCatalogNative(
	ctx context.Context,
	prepared *build.Prepared,
	cacheRoot, engineSHA, syft, staging, sbom string,
	mode catalogMode,
	stderr io.Writer,
) (catalogResult, error) {
	fallbackToSyft := func(syftBin string) (result catalogResult, err error) {
		scanRoot, cleanup, err := prepared.MaterializeForSyft()
		if err != nil {
			return result, err
		}
		defer func() { err = errors.Join(err, cleanup()) }()
		return syftResult(fingerprintAndCatalog(ctx, scanRoot, cacheRoot, syftBin, staging, sbom, prepared.SnapshotMissed, stderr, prepared.RecordPhase))
	}

	// Only start a speculative layer scan on a snapshot miss. A cached SBOM
	// can still satisfy the request, in which case discard any scan error.
	var scan errgroup.Group
	var summaries []*catalog.LayerSummary
	if prepared.SnapshotMissed {
		scanCtx, cancelScan := context.WithCancel(ctx)
		scan.Go(func() error {
			var scanErr error
			summaries, scanErr = catalog.ScanOverlayLayers(scanCtx, cacheRoot, engineSHA, prepared.Layers, prepared.LayerKeys)
			return scanErr
		})
		defer func() {
			cancelScan()
			_ = scan.Wait()
		}()
	}

	// Both readers use the frozen final mount. Join before computing the
	// cache key or making the evidence available to the Syft fallback.
	readers, readCtx := errgroup.WithContext(ctx)
	var bundleDoc []byte
	var digest string
	readers.Go(func() error {
		started := time.Now()
		doc, err := bundle.CollectDocument(readCtx, prepared.Root)
		if err != nil {
			return fmt.Errorf("record bundled JavaScript packages: %w", err)
		}
		bundleDoc = doc
		prepared.RecordPhase("bundle", time.Since(started).Seconds())
		return nil
	})
	readers.Go(func() error {
		started := time.Now()
		hash, err := rootfs.Digest(readCtx, prepared.Root)
		if err != nil {
			return err
		}
		digest = hash.String()
		prepared.RecordPhase("fingerprint", time.Since(started).Seconds())
		return nil
	})
	if err := readers.Wait(); err != nil {
		return catalogResult{}, err
	}
	if len(bundleDoc) > 0 {
		prepared.ExtraDocuments = append(prepared.ExtraDocuments, bundleDoc)
	}
	extraSHA := extraDocsDigest(prepared.ExtraDocuments)
	sourceName := "filesystem@" + digest

	native := func(mode catalogMode) (catalogResult, error) {
		catStart := time.Now()
		result := catalogResult{digest: digest, cataloger: "native", extraSHA: extraSHA}
		failOnUnsupported := mode != catalogModeNative
		if failOnUnsupported {
			result.cataloger = "auto"
		}
		key, err := nativeCatalogKey(ctx, cacheRoot, sourceName, extraSHA, mode, syft)
		if err != nil {
			return result, err
		}
		result.cached, result.coverage, err = cachedCatalog(ctx, filepath.Join(cacheRoot, "sboms"), key, sbom, func() (coverage.Report, error) {
			opts := catalog.ComposeOptions{
				SourceName:        sourceName,
				SourceType:        "file",
				ToolVersion:       version,
				CacheVersion:      engineSHA,
				FailOnUnsupported: failOnUnsupported,
				AllowSSH2Helper:   failOnUnsupported && syft == "",
				ExtraDocuments:    prepared.ExtraDocuments,
			}
			if !prepared.SnapshotMissed {
				return catalog.CatalogOverlayLayers(ctx, cacheRoot, prepared.Layers, prepared.LayerKeys, sbom, opts)
			}
			if err := scan.Wait(); err != nil {
				return coverage.Report{}, err
			}
			data, report, err := catalog.Compose(summaries, opts)
			if err != nil {
				return report, err
			}
			return report, os.WriteFile(sbom, data, 0o644)
		})
		if err != nil {
			return result, err
		}
		if result.cached {
			fmt.Fprintln(stderr, "cached production SBOM")
		}
		prepared.RecordPhase("catalog", time.Since(catStart).Seconds())
		return result, nil
	}

	result, err := native(mode)
	var unsupported *catalog.UnsupportedEcosystemError
	if !errors.As(err, &unsupported) {
		return result, err
	}
	if syftBin, lookErr := exec.LookPath(syft); syft != "" && lookErr == nil {
		fmt.Fprintf(stderr, "native cataloger falling back to syft: %v\n", err)
		result, err = fallbackToSyft(syftBin)
	}
	if err == nil || mode != catalogModePartial || ctx.Err() != nil {
		return result, err
	}
	fmt.Fprintf(stderr, "returning a partial inventory: %v\n", err)
	return native(catalogModeNative)
}
