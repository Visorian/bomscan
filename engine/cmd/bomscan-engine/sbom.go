package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Visorian/bomscan/engine/internal/bundle"
	"github.com/Visorian/bomscan/engine/internal/cachefs"
	"github.com/Visorian/bomscan/engine/internal/catalog"
	"github.com/Visorian/bomscan/engine/internal/coverage"
	"github.com/Visorian/bomscan/engine/internal/errcode"
	"github.com/Visorian/bomscan/engine/internal/oci"
	"github.com/Visorian/bomscan/engine/internal/sboms"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"golang.org/x/sync/errgroup"
)

type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }
func (l *stringList) Set(value string) error {
	if strings.TrimSpace(value) == "" {
		return errors.New("value must not be empty")
	}
	*l = append(*l, value)
	return nil
}

type sbomManifest struct {
	Platform    string             `json:"platform,omitempty"`
	PublicKeys  []string           `json:"publicKeys,omitempty"`
	SBOMRepo    string             `json:"sbomRepo,omitempty"`
	ScanMissing *bool              `json:"scanMissing,omitempty"`
	Items       []sbomManifestItem `json:"items"`
}

type sbomManifestItem struct {
	Service string `json:"service,omitempty"`
	Image   string `json:"image,omitempty"`
	SBOMRef string `json:"sbomRef,omitempty"`
}

type sbomReceipt struct {
	SchemaVersion string            `json:"schemaVersion"`
	Platform      v1.Platform       `json:"platform"`
	Verified      bool              `json:"verified"`
	Items         []sbomReceiptItem `json:"items"`
	Output        struct {
		File   string `json:"file"`
		SHA256 string `json:"sha256"`
	} `json:"output"`
}

type sbomReceiptItem struct {
	Service        string `json:"service"`
	Kind           string `json:"kind"`
	Reference      string `json:"reference"`
	Digest         string `json:"digest"`
	SubjectDigest  string `json:"subjectDigest,omitempty"`
	BundleDigest   string `json:"bundleDigest,omitempty"`
	ArtifactDigest string `json:"artifactDigest,omitempty"`
	Source         string `json:"source"`
	Cached         bool   `json:"cached"`
	// The same values as in the bundle.
	Generator    *sboms.Generator    `json:"generator,omitempty"`
	Platform     *sboms.Platform     `json:"platform,omitempty"`
	Verification *sboms.Verification `json:"verification,omitempty"`
	Coverage     *coverage.Report    `json:"coverage,omitempty"`
}

var serviceTokenSanitizer = regexp.MustCompile(`[^a-z0-9._-]+`)

func deriveServiceName(reference string) string {
	ref, err := name.ParseReference(reference)
	raw := reference
	if err == nil {
		raw = ref.Context().RepositoryStr()
	}
	base := strings.ToLower(path.Base(raw))
	clean := serviceTokenSanitizer.ReplaceAllString(base, "-")
	clean = strings.Trim(clean, "._-")
	if clean == "" {
		return "image"
	}
	return clean
}

func splitServiceRef(raw string) (string, string) {
	if idx := strings.IndexByte(raw, '='); idx > 0 {
		candidate := raw[:idx]
		// Only treat prefix before '=' as an explicit service name when it contains no '/' or ':'.
		if !strings.ContainsAny(candidate, "/:@") {
			return candidate, raw[idx+1:]
		}
	}
	return "", raw
}

func runSBOM(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	return runSBOMWithStdin(ctx, args, os.Stdin, stdout, stderr)
}

func runSBOMWithStdin(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("sbom", flag.ContinueOnError)
	flags.SetOutput(stderr)
	baseCache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	var output, cache, platform, syft, catalogerMode, manifestPath, sbomRepo string
	var scanMissing, allowPartial bool
	var images, sbomRefs, publicKeyPaths stringList

	flags.StringVar(&output, "output", "", "new artifact output directory")
	flags.StringVar(&cache, "cache", filepath.Join(baseCache, "bomscan"), "persistent OCI SBOM cache")
	flags.StringVar(&platform, "platform", "linux/amd64", "image platform")
	flags.StringVar(&syft, "syft", "syft", "Syft executable (used when --cataloger=syft or auto fallback triggers)")
	flags.StringVar(&catalogerMode, "cataloger", "auto", "cataloger backend for --scan-missing: auto (default), native, or syft")
	flags.BoolVar(&allowPartial, "allow-partial", false, allowPartialUsage)
	flags.StringVar(&manifestPath, "manifest", "", "JSON manifest file or '-' for stdin")
	flags.StringVar(&sbomRepo, "sbom-repo", "", "digest-tagged OCI SBOM repository fallback (<repo>:sha256-<hex>)")
	flags.BoolVar(&scanMissing, "scan-missing", false, "catalog images when no OCI SBOM exists and no public keys are set")
	flags.Var(&images, "image", "OCI image reference ([service=]REF); repeatable")
	flags.Var(&sbomRefs, "sbom-ref", "direct OCI SBOM or bundle reference ([service=]REF); repeatable")
	flags.Var(&publicKeyPaths, "public-key", "PEM public key file for Sigstore DSSE verification; repeatable")

	if err := flags.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return &usageError{err.Error()}
	}
	mode, err := parseCatalogerMode(catalogerMode, allowPartial)
	if err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return &usageError{"sbom accepts no positional arguments"}
	}
	if output == "" {
		return &usageError{"--output is required"}
	}

	var items []sbomManifestItem
	if manifestPath != "" {
		var raw []byte
		if manifestPath == "-" {
			raw, err = io.ReadAll(io.LimitReader(stdin, oci.MaxSBOMBytes+1))
		} else {
			raw, err = readBoundedFile(manifestPath, oci.MaxSBOMBytes)
		}
		if err != nil {
			return fmt.Errorf("read manifest %s: %w", manifestPath, err)
		}
		if int64(len(raw)) > oci.MaxSBOMBytes {
			return limitError("manifest", oci.MaxSBOMBytes)
		}
		var m sbomManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			return &usageError{fmt.Sprintf("parse manifest: %v", err)}
		}
		if m.Platform != "" && !flagVisited(flags, "platform") {
			platform = m.Platform
		}
		if m.SBOMRepo != "" && !flagVisited(flags, "sbom-repo") {
			sbomRepo = m.SBOMRepo
		}
		if m.ScanMissing != nil && !flagVisited(flags, "scan-missing") {
			scanMissing = *m.ScanMissing
		}
		publicKeyPaths = append(m.PublicKeys, publicKeyPaths...)
		items = append(items, m.Items...)
	}

	for _, raw := range images {
		svc, ref := splitServiceRef(raw)
		items = append(items, sbomManifestItem{Service: svc, Image: ref})
	}
	for _, raw := range sbomRefs {
		svc, ref := splitServiceRef(raw)
		items = append(items, sbomManifestItem{Service: svc, SBOMRef: ref})
	}
	if len(items) == 0 {
		return &usageError{"sbom requires at least one --image, --sbom-ref, or manifest item"}
	}

	for i, item := range items {
		hasImage := strings.TrimSpace(item.Image) != ""
		hasSBOMRef := strings.TrimSpace(item.SBOMRef) != ""
		if hasImage == hasSBOMRef {
			return &usageError{fmt.Sprintf("item %d must set exactly one of image or sbomRef", i)}
		}
	}

	p, err := v1.ParsePlatform(platform)
	if err != nil {
		return &usageError{err.Error()}
	}
	if p.OS != "linux" {
		return &usageError{"only Linux image platforms are supported"}
	}
	output, err = filepath.Abs(output)
	if err != nil {
		return err
	}
	cache, err = filepath.Abs(cache)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(output); err == nil {
		return fmt.Errorf("output already exists: %s", output)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	keys, keyFP, err := oci.LoadPublicKeys(publicKeyPaths)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(output), 0755); err != nil {
		return err
	}
	staging, err := os.MkdirTemp(filepath.Dir(output), ".bomscan-sbom-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)

	resolveOpts := oci.SBOMResolveOptions{
		CacheRoot:      cache,
		Platform:       *p,
		PublicKeys:     keys,
		KeyFingerprint: keyFP,
		SBOMRepo:       sbomRepo,
	}

	syncStderr := &lockedWriter{w: stderr}
	// An empty hash would turn off the layer cache's engine version check.
	engineSHA, err := engineBinarySHA256(ctx, cache)
	if err != nil {
		return err
	}
	var syftMu sync.Mutex
	var resolvedSyft string
	lookupSyft := func() (string, error) {
		syftMu.Lock()
		defer syftMu.Unlock()
		if resolvedSyft != "" {
			return resolvedSyft, nil
		}
		found, lookErr := exec.LookPath(syft)
		if lookErr != nil {
			return "", fmt.Errorf("find Syft for --scan-missing: %w", lookErr)
		}
		resolvedSyft = found
		return resolvedSyft, nil
	}

	type resolvedItem struct {
		kind    string
		entries []oci.ResolvedSBOM
	}
	results := make([]resolvedItem, len(items))

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(min(len(items), 8))
	for i := range items {
		idx := i
		item := items[i]
		g.Go(func() error {
			if item.SBOMRef != "" {
				resolved, err := oci.ResolveDirectSBOMArtifact(gctx, item.Service, item.SBOMRef, resolveOpts)
				if err != nil {
					return err
				}
				results[idx] = resolvedItem{kind: "sbom-ref", entries: resolved}
				return nil
			}
			resolved, primary, err := oci.ResolveImageSBOM(gctx, item.Service, item.Image, resolveOpts)
			if err != nil {
				if errors.Is(err, oci.ErrSBOMNotFound) && len(keys) > 0 {
					return &errcode.Failure{
						Code: errcode.MissingSignature,
						Err:  fmt.Errorf("verification key supplied, refusing unsigned or missing SBOM for %s: %w", item.Image, err),
					}
				}
				if !errors.Is(err, oci.ErrSBOMNotFound) || !scanMissing {
					return err
				}
				var syftPath string
				if mode == catalogModeSyft {
					syftPath, err = lookupSyft()
					if err != nil {
						return err
					}
				} else if mode != catalogModeNative {
					if looked, lErr := lookupSyft(); lErr == nil {
						syftPath = looked
					}
				}
				pinnedImageRef := item.Image
				if parsedRef, parseErr := name.ParseReference(item.Image); parseErr == nil && primary.Digest.Hex != "" {
					pinnedImageRef = parsedRef.Context().Digest(primary.Digest.String()).Name()
				}
				scan := imageScanner{cache: cache, engineSHA: engineSHA, syft: syftPath, mode: mode, platform: *p, stderr: syncStderr}
				scanned, err := scan.missing(gctx, idx, item.Service, pinnedImageRef, primary.Digest)
				if err != nil {
					return err
				}
				scanned.Platform = sboms.PlatformOf(primary.Platform)
				resolved = []oci.ResolvedSBOM{scanned}
			}
			results[idx] = resolvedItem{kind: "image", entries: resolved}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return err
	}

	usedServices := make(map[string]struct{})
	var bundleImages []sboms.Image
	var receiptItems []sbomReceiptItem

	allocateService := func(preferred, fallbackRef string, explicit bool) (string, error) {
		candidate := preferred
		if candidate == "" {
			candidate = deriveServiceName(fallbackRef)
		}
		if _, exists := usedServices[candidate]; !exists {
			usedServices[candidate] = struct{}{}
			return candidate, nil
		}
		if explicit {
			return "", fmt.Errorf("duplicate service name %q", candidate)
		}
		for n := 2; ; n++ {
			alt := fmt.Sprintf("%s-%d", candidate, n)
			if _, exists := usedServices[alt]; !exists {
				usedServices[alt] = struct{}{}
				return alt, nil
			}
		}
	}

	self := generator()
	// With keys, every SBOM comes from an attestation that one of them verifies.
	// Without keys the engine checks nothing. It never checks a transparency log.
	checks := sboms.Verification{Signature: sboms.NotChecked, TransparencyLog: sboms.NotChecked}
	if len(keys) > 0 {
		checks.Signature = sboms.Verified
	}
	for idx, res := range results {
		item := items[idx]
		for _, entry := range res.entries {
			explicit := item.Service != "" || entry.Service != ""
			svc, err := allocateService(entry.Service, entry.Reference, explicit)
			if err != nil {
				return err
			}
			if !entry.Supplied {
				entry.Generator, entry.Verification = &self, &checks
			}
			bundleImages = append(bundleImages, sboms.Image{
				Service:      svc,
				Reference:    entry.Reference,
				Digest:       entry.Digest,
				Source:       entry.Source,
				Generator:    entry.Generator,
				Platform:     entry.Platform,
				Verification: entry.Verification,
				Coverage:     entry.Coverage,
				SBOM:         entry.SBOM,
			})
			receiptItems = append(receiptItems, sbomReceiptItem{
				Service:        svc,
				Kind:           res.kind,
				Reference:      entry.Reference,
				Digest:         entry.Digest,
				SubjectDigest:  entry.SubjectDigest,
				BundleDigest:   entry.BundleDigest,
				ArtifactDigest: entry.ArtifactDigest,
				Source:         entry.Source,
				Cached:         entry.Cached,
				Generator:      entry.Generator,
				Platform:       entry.Platform,
				Verification:   entry.Verification,
				Coverage:       entry.Coverage,
			})
		}
	}

	outDoc := sboms.Bundle{
		Schema:    sboms.Schema,
		Generator: &self,
		ScannedAt: time.Now().UTC().Format(time.RFC3339),
		Build:     nil,
		Images:    bundleImages,
	}
	bundleBytes, err := json.MarshalIndent(outDoc, "", "  ")
	if err != nil {
		return err
	}
	bundleBytes = append(bundleBytes, '\n')
	bundlePath := filepath.Join(staging, "bomscan-sboms.json")
	if err := os.WriteFile(bundlePath, bundleBytes, 0644); err != nil {
		return err
	}

	sum := sha256.Sum256(bundleBytes)
	rcpt := sbomReceipt{
		SchemaVersion: "bomscan.sbom-receipt/v1",
		Platform:      *p,
		Verified:      len(keys) > 0,
		Items:         receiptItems,
	}
	rcpt.Output.File = "bomscan-sboms.json"
	rcpt.Output.SHA256 = hex.EncodeToString(sum[:])
	rcptBytes, err := writeReceipt(staging, rcpt)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := publish(staging, output); err != nil {
		return err
	}
	fmt.Fprintln(stdout, string(rcptBytes))
	return nil
}

func limitError(what string, limit int64) error {
	return &errcode.Failure{Code: errcode.LimitExceeded, Err: fmt.Errorf("%s exceeds %d-byte limit", what, limit)}
}

func readBoundedFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err == nil && info.Size() > limit {
		return nil, limitError("file", limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, limitError("file", limit)
	}
	return data, nil
}

type imageScanner struct {
	cache, engineSHA, syft string
	mode                   catalogMode
	platform               v1.Platform
	stderr                 io.Writer
}

func cachedUnsupported(marker string) error {
	var unsupported catalog.UnsupportedEcosystemError
	if raw, err := os.ReadFile(marker); err == nil && json.Unmarshal(raw, &unsupported) == nil && len(unsupported.Reasons) > 0 {
		return catalog.Unsupported(unsupported.Reasons)
	}
	return nil
}

// fetch resolves the platform image once. Only an explicit export needs all
// blobs up front. Otherwise a cached catalog or layer needs no layer download.
func (s imageScanner) fetch(ctx context.Context, ref, staging string, export bool) (digest v1.Hash, source string, cached bool, report coverage.Report, err error) {
	store := oci.Store{Root: filepath.Join(s.cache, "oci")}
	resolve := store.ResolveRemote
	if export {
		resolve = store.Pull
	}
	img, err := resolve(ctx, ref, s.platform)
	if err != nil {
		return digest, "", false, report, err
	}
	digest, err = img.Digest()
	if err != nil {
		return digest, "", false, report, err
	}
	sbom := filepath.Join(staging, "sbom.cdx.json")
	sourceName := "image@" + digest.String()
	catalogs := filepath.Join(s.cache, "sboms")
	var layoutDir string
	layerStore := &store
	if export {
		layoutDir = filepath.Join(staging, "image")
		if _, err := oci.WriteLayout(ctx, layoutDir, img); err != nil {
			return digest, "", false, report, err
		}
		// Pull has already verified every layer. Linking the export changes
		// ctime, so probing the store again would rehash the entire image.
		layerStore = nil
	}
	native := func(auto bool) (bool, coverage.Report, error) {
		key, err := nativeFetchCatalogKey(ctx, s.cache, sourceName, auto)
		if err != nil {
			return false, coverage.Report{}, err
		}
		return cachedCatalog(ctx, catalogs, key, sbom, func() (coverage.Report, error) {
			// A fallback is deterministic for this engine and image digest.
			// Remember it so an evicted layer doesn't force another native
			// scan before we can check the separately keyed Syft catalog.
			marker := filepath.Join(catalogs, key+".unsupported")
			if auto {
				if err := cachedUnsupported(marker); err != nil {
					return coverage.Report{}, err
				}
			}
			report, err := catalog.CatalogOCIImage(ctx, s.cache, layerStore, img, sbom, catalog.ComposeOptions{
				SourceName:        sourceName,
				ToolVersion:       version,
				CacheVersion:      s.engineSHA,
				FailOnUnsupported: auto,
			})
			var unsupported *catalog.UnsupportedEcosystemError
			if auto && errors.As(err, &unsupported) && ctx.Err() == nil {
				if raw, marshalErr := json.Marshal(unsupported); marshalErr == nil {
					_ = cachefs.WriteFile(marker, raw, 0600)
				}
			}
			return report, err
		})
	}
	partial := func(cause error) (v1.Hash, string, bool, coverage.Report, error) {
		fmt.Fprintf(s.stderr, "returning a partial inventory: %v\n", cause)
		cached, report, err := native(false)
		return digest, "engine", cached, report, err
	}
	if s.mode.usesNative() {
		cached, report, err = native(s.mode != catalogModeNative)
		var unsupported *catalog.UnsupportedEcosystemError
		if !errors.As(err, &unsupported) {
			return digest, "engine", cached, report, err
		}
		if s.syft == "" {
			if s.mode == catalogModePartial {
				return partial(err)
			}
			return digest, "engine", cached, report, err
		}
		fmt.Fprintf(s.stderr, "native cataloger falling back to syft: %v\n", err)
	}

	key, err := fetchCatalogKey(ctx, s.cache, s.syft, sourceName)
	if err != nil {
		return digest, "", false, report, err
	}
	cached, report, err = cachedCatalog(ctx, catalogs, key, sbom, func() (coverage.Report, error) {
		if !export {
			dir, err := store.CacheLayout(ctx, img, s.platform)
			if err != nil {
				return syftCoverage, err
			}
			layoutDir = dir
		}
		if err := runSyft(ctx, s.syft, staging, "oci-dir:"+layoutDir, sourceName, sbom, true, s.stderr); err != nil {
			return syftCoverage, err
		}
		evidence, err := catalog.ImageBundleDocument(ctx, s.cache, layerStore, img, s.engineSHA)
		if err != nil {
			return syftCoverage, err
		}
		return syftCoverage, bundle.MergeImage(ctx, evidence, sbom)
	})
	if err != nil && s.mode == catalogModePartial && ctx.Err() == nil {
		return partial(err)
	}
	return digest, "syft", cached, report, err
}

func (s imageScanner) missing(ctx context.Context, idx int, service, imageRef string, primaryDigest v1.Hash) (oci.ResolvedSBOM, error) {
	// Referrer discovery already identified this exact platform manifest.
	// A hit can go directly into the bundle without a temporary SBOM file.
	if primaryDigest.Hex != "" {
		sourceName := "image@" + primaryDigest.String()
		probe := func(key string, err error) ([]byte, coverage.Report) {
			if err != nil {
				return nil, coverage.Report{}
			}
			return readVerifiedCatalog(filepath.Join(s.cache, "sboms", key))
		}
		source := "engine"
		var data []byte
		var report coverage.Report
		useSyft := s.mode == catalogModeSyft
		if s.mode.usesNative() {
			auto := s.mode != catalogModeNative
			key, err := nativeFetchCatalogKey(ctx, s.cache, sourceName, auto)
			data, report = probe(key, err)
			// An explicit Syft scan can populate its cache even for supported images.
			if data == nil && auto && err == nil && cachedUnsupported(filepath.Join(s.cache, "sboms", key+".unsupported")) != nil {
				useSyft = s.syft != ""
				if !useSyft && s.mode == catalogModePartial {
					data, report = probe(nativeFetchCatalogKey(ctx, s.cache, sourceName, false))
				}
			}
		}
		if useSyft && s.syft != "" {
			source = "syft"
			data, report = probe(fetchCatalogKey(ctx, s.cache, s.syft, sourceName))
		}
		if data != nil {
			return oci.ResolvedSBOM{
				Service: service, Reference: imageRef, Digest: primaryDigest.String(),
				Source: source, SBOM: data, Cached: true, Coverage: &report,
			}, ctx.Err()
		}
	}

	itemStage, err := os.MkdirTemp("", fmt.Sprintf("bomscan-scan-%d-", idx))
	if err != nil {
		return oci.ResolvedSBOM{}, err
	}
	defer os.RemoveAll(itemStage)
	digest, source, cached, report, err := s.fetch(ctx, imageRef, itemStage, false)
	if err != nil {
		return oci.ResolvedSBOM{}, err
	}
	data, err := os.ReadFile(filepath.Join(itemStage, "sbom.cdx.json"))
	if err != nil {
		return oci.ResolvedSBOM{}, err
	}
	return oci.ResolvedSBOM{
		Service:   service,
		Reference: imageRef,
		Digest:    digest.String(),
		Source:    source,
		SBOM:      data,
		Cached:    cached,
		Coverage:  &report,
	}, nil
}

func flagVisited(fs *flag.FlagSet, flagName string) bool {
	visited := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == flagName {
			visited = true
		}
	})
	return visited
}
