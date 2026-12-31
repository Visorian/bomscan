package main

import (
	"bytes"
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
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/Visorian/bomscan/engine/internal/build"
	"github.com/Visorian/bomscan/engine/internal/coverage"
	"github.com/Visorian/bomscan/engine/internal/depcache"
	"github.com/Visorian/bomscan/engine/internal/errcode"
	"github.com/Visorian/bomscan/engine/internal/kernel"
	"github.com/Visorian/bomscan/engine/internal/scanarchive"
	"github.com/Visorian/bomscan/engine/internal/shim"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

var version = "dev"

const catalogers = "+sbom-cataloger,-file-digest-cataloger,-file-metadata-cataloger"

const receiptSchema = "bomscan.receipt/v1"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "--json-errors" {
		if err := os.Setenv(jsonErrorsEnv, "1"); err != nil {
			exit(ctx, err, false)
		}
		args = args[1:]
	}
	var worker *build.BaseSelections
	if len(args) > 0 && args[0] == "__shim" {
		if err := shim.Exec(args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, "bomscan-engine:", err)
			os.Exit(1)
		}
		return
	}
	if len(args) > 0 && args[0] == "__run" {
		if err := kernel.ExecRun(); err != nil {
			fmt.Fprintln(os.Stderr, "bomscan-engine:", err)
			os.Exit(1)
		}
		return
	}
	if len(args) > 0 && args[0] == "__worker" {
		if err := kernel.InitWorker(); err != nil {
			exit(ctx, err, true)
		}
	}
	if len(args) > 0 && args[0] == "__mapped" {
		if err := kernel.InitMapped(); err != nil {
			exit(ctx, err, true)
		}
		worker = new(build.BaseSelections)
		if err := json.NewDecoder(os.Stdin).Decode(&worker.Digests); err != nil {
			exit(ctx, fmt.Errorf("read prechecked bases: %w", err), true)
		}
		args = args[1:]
	}
	if worker == nil {
		if err := kernel.WatchParent(); err != nil {
			exit(ctx, err, false)
		}
	}
	if err := run(ctx, args, worker, os.Stdout, os.Stderr); err != nil {
		exit(ctx, err, worker != nil)
	}
}

type usageError struct{ message string }

func (e *usageError) Error() string { return e.message }

type buildArgs map[string]string

func (b buildArgs) String() string { return "KEY=VALUE" }
func (b buildArgs) Set(value string) error {
	key, value, ok := strings.Cut(value, "=")
	if !ok || key == "" {
		return fmt.Errorf("build argument requires KEY=VALUE")
	}
	b[key] = value
	return nil
}

type receipt struct {
	SchemaVersion    string        `json:"schemaVersion"`
	ImageDigest      string        `json:"imageDigest,omitempty"`
	FilesystemDigest string        `json:"filesystemDigest,omitempty"`
	Platform         v1.Platform   `json:"platform"`
	Reference        string        `json:"reference,omitempty"`
	Build            *build.Result `json:"build,omitempty"`
	SBOM             struct {
		File   string `json:"file"`
		SHA256 string `json:"sha256"`
		Cached bool   `json:"cached"`
	} `json:"sbom"`
	Coverage coverage.Report `json:"coverage"`
}

// isolation holds the options that decide what a worker must permit.
type isolation struct {
	idMap   kernel.IDMap
	network kernel.Network
	layers  kernel.Layers
	bounded bool
}

func (i *isolation) register(flags *flag.FlagSet) {
	flags.StringVar((*string)(&i.idMap), "id-map", string(kernel.MapHelpers), "user and group IDs in the build: helpers (newuidmap and newgidmap), direct (the caller's own range) or single (only root)")
	flags.StringVar((*string)(&i.network), "run-network", string(kernel.NetworkHost), "network for RUN: host or none")
	flags.StringVar((*string)(&i.layers), "layers", string(kernel.LayersOverlay), "filesystem of each instruction: overlay (kernel overlayfs) or copy (a full copy, for workers without the newer mount API)")
}

func (i *isolation) registerBounded(flags *flag.FlagSet) {
	flags.BoolVar(&i.bounded, "bounded", false, "keep all files of RUN on the cache filesystem and download nothing; needs --id-map single, --layers copy and --run-network none")
}

// depCaches holds the opt-in dependency caches of a build.
type depCaches struct {
	goProxy depcache.GoProxyConfig
	crates  depcache.CratesConfig
}

func (d *depCaches) register(flags *flag.FlagSet) {
	flags.StringVar(&d.goProxy.Scope, "dep-cache-goproxy-scope", "", "opt-in trust scope for local read-through Go module proxy caching")
	flags.StringVar(&d.goProxy.Upstream, "dep-cache-goproxy-upstream", "", "upstream Go module proxy URL when --dep-cache-goproxy-scope is set")
	flags.StringVar(&d.crates.Scope, "dep-cache-crates-scope", "", "opt-in trust scope for local read-through crates.io caching")
	flags.StringVar(&d.crates.Upstream, "dep-cache-crates-upstream", "", "upstream sparse index URL when --dep-cache-crates-scope is set")
}

func (d *depCaches) normalize(cache string) (err error) {
	d.goProxy.CacheRoot, d.crates.CacheRoot = cache, cache
	if d.goProxy, err = d.goProxy.Normalize(); err != nil {
		return &usageError{err.Error()}
	}
	if d.crates, err = d.crates.Normalize(); err != nil {
		return &usageError{err.Error()}
	}
	return nil
}

func (i *isolation) validate(caches depCaches) error {
	switch i.idMap {
	case kernel.MapHelpers, kernel.MapDirect, kernel.MapSingle:
	default:
		return &usageError{fmt.Sprintf("--id-map must be helpers, direct or single, not %q", i.idMap)}
	}
	if i.layers != kernel.LayersOverlay && i.layers != kernel.LayersCopy {
		return &usageError{fmt.Sprintf("--layers must be overlay or copy, not %q", i.layers)}
	}
	switch i.network {
	case kernel.NetworkHost:
	case kernel.NetworkNone:
		if caches.goProxy.Enabled() {
			return &usageError{"the Go module proxy cache needs --run-network host"}
		}
		if caches.crates.Enabled() {
			return &usageError{"the crates.io cache needs --run-network host"}
		}
	default:
		return &usageError{fmt.Sprintf("--run-network must be host or none, not %q", i.network)}
	}
	if i.bounded && (i.idMap != kernel.MapSingle || i.layers != kernel.LayersCopy || i.network != kernel.NetworkNone) {
		return &usageError{"--bounded needs --id-map single, --layers copy and --run-network none"}
	}
	return nil
}

// Only the mapped worker receives this private stdin pipe. Never persist tag
// selections or pass them down to a Dockerfile RUN.
func enterWorker(ctx context.Context, idMap kernel.IDMap, args []string, bases *build.BaseSelections, stdout, stderr io.Writer) error {
	data, err := json.Marshal(bases.Digests)
	if err != nil {
		return err
	}
	err = kernel.Enter(ctx, idMap, args, bytes.NewReader(data), stdout, stderr)
	if status, ok := err.(*exec.ExitError); ok && status.ExitCode() == workerReported {
		return errWorkerReported
	}
	return err
}

func run(ctx context.Context, args []string, worker *build.BaseSelections, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stdout, "bomscan-engine fetch --image REF --output DIRECTORY [--platform linux/amd64]")
		fmt.Fprintln(stdout, "bomscan-engine sbom (--image [SERVICE=]REF | --sbom-ref [SERVICE=]REF | --manifest FILE) --output DIRECTORY [--public-key PEM] [--sbom-repo REPO] [--scan-missing]")
		fmt.Fprintln(stdout, "bomscan-engine merge --output FILE BUNDLE...")
		fmt.Fprintln(stdout, scanarchive.Usage)
		fmt.Fprintln(stdout, "bomscan-engine build --file Dockerfile --target production --output DIRECTORY [--build-arg KEY=VALUE] [--id-map helpers|direct|single] [--run-network host|none] [--layers overlay|copy] [--bounded] CONTEXT")
		fmt.Fprintln(stdout, "bomscan-engine build-batch --manifest FILE [--cache DIRECTORY] [--target-concurrency N] [--id-map MODE] [--run-network MODE] [--layers MODE]")
		fmt.Fprintln(stdout, "bomscan-engine check-namespaces [--cache DIRECTORY] [--id-map MODE] [--run-network MODE] [--layers MODE] [--bounded]")
		fmt.Fprintln(stdout, "Build catalogs with the native layer-incremental cataloger by default (--cataloger auto fails closed to Syft on unsupported ecosystems; --cataloger syft forces external Syft). Fetch also retains image/ (OCI) unless --no-export-image is set.")
		fmt.Fprintln(stdout, "With --allow-partial, an image that no cataloger covers gives the native inventory and its gaps instead of an error.")
		fmt.Fprintln(stdout, "Put --json-errors before the command to get a failure as one JSON object on the last line of stderr.")
		return nil
	}
	if args[0] == "version" {
		fmt.Fprintln(stdout, version)
		return nil
	}
	if args[0] == "check-namespaces" {
		return checkNamespaces(ctx, args, worker, stderr)
	}
	if args[0] == "build-batch" {
		return runBuildBatch(ctx, args, worker, stdout, stderr)
	}
	if args[0] == "sbom" {
		return runSBOM(ctx, args, stdout, stderr)
	}
	if args[0] == "merge" {
		return runMerge(ctx, args, stderr)
	}
	if args[0] == "scan-archive" {
		err := scanarchive.Run(ctx, args, version, stdout, stderr)
		var usage *scanarchive.UsageError
		if errors.As(err, &usage) {
			return &usageError{usage.Error()}
		}
		return err
	}
	if args[0] != "build" && args[0] != "fetch" {
		return &usageError{"expected build, build-batch, fetch, sbom, scan-archive, merge, check-namespaces or version"}
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	var output, cache, platform, syft, catalogerMode, image, dockerfile, target string
	var caches depCaches
	var verify, strict, noShims, noExportImage, allowPartial bool
	var isolated isolation
	stageConcurrency := build.DefaultStageConcurrency
	baseCache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	flags.StringVar(&output, "output", "", "new artifact output directory")
	flags.StringVar(&cache, "cache", filepath.Join(baseCache, "bomscan"), "persistent OCI and build cache")
	flags.StringVar(&platform, "platform", "linux/"+runtime.GOARCH, "image platform")
	flags.StringVar(&syft, "syft", "syft", "Syft executable (used for --cataloger=syft or auto fallback)")
	flags.StringVar(&catalogerMode, "cataloger", "auto", "cataloger backend: auto (default: native with fail-closed Syft fallback), native, or syft")
	flags.BoolVar(&allowPartial, "allow-partial", false, allowPartialUsage)
	values := make(buildArgs)
	if args[0] == "fetch" {
		flags.StringVar(&image, "image", "", "registry image reference")
		flags.BoolVar(&noExportImage, "no-export-image", false, "skip exporting image/ OCI layout directory")
	} else {
		flags.StringVar(&dockerfile, "file", "Dockerfile", "Dockerfile, relative to context")
		flags.StringVar(&target, "target", "", "target stage; default is the final stage")
		flags.IntVar(&stageConcurrency, "stage-concurrency", build.DefaultStageConcurrency, "maximum concurrent independent stages")
		flags.BoolVar(&verify, "verify", false, "recompute evidence and filesystem fingerprint before catalog lookup")
		flags.BoolVar(&strict, "strict", false, "disable SBOM-mode slicing, shims, and no-op sync optimization")
		flags.BoolVar(&noShims, "no-shims", false, "disable SBOM-mode compiler shims")
		caches.register(flags)
		isolated.register(flags)
		isolated.registerBounded(flags)
		flags.Var(values, "build-arg", "build argument KEY=VALUE; repeatable")
	}
	if err := flags.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return &usageError{err.Error()}
	}
	mode, err := parseCatalogerMode(catalogerMode, allowPartial)
	if err != nil {
		return err
	}
	nativeCatalog := mode.usesNative()
	if output == "" {
		return &usageError{"--output is required"}
	}
	if args[0] == "fetch" && (image == "" || flags.NArg() != 0) {
		return &usageError{"fetch requires --image and accepts no positional arguments"}
	}
	if args[0] == "build" && flags.NArg() != 1 {
		return &usageError{"build requires one context directory"}
	}
	if args[0] == "build" && stageConcurrency < 1 {
		return &usageError{"--stage-concurrency must be at least 1"}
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
	if args[0] == "build" {
		if err := caches.normalize(cache); err != nil {
			return err
		}
		if err := isolated.validate(caches); err != nil {
			return err
		}
	}
	if isolated.bounded {
		// Only the native cataloger runs. Reject a request for Syft rather than ignore it.
		flags.Visit(func(f *flag.Flag) {
			if f.Name == "syft" && syft != "" {
				err = &usageError{"--bounded does not run Syft, so --syft must be empty"}
			}
		})
		if mode == catalogModeSyft {
			err = &usageError{"--bounded does not run Syft, so --cataloger must be auto or native"}
		}
		if err != nil {
			return err
		}
		syft = ""
	}
	if _, err := os.Lstat(output); err == nil {
		return fmt.Errorf("output already exists: %s", output)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if mode == catalogModeSyft {
		syft, err = exec.LookPath(syft)
		if err != nil {
			return fmt.Errorf("find Syft: %w", err)
		}
	} else if looked, lookErr := exec.LookPath(syft); lookErr == nil {
		syft = looked
	} else {
		syft = ""
	}

	bases := worker
	if bases == nil {
		bases = new(build.BaseSelections)
	}
	var report coverage.Report
	// buildOptions configures this build to stage its artifacts in artifacts.
	buildOptions := func(contextPath, dockerfile, engineSHA, artifacts string) build.Options {
		sbom := filepath.Join(artifacts, "sbom.cdx.json")
		return build.Options{
			Context:          contextPath,
			PrecheckedBases:  bases,
			Dockerfile:       dockerfile,
			Target:           target,
			Cache:            cache,
			Artifacts:        artifacts,
			StageConcurrency: stageConcurrency,
			Platform:         *p,
			Args:             values,
			Log:              stderr,
			EngineSHA256:     engineSHA,
			Verify:           verify,
			Strict:           strict,
			NoShims:          noShims,
			NativeCatalog:    nativeCatalog,
			IDMap:            isolated.idMap,
			RunNetwork:       isolated.network,
			Layers:           isolated.layers,
			Bounded:          isolated.bounded,
			GoProxyCache:     caches.goProxy,
			CratesCache:      caches.crates,
			TryWarmReuse: func(reuseCtx context.Context, stackKey string, recordPhase func(string, float64)) (digest string, hit bool, err error) {
				digest, report, hit, err = tryWarmDigestReuse(reuseCtx, cache, syft, sbom, stackKey, mode, stderr, recordPhase)
				return digest, hit, err
			},
		}
	}

	// Lazy namespace entry: on a warm build hit, avoid entering Linux user
	// namespaces / spawning newuidmap+newgidmap altogether.
	if args[0] == "build" && worker == nil {
		if !verify {
			contextPath, absErr := filepath.Abs(flags.Arg(0))
			if absErr == nil {
				dfPath := dockerfile
				if !filepath.IsAbs(dfPath) {
					dfPath = filepath.Join(contextPath, dfPath)
				}
				if engineSHA, shaErr := engineBinarySHA256(ctx, cache); shaErr == nil {
					if mkErr := os.MkdirAll(filepath.Dir(output), 0755); mkErr == nil {
						if preStaging, tmpErr := os.MkdirTemp(filepath.Dir(output), ".bomscan-"); tmpErr == nil {
							prepared, hit, preErr := build.TryWarmPrecheck(ctx, buildOptions(contextPath, dfPath, engineSHA, preStaging))
							if preErr == nil && hit && prepared != nil {
								defer os.RemoveAll(preStaging)
								defer prepared.Close()
								return finalizeAndPublishBuild(ctx, preStaging, output, *p, prepared, prepared.ReusedDigest, true, report, stdout)
							}
							_ = os.RemoveAll(preStaging)
						}
					}
				}
			}
		}
		return enterWorker(ctx, isolated.idMap, args, bases, stdout, stderr)
	}
	if err := os.MkdirAll(filepath.Dir(output), 0755); err != nil {
		return err
	}
	staging, err := os.MkdirTemp(filepath.Dir(output), ".bomscan-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	r := receipt{Platform: *p, Reference: image}
	sbom := filepath.Join(staging, "sbom.cdx.json")
	if args[0] == "fetch" {
		engineSHA, err := engineBinarySHA256(ctx, cache)
		if err != nil {
			return err
		}
		scan := imageScanner{cache: cache, engineSHA: engineSHA, syft: syft, mode: mode, platform: *p, stderr: stderr}
		digest, _, cached, report, err := scan.fetch(ctx, image, staging, !noExportImage)
		if err != nil {
			return err
		}
		r.Coverage = report
		r.ImageDigest = digest.String()
		r.SBOM.Cached = cached
		if r.SBOM.Cached {
			fmt.Fprintln(stderr, "cached image SBOM")
		}
	} else {
		contextPath, err := filepath.Abs(flags.Arg(0))
		if err != nil {
			return err
		}
		if !filepath.IsAbs(dockerfile) {
			dockerfile = filepath.Join(contextPath, dockerfile)
		}
		engineSHA, err := engineBinarySHA256(ctx, cache)
		if err != nil {
			return err
		}
		prepared, err := build.Prepare(ctx, buildOptions(contextPath, dockerfile, engineSHA, staging))
		if err != nil {
			return err
		}
		defer prepared.Close()
		result := catalogResult{digest: prepared.ReusedDigest, cached: true, coverage: report}
		if prepared.ReusedDigest == "" {
			result, err = catalogBuild(ctx, prepared, cache, engineSHA, syft, staging, sbom, mode, stderr)
			if err != nil {
				return err
			}
			if err := prepared.Close(); err != nil {
				return err
			}
			writeStackDigest(cache, prepared.StackKey, result.digest, result.extraSHA, result.cataloger)
		}
		return finalizeAndPublishBuild(ctx, staging, output, *p, prepared, result.digest, result.cached, result.coverage, stdout)
	}
	data, err := completeReceipt(staging, &r)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := publish(staging, output); err != nil {
		return err
	}
	fmt.Fprintln(stdout, string(data))
	return nil
}

// checkNamespaces enters a worker with the same options as a build and runs one
// command there as RUN would.
func checkNamespaces(ctx context.Context, args []string, worker *build.BaseSelections, stderr io.Writer) error {
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	baseCache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	var cache string
	var isolated isolation
	flags.StringVar(&cache, "cache", filepath.Join(baseCache, "bomscan"), "build cache whose filesystem to check")
	isolated.register(flags)
	isolated.registerBounded(flags)
	if err := flags.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return &usageError{err.Error()}
	}
	if flags.NArg() != 0 {
		return &usageError{"check-namespaces accepts no positional arguments"}
	}
	if err := isolated.validate(depCaches{}); err != nil {
		return err
	}
	if worker == nil {
		return enterWorker(ctx, isolated.idMap, args, &build.BaseSelections{}, io.Discard, stderr)
	}
	cache, err = filepath.Abs(cache)
	if err != nil {
		return err
	}
	if err := build.CheckWorker(ctx, cache, isolated.idMap, isolated.network, isolated.layers, isolated.bounded); err != nil {
		return &errcode.Error{Code: errcode.WorkerUnavailable, Err: err}
	}
	return nil
}

func finalizeAndPublishBuild(ctx context.Context, staging, output string, platform v1.Platform, prepared *build.Prepared, digest string, cached bool, report coverage.Report, stdout io.Writer) error {
	_, data, err := writeBuildReceipt(staging, platform, prepared.Result, digest, cached, report)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := publish(staging, output); err != nil {
		return err
	}
	fmt.Fprintln(stdout, string(data))
	return nil
}

// writeBuildReceipt writes the receipt of a build whose rootfs has the given
// filesystem digest.
func writeBuildReceipt(staging string, platform v1.Platform, result build.Result, digest string, cached bool, report coverage.Report) (receipt, []byte, error) {
	r := receipt{FilesystemDigest: digest, Platform: platform, Build: &result, Coverage: report}
	r.SBOM.Cached = cached
	data, err := completeReceipt(staging, &r)
	return r, data, err
}

// completeReceipt validates staging/sbom.cdx.json, records its SHA-256 in r
// and writes r to staging/receipt.json.
func completeReceipt(staging string, r *receipt) ([]byte, error) {
	sbom, err := os.ReadFile(filepath.Join(staging, "sbom.cdx.json"))
	if err != nil {
		return nil, err
	}
	if err := validateSBOM(sbom); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(sbom)
	r.SchemaVersion = receiptSchema
	r.SBOM.File = "sbom.cdx.json"
	r.SBOM.SHA256 = hex.EncodeToString(sum[:])
	return writeReceipt(staging, r)
}

// writeReceipt writes v to staging/receipt.json. The server stores that file
// verbatim, so its encoding (indented JSON and a trailing newline) is part of
// the contract. It returns the encoded receipt without the trailing newline.
func writeReceipt(staging string, v any) ([]byte, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(staging, "receipt.json"), append(data, '\n'), 0644); err != nil {
		return nil, err
	}
	return data, nil
}

func validateSBOM(data []byte) error {
	var bom struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
	}
	if err := json.Unmarshal(data, &bom); err != nil {
		return fmt.Errorf("read generated SBOM: %w", err)
	}
	if bom.BomFormat != "CycloneDX" || bom.SpecVersion == "" {
		return fmt.Errorf("cataloger did not produce a CycloneDX SBOM")
	}
	return nil
}
