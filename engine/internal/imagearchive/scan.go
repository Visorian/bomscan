// Package imagearchive catalogs a single Docker save or OCI image tar without
// extracting files. The archive index holds only offsets into the caller's file.
package imagearchive

import (
	"archive/tar"
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"strings"

	"github.com/Visorian/bomscan/engine/internal/catalog"
	"github.com/Visorian/bomscan/engine/internal/coverage"
	"github.com/Visorian/bomscan/engine/internal/errcode"
	"github.com/Visorian/bomscan/engine/internal/sboms"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/klauspost/compress/zstd"
	"github.com/vahid-sohrabloo/fastcompress/gzip"
)

const (
	maxJSON     = 4 << 20
	maxLayers   = 256
	maxExpanded = 2 << 30
)

func limitError(format string, args ...any) error {
	return &errcode.Failure{Code: errcode.LimitExceeded, Err: fmt.Errorf(format, args...)}
}

type files map[string]*io.SectionReader

// tar.Reader skips file bodies by seeking. Read each requested blob later,
// directly from its own section, even when the manifest comes last.
func index(src io.ReaderAt, size int64) (files, error) {
	if size < 1024 || size%512 != 0 {
		return nil, fmt.Errorf("expected a complete Docker save or OCI .tar file: %w", io.ErrUnexpectedEOF)
	}
	file := io.NewSectionReader(src, 0, size)
	tr := tar.NewReader(file)
	out := make(files)
	for count := 0; count < 4096; count++ {
		h, err := tr.Next()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("expected a Docker save or OCI .tar file: %w", err)
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		name := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag != tar.TypeReg || !fs.ValidPath(name) || out[name] != nil || len(name) > 4096 {
			return nil, fmt.Errorf("invalid or duplicate archive entry %.120q", name)
		}
		for key := range h.PAXRecords {
			if strings.HasPrefix(key, "GNU.sparse.") {
				return nil, errors.New("sparse image archives are not supported")
			}
		}
		offset, err := file.Seek(0, io.SeekCurrent)
		if err != nil || h.Size > size-offset-1024 {
			return nil, io.ErrUnexpectedEOF
		}
		out[name] = io.NewSectionReader(src, offset, h.Size)
	}
	return nil, limitError("too many image archive entries")
}

// OCI descriptors name both the compressed size and digest. Docker save
// archives may have plain filenames; the config still supplies every diff ID.
type blob struct {
	name   string
	digest v1.Hash
}

func (f files) descriptor(desc v1.Descriptor) (blob, error) {
	name := "blobs/" + desc.Digest.Algorithm + "/" + desc.Digest.Hex
	if f[name] == nil || f[name].Size() != desc.Size {
		return blob{}, fmt.Errorf("missing or incomplete blob %s", desc.Digest)
	}
	return blob{name, desc.Digest}, nil
}

func dockerBlob(name string) blob {
	name = strings.TrimPrefix(name, "./")
	digest, _, _ := strings.Cut(name, ".")
	if strings.HasPrefix(digest, "blobs/") {
		digest = strings.Replace(strings.TrimPrefix(digest, "blobs/"), "/", ":", 1)
	} else if !strings.Contains(digest, "/") && !strings.Contains(digest, ":") {
		digest = "sha256:" + digest
	}
	h, _ := v1.NewHash(digest)
	return blob{name, h}
}

func (f files) metadata(b blob, dst any) error {
	data, err := f.read(b)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, dst)
}

func (f files) read(b blob) ([]byte, error) {
	file := f[b.name]
	if file == nil {
		return nil, fmt.Errorf("missing image metadata %.120q", b.name)
	}
	if file.Size() > maxJSON {
		return nil, limitError("image metadata %.120q exceeds %d bytes", b.name, maxJSON)
	}
	data := make([]byte, file.Size())
	if _, err := file.ReadAt(data, 0); err != nil {
		return nil, err
	}
	if b.digest.Algorithm != "" {
		h, err := v1.Hasher(b.digest.Algorithm)
		if err != nil {
			return nil, err
		}
		h.Write(data)
		if hex.EncodeToString(h.Sum(nil)) != b.digest.Hex {
			return nil, fmt.Errorf("invalid digest for %s", b.name)
		}
	}
	return data, nil
}

// image names the blobs of one image. Only an OCI archive has a manifest digest.
type image struct {
	manifest v1.Hash
	platform *v1.Platform // What the OCI index declares, or nil.
	config   blob
	layers   []blob
}

func (f files) image(platform *v1.Platform) (image, error) {
	if f["index.json"] == nil {
		if f["manifest.json"] == nil {
			return image{}, errors.New("expected a Docker save or OCI image archive")
		}
		var images []struct {
			Config string
			Layers []string
		}
		if err := f.metadata(blob{name: "manifest.json"}, &images); err != nil {
			return image{}, err
		}
		if len(images) != 1 {
			return image{}, errors.New("export exactly one Docker image")
		}
		if len(images[0].Layers) > maxLayers {
			return image{}, limitError("image has more than %d layers", maxLayers)
		}
		layers := make([]blob, len(images[0].Layers))
		for i, name := range images[0].Layers {
			layers[i] = dockerBlob(name)
		}
		return image{config: dockerBlob(images[0].Config), layers: layers}, nil
	}
	desc, err := f.selectManifest(platform)
	if err != nil {
		return image{}, err
	}
	entry, err := f.descriptor(desc)
	if err != nil {
		return image{}, err
	}
	var manifest v1.Manifest
	if err := f.metadata(entry, &manifest); err != nil {
		return image{}, err
	}
	if manifest.SchemaVersion != 2 || !manifest.Config.MediaType.IsConfig() {
		return image{}, errors.New("unsupported OCI manifest")
	}
	if len(manifest.Layers) > maxLayers {
		return image{}, limitError("image has more than %d layers", maxLayers)
	}
	layers := make([]blob, len(manifest.Layers))
	for i, desc := range manifest.Layers {
		if !desc.MediaType.IsLayer() {
			return image{}, fmt.Errorf("unsupported layer type %s", desc.MediaType)
		}
		layers[i], err = f.descriptor(desc)
		if err != nil {
			return image{}, err
		}
	}
	config, err := f.descriptor(manifest.Config)
	return image{entry.digest, desc.Platform, config, layers}, err
}

// selectManifest returns the only manifest for the platform. A descriptor
// without a platform can match any, so the caller must check the config. With
// no requested platform, the archive must hold a single image.
func (f files) selectManifest(platform *v1.Platform) (v1.Descriptor, error) {
	entry := blob{name: "index.json"}
	for {
		var idx v1.IndexManifest
		if err := f.metadata(entry, &idx); err != nil {
			return v1.Descriptor{}, err
		}
		if idx.SchemaVersion != 2 {
			return v1.Descriptor{}, errors.New("unsupported OCI index")
		}
		if platform == nil {
			if len(idx.Manifests) != 1 || !idx.Manifests[0].MediaType.IsImage() {
				return v1.Descriptor{}, errors.New("export exactly one OCI image for one platform")
			}
			return idx.Manifests[0], nil
		}
		// Exporters put the index of a multi-platform image inside index.json.
		if len(idx.Manifests) == 1 && idx.Manifests[0].MediaType.IsIndex() {
			var err error
			if entry, err = f.descriptor(idx.Manifests[0]); err != nil {
				return v1.Descriptor{}, err
			}
			continue
		}
		var matches []v1.Descriptor
		for _, desc := range idx.Manifests {
			if desc.MediaType.IsIndex() {
				return v1.Descriptor{}, errors.New("export exactly one OCI image")
			}
			if desc.MediaType.IsImage() && (desc.Platform == nil || desc.Platform.Satisfies(*platform)) {
				matches = append(matches, desc)
			}
		}
		switch len(matches) {
		case 0:
			return v1.Descriptor{}, sboms.PlatformMismatch(fmt.Errorf("the archive has no image for %s", platform), nil, *platform)
		case 1:
			return matches[0], nil
		default:
			return v1.Descriptor{}, fmt.Errorf("the archive has %d images that can match %s", len(matches), platform)
		}
	}
}

func scanLayer(ctx context.Context, file *io.SectionReader, digest, diffID v1.Hash, remaining *int64) (*catalog.LayerSummary, error) {
	if file == nil {
		return nil, errors.New("missing image layer")
	}
	var raw io.Reader = io.NewSectionReader(file, 0, file.Size())
	var compressed hash.Hash
	if digest.Algorithm != "" {
		h, err := v1.Hasher(digest.Algorithm)
		if err != nil {
			return nil, err
		}
		raw = io.TeeReader(raw, h)
		compressed = h
	}
	br := bufio.NewReaderSize(raw, 256<<10)
	magic, err := br.Peek(4)
	if err != nil {
		return nil, err
	}
	var body io.Reader = br
	switch {
	case magic[0] == 0x1f && magic[1] == 0x8b:
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		body = gz
	case string(magic) == "\x28\xb5\x2f\xfd":
		dec, err := zstd.NewReader(br, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(128<<20))
		if err != nil {
			return nil, err
		}
		defer dec.Close()
		body = dec
	}
	uncompressed, err := v1.Hasher(diffID.Algorithm)
	if err != nil {
		return nil, err
	}
	bounded := &io.LimitedReader{R: body, N: *remaining + 1}
	summary, err := catalog.ScanLayerTar(ctx, io.TeeReader(bounded, uncompressed))
	if bounded.N == 0 {
		return nil, limitError("image exceeds 2 GiB of expanded layers")
	}
	if errors.Is(err, zstd.ErrWindowSizeExceeded) || errors.Is(err, zstd.ErrDecoderSizeExceeded) {
		return nil, limitError("zstd layer needs too much memory: %w", err)
	}
	if err != nil {
		return nil, err
	}
	if *remaining+1-bounded.N < 1024 || hex.EncodeToString(uncompressed.Sum(nil)) != diffID.Hex {
		return nil, errors.New("invalid uncompressed layer digest")
	}
	if compressed != nil && hex.EncodeToString(compressed.Sum(nil)) != digest.Hex {
		return nil, errors.New("invalid compressed layer digest")
	}
	*remaining = bounded.N - 1
	return summary, nil
}

// Options controls a scan. The zero value scans an archive of one image.
type Options struct {
	// Platform selects the image. Its config must match.
	Platform *v1.Platform
	// Name names the image in the SBOM. The default is the inventory's Reference.
	Name    string
	Version string
	// AllowPartial returns an inventory with gaps instead of an error.
	AllowPartial bool
	Progress     func(current, total int)
}

// Inventory is the result of a scan. The platform is the one the image config
// names, or nil if it names none.
type Inventory struct {
	// Reference identifies the image by the digest of its OCI manifest, or of
	// its config if the archive has no manifest.
	Reference string
	// Digest is the digest of the OCI manifest, or empty.
	Digest   string
	SBOM     []byte
	Platform *sboms.Platform
	Coverage coverage.Report
}

// Scan reads the layers in manifest order and composes them top to bottom,
// just as the native image cataloger does. A failed scan returns no SBOM.
func Scan(ctx context.Context, src io.ReaderAt, size int64, opts Options) (*Inventory, error) {
	result, err := scan(ctx, src, size, opts)
	var file *fs.PathError
	if err == nil || ctx.Err() != nil || errcode.Of(err) != "" || errors.As(err, &file) {
		return result, err
	}
	// Nothing outside the archive explains the failure.
	return nil, &errcode.Failure{Code: errcode.InvalidArchive, Err: err}
}

func scan(ctx context.Context, src io.ReaderAt, size int64, opts Options) (*Inventory, error) {
	f, err := index(src, size)
	if err != nil {
		return nil, err
	}
	img, err := f.image(opts.Platform)
	if err != nil {
		return nil, err
	}
	config, err := f.read(img.config)
	if err != nil {
		return nil, err
	}
	var cfg v1.ConfigFile
	if err := json.Unmarshal(config, &cfg); err != nil {
		return nil, err
	}
	if opts.Platform != nil {
		if err := sboms.CheckPlatform(&cfg, *opts.Platform); err != nil {
			return nil, err
		}
		// A request without a variant does not reveal that the index and config disagree.
		if declared := img.platform; declared != nil && declared.Variant != "" && cfg.Variant != "" && declared.Variant != cfg.Variant {
			err := fmt.Errorf("the archive index declares %s, but the image config declares %s", declared, cfg.Platform())
			return nil, sboms.PlatformMismatch(err, cfg.Platform(), *opts.Platform)
		}
	}
	layers := img.layers
	if cfg.OS != "linux" || cfg.RootFS.Type != "layers" || len(layers) == 0 || len(layers) != len(cfg.RootFS.DiffIDs) {
		return nil, errors.New("expected a Linux image with matching configuration and 1–256 layers")
	}
	result := &Inventory{Platform: sboms.PlatformOf(cfg.Platform())}
	if img.manifest.Hex != "" {
		result.Digest = img.manifest.String()
		result.Reference = "image@" + result.Digest
	} else {
		result.Reference = fmt.Sprintf("image-config:sha256:%x", sha256.Sum256(config))
	}
	remaining := int64(maxExpanded)
	all := make([]*catalog.LayerSummary, len(layers))
	for i, b := range layers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if opts.Progress != nil {
			opts.Progress(i+1, len(layers))
		}
		summary, err := scanLayer(ctx, f[b.name], b.digest, cfg.RootFS.DiffIDs[i], &remaining)
		if err != nil {
			return nil, fmt.Errorf("layer %d: %w", i+1, err)
		}
		all[len(all)-1-i] = summary
	}
	result.SBOM, result.Coverage, err = catalog.Compose(all, catalog.ComposeOptions{
		SourceName:        cmp.Or(opts.Name, result.Reference),
		SourceType:        "container",
		ToolVersion:       opts.Version,
		FailOnUnsupported: !opts.AllowPartial,
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
