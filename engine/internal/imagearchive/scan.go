// Package imagearchive catalogs a single Docker save or OCI image tar without
// extracting files. The archive index holds only offsets into the caller's file.
package imagearchive

import (
	"archive/tar"
	"bufio"
	"context"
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
	return nil, errors.New("too many image archive entries")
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
	file := f[b.name]
	if file == nil || file.Size() > maxJSON {
		return fmt.Errorf("missing or oversized image metadata %.120q", b.name)
	}
	data := make([]byte, file.Size())
	if _, err := file.ReadAt(data, 0); err != nil {
		return err
	}
	if b.digest.Algorithm != "" {
		h, err := v1.Hasher(b.digest.Algorithm)
		if err != nil {
			return err
		}
		h.Write(data)
		if hex.EncodeToString(h.Sum(nil)) != b.digest.Hex {
			return fmt.Errorf("invalid digest for %s", b.name)
		}
	}
	return json.Unmarshal(data, dst)
}

func (f files) manifest() (blob, []blob, error) {
	if f["index.json"] == nil {
		if f["manifest.json"] == nil {
			return blob{}, nil, errors.New("expected a Docker save or OCI image archive")
		}
		var images []struct {
			Config string
			Layers []string
		}
		if err := f.metadata(blob{name: "manifest.json"}, &images); err != nil {
			return blob{}, nil, err
		}
		if len(images) != 1 || len(images[0].Layers) > maxLayers {
			return blob{}, nil, errors.New("export exactly one Docker image with up to 256 layers")
		}
		layers := make([]blob, len(images[0].Layers))
		for i, name := range images[0].Layers {
			layers[i] = dockerBlob(name)
		}
		return dockerBlob(images[0].Config), layers, nil
	}
	var idx v1.IndexManifest
	if err := f.metadata(blob{name: "index.json"}, &idx); err != nil {
		return blob{}, nil, err
	}
	if idx.SchemaVersion != 2 || len(idx.Manifests) != 1 || !idx.Manifests[0].MediaType.IsImage() {
		return blob{}, nil, errors.New("export exactly one OCI image for one platform")
	}
	entry, err := f.descriptor(idx.Manifests[0])
	if err != nil {
		return blob{}, nil, err
	}
	var manifest v1.Manifest
	if err := f.metadata(entry, &manifest); err != nil {
		return blob{}, nil, err
	}
	if manifest.SchemaVersion != 2 || !manifest.Config.MediaType.IsConfig() || len(manifest.Layers) > maxLayers {
		return blob{}, nil, errors.New("unsupported OCI manifest")
	}
	layers := make([]blob, len(manifest.Layers))
	for i, desc := range manifest.Layers {
		if !desc.MediaType.IsLayer() {
			return blob{}, nil, fmt.Errorf("unsupported layer type %s", desc.MediaType)
		}
		layers[i], err = f.descriptor(desc)
		if err != nil {
			return blob{}, nil, err
		}
	}
	config, err := f.descriptor(manifest.Config)
	return config, layers, err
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
		return nil, errors.New("image exceeds 2 GiB of expanded layers")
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

// Inventory is the result of a scan. The platform is the one the image config
// names, or nil if it names none.
type Inventory struct {
	SBOM     []byte
	Platform *sboms.Platform
	Coverage coverage.Report
}

// Scan reads the layers in manifest order and composes them top to bottom,
// just as the native image cataloger does. No partial SBOM is returned.
func Scan(ctx context.Context, src io.ReaderAt, size int64, name, version string, progress func(int, int)) (*Inventory, error) {
	f, err := index(src, size)
	if err != nil {
		return nil, err
	}
	config, layers, err := f.manifest()
	if err != nil {
		return nil, err
	}
	var cfg v1.ConfigFile
	if err := f.metadata(config, &cfg); err != nil {
		return nil, err
	}
	if cfg.OS != "linux" || cfg.RootFS.Type != "layers" || len(layers) == 0 || len(layers) != len(cfg.RootFS.DiffIDs) {
		return nil, errors.New("expected a Linux image with matching configuration and 1–256 layers")
	}
	remaining := int64(maxExpanded)
	all := make([]*catalog.LayerSummary, len(layers))
	for i, b := range layers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if progress != nil {
			progress(i+1, len(layers))
		}
		summary, err := scanLayer(ctx, f[b.name], b.digest, cfg.RootFS.DiffIDs[i], &remaining)
		if err != nil {
			return nil, fmt.Errorf("layer %d: %w", i+1, err)
		}
		all[len(all)-1-i] = summary
	}
	document, report, err := catalog.Compose(all, catalog.ComposeOptions{
		SourceName:        name,
		SourceType:        "container",
		ToolVersion:       version,
		FailOnUnsupported: true,
	})
	if err != nil {
		return nil, err
	}
	return &Inventory{SBOM: document, Platform: sboms.PlatformOf(cfg.Platform()), Coverage: report}, nil
}
