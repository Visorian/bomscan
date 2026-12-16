package oci

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

type blobDirImage interface {
	BlobsDir() string
}

// WriteLayout writes an image to a new OCI layout without changing its manifest.
// When img is backed by a local Store on the same filesystem, immutable blobs
// are hardlinked instead of byte-copied (falling back to copying on EXDEV).
func WriteLayout(ctx context.Context, directory string, img v1.Image) (v1.Hash, error) {
	if err := ctx.Err(); err != nil {
		return v1.Hash{}, err
	}
	if _, err := os.Lstat(directory); err == nil {
		return v1.Hash{}, fmt.Errorf("OCI output already exists: %s", directory)
	} else if !errors.Is(err, os.ErrNotExist) {
		return v1.Hash{}, err
	}
	if bi, ok := img.(blobDirImage); ok {
		digest, err := writeLayoutHardlinked(ctx, directory, img, bi.BlobsDir())
		if err == nil {
			return digest, nil
		}
		_ = os.RemoveAll(directory)
		if ctx.Err() != nil {
			return v1.Hash{}, ctx.Err()
		}
	}
	p, err := layout.Write(directory, empty.Index)
	if err != nil {
		return v1.Hash{}, err
	}
	if err := p.AppendImage(cancellableImage{Image: img, ctx: ctx}); err != nil {
		return v1.Hash{}, err
	}
	if err := ctx.Err(); err != nil {
		return v1.Hash{}, err
	}
	return img.Digest()
}

func writeLayoutHardlinked(ctx context.Context, directory string, img v1.Image, blobsDir string) (v1.Hash, error) {
	manifest, err := img.Manifest()
	if err != nil {
		return v1.Hash{}, err
	}
	rawManifest, err := img.RawManifest()
	if err != nil {
		return v1.Hash{}, err
	}
	digest, err := img.Digest()
	if err != nil {
		return v1.Hash{}, err
	}
	mediaType, err := img.MediaType()
	if err != nil {
		return v1.Hash{}, err
	}
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return v1.Hash{}, err
	}
	linkOrCopyBlob := func(h v1.Hash) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		src := filepath.Join(blobsDir, h.Algorithm, h.Hex)
		dstDir := filepath.Join(directory, "blobs", h.Algorithm)
		if err := os.MkdirAll(dstDir, 0o755); err != nil {
			return err
		}
		dst := filepath.Join(dstDir, h.Hex)
		if _, err := os.Lstat(dst); err == nil {
			return nil
		}
		if err := os.Link(src, dst); err == nil {
			return nil
		}
		// Fallback to copy (e.g. cross-device output directory).
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, contextReader{ctx, in})
		return errors.Join(copyErr, out.Close())
	}

	if err := linkOrCopyBlob(manifest.Config.Digest); err != nil {
		return v1.Hash{}, err
	}
	for _, layer := range manifest.Layers {
		if err := linkOrCopyBlob(layer.Digest); err != nil {
			return v1.Hash{}, err
		}
	}
	manifestDir := filepath.Join(directory, "blobs", digest.Algorithm)
	if err := os.MkdirAll(manifestDir, 0o755); err != nil {
		return v1.Hash{}, err
	}
	manifestPath := filepath.Join(manifestDir, digest.Hex)
	if err := os.WriteFile(manifestPath, rawManifest, 0o644); err != nil {
		return v1.Hash{}, err
	}
	if err := os.WriteFile(filepath.Join(directory, "oci-layout"), []byte("{\"imageLayoutVersion\":\"1.0.0\"}\n"), 0o644); err != nil {
		return v1.Hash{}, err
	}
	desc := v1.Descriptor{
		MediaType: mediaType,
		Size:      int64(len(rawManifest)),
		Digest:    digest,
	}
	if cfg, err := img.ConfigFile(); err == nil && (cfg.OS != "" || cfg.Architecture != "") {
		desc.Platform = &v1.Platform{OS: cfg.OS, Architecture: cfg.Architecture, Variant: cfg.Variant}
	}
	index := v1.IndexManifest{
		SchemaVersion: 2,
		MediaType:     types.OCIImageIndex,
		Manifests:     []v1.Descriptor{desc},
	}
	indexBytes, err := json.Marshal(index)
	if err != nil {
		return v1.Hash{}, err
	}
	if err := os.WriteFile(filepath.Join(directory, "index.json"), indexBytes, 0o644); err != nil {
		return v1.Hash{}, err
	}
	return digest, ctx.Err()
}

// layout.AppendImage has no context option; wrap its layer readers so copying a
// large local image is cancellable without changing image metadata or digests.
type cancellableImage struct {
	v1.Image
	ctx context.Context
}

func (i cancellableImage) Layers() ([]v1.Layer, error) {
	layers, err := i.Image.Layers()
	if err != nil {
		return nil, err
	}
	wrapped := make([]v1.Layer, len(layers))
	for n, layer := range layers {
		wrapped[n] = cancellableLayer{Layer: layer, ctx: i.ctx}
	}
	return wrapped, nil
}

type cancellableLayer struct {
	v1.Layer
	ctx context.Context
}

func (l cancellableLayer) Compressed() (io.ReadCloser, error) {
	if err := l.ctx.Err(); err != nil {
		return nil, err
	}
	r, err := l.Layer.Compressed()
	if err != nil {
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{contextReader{l.ctx, r}, r}, nil
}
