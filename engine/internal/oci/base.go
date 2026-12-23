package oci

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Visorian/bomscan/engine/internal/cachefs"
	"github.com/Visorian/bomscan/engine/internal/errcode"
	"github.com/Visorian/bomscan/engine/internal/sboms"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/layout"
)

// ResolveBase reuses verified local content for builds. Tags still resolve at
// the registry; cached digest references require no network access. The local
// image and unpacked build snapshots share the same cache trust boundary.
func (s Store) ResolveBase(ctx context.Context, reference string, platform v1.Platform) (v1.Image, error) {
	return s.pull(ctx, reference, platform, true)
}

// OpenBase is ResolveBase for a caller that unpacks the image right away. The
// image downloads missing layers while they are read. Call commit afterwards to
// publish it to the cache.
func (s Store) OpenBase(ctx context.Context, reference string, platform v1.Platform) (img v1.Image, commit func(context.Context) (v1.Image, error), err error) {
	return s.open(ctx, reference, platform, true)
}

func (s Store) baseImage(ctx context.Context, digest v1.Hash, platform v1.Platform) (v1.Image, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir := filepath.Join(s.Root, "images", digest.Algorithm, digest.Hex)
	img, err := layout.Path(dir).Image(digest)
	if err != nil {
		return nil, err
	}
	actual, err := img.Digest()
	if err != nil {
		return nil, err
	}
	if actual != digest {
		return nil, fmt.Errorf("cached base manifest %s failed integrity verification", digest)
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		return nil, err
	}
	if err := checkPlatform(cfg, platform); err != nil {
		return nil, err
	}
	manifest, err := img.Manifest()
	if err != nil {
		return nil, err
	}
	for _, layer := range manifest.Layers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, err := os.Stat(filepath.Join(s.Root, "blobs", layer.Digest.Algorithm, layer.Digest.Hex)); err != nil {
			return nil, err
		}
	}
	return storeImage{Image: img, blobsDir: filepath.Join(s.Root, "blobs")}, nil
}

func checkPlatform(cfg *v1.ConfigFile, platform v1.Platform) error {
	if cfg.OS != platform.OS || cfg.Architecture != platform.Architecture ||
		(platform.Variant != "" && cfg.Variant != "" && cfg.Variant != platform.Variant) {
		return platformMismatch(
			fmt.Errorf("image platform %s/%s/%s does not match %s", cfg.OS, cfg.Architecture, cfg.Variant, platform.String()),
			&v1.Platform{OS: cfg.OS, Architecture: cfg.Architecture, Variant: cfg.Variant}, platform)
	}
	return nil
}

// platformMismatch adds the platform an image reports, so a caller can ask for
// that one. An index without a match reports none.
func platformMismatch(err error, reported *v1.Platform, requested v1.Platform) error {
	return &errcode.Failure{
		Code: errcode.PlatformMismatch,
		Err:  err,
		Details: struct {
			Platform  *sboms.Platform `json:"platform,omitempty"`
			Requested *sboms.Platform `json:"requested,omitempty"`
		}{sboms.PlatformOf(reported), sboms.PlatformOf(&requested)},
	}
}

func (s Store) selectionPath(root v1.Hash, platform v1.Platform) (string, error) {
	data, err := json.Marshal(platform)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(data)
	return filepath.Join(s.Root, "base-selections", root.Algorithm, root.Hex, hex.EncodeToString(hash[:])), nil
}

func selectedBase(ctx context.Context, selection string, img v1.Image) (v1.Image, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if selection == "" {
		return img, nil
	}
	digest, err := img.Digest()
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(selection)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	if err := cachefs.WriteFile(selection, []byte(digest.String()+"\n"), 0644); err != nil {
		return nil, err
	}
	return img, nil
}
