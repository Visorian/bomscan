package oci

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/Visorian/bomscan/engine/internal/cachefs"
	"github.com/Visorian/bomscan/engine/internal/sboms"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// Store caches verified OCI blobs shared by all pulled images.
type Store struct {
	Root string
}

type storeImage struct {
	v1.Image
	blobsDir string
}

func (i storeImage) BlobsDir() string { return i.blobsDir }

// ResolveWarmBase checks for a cached build base. Only tags need a registry
// request. A failed HEAD leaves resolution to the worker.
func (s Store) ResolveWarmBase(ctx context.Context, reference string, platform v1.Platform) (v1.Image, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	ref, err := name.ParseReference(reference)
	if err != nil {
		return nil, false, fmt.Errorf("image reference: %w", err)
	}
	var hash v1.Hash
	if pinned, ok := ref.(name.Digest); ok {
		hash, err = v1.NewHash(pinned.DigestStr())
		if err != nil {
			return nil, false, err
		}
	} else {
		desc, err := remote.Head(ref, sharedPlatformRemoteOptions(ctx, platform)...)
		if err != nil {
			return nil, false, ctx.Err()
		}
		hash = desc.Digest
	}
	if img, err := s.baseImage(ctx, hash, platform); !errors.Is(err, os.ErrNotExist) {
		return img, err == nil, err
	}
	selection, err := s.selectionPath(hash, platform)
	if err != nil {
		return nil, false, err
	}
	data, err := os.ReadFile(selection)
	if err == nil {
		selected, err := v1.NewHash(string(bytes.TrimSpace(data)))
		if err != nil {
			return nil, false, fmt.Errorf("cached base selection %s: %w", selection, err)
		}
		if img, err := s.baseImage(ctx, selected, platform); !errors.Is(err, os.ErrNotExist) {
			return img, err == nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	return nil, false, nil
}

// Pull resolves the reference for the requested platform and returns a local image.
// Tags are resolved on every call; only immutable content is reused.
func (s Store) Pull(ctx context.Context, reference string, platform v1.Platform) (v1.Image, error) {
	return s.pull(ctx, reference, platform, false)
}

func (s Store) pull(ctx context.Context, reference string, platform v1.Platform, reuse bool) (v1.Image, error) {
	_, commit, err := s.open(ctx, reference, platform, reuse)
	if err != nil {
		return nil, err
	}
	return commit(ctx)
}

// open resolves an image whose missing layers download when they are read.
// commit downloads any others and publishes the image to the cache.
func (s Store) open(ctx context.Context, reference string, platform v1.Platform, reuse bool) (_ v1.Image, commit func(context.Context) (v1.Image, error), _ error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	ref, err := name.ParseReference(reference)
	if err != nil {
		return nil, nil, fmt.Errorf("image reference: %w", err)
	}
	cached := func(img v1.Image, selection string) (v1.Image, func(context.Context) (v1.Image, error), error) {
		return img, func(ctx context.Context) (v1.Image, error) { return selectedBase(ctx, selection, img) }, nil
	}
	var selection string
	if pinned, ok := ref.(name.Digest); ok && reuse {
		hash, err := v1.NewHash(pinned.DigestStr())
		if err != nil {
			return nil, nil, err
		}
		if img, err := s.baseImage(ctx, hash, platform); err == nil {
			return cached(img, "")
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, nil, err
		}
		selection, err = s.selectionPath(hash, platform)
		if err != nil {
			return nil, nil, err
		}
		data, err := os.ReadFile(selection)
		if err == nil {
			selected, err := v1.NewHash(string(bytes.TrimSpace(data)))
			if err != nil {
				return nil, nil, fmt.Errorf("cached base selection %s: %w", selection, err)
			}
			if img, err := s.baseImage(ctx, selected, platform); err == nil {
				return cached(img, "")
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, nil, err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, nil, err
		}
	}
	root, err := remote.Get(ref, sharedPlatformRemoteOptions(ctx, platform)...)
	if err != nil {
		return nil, nil, fmt.Errorf("pull %s: %w", reference, err)
	}
	img, err := platformImage(root, platform)
	if err != nil {
		return nil, nil, fmt.Errorf("pull %s: %w", reference, err)
	}
	if reuse {
		// HEAD returns the index digest. Record the platform image selected
		// from this same response, even when the reference was a tag.
		if selection == "" && root.MediaType.IsIndex() {
			selection, err = s.selectionPath(root.Digest, platform)
			if err != nil {
				return nil, nil, err
			}
		}
		digest, err := img.Digest()
		if err != nil {
			return nil, nil, err
		}
		if local, err := s.baseImage(ctx, digest, platform); err == nil {
			return cached(local, selection)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, nil, err
		}
	}
	if err := s.checkConfig(ctx, img, platform); err != nil {
		return nil, nil, err
	}
	return streamedImage{img, s, ctx}, func(ctx context.Context) (v1.Image, error) {
		dir, err := s.CacheLayout(ctx, img, platform)
		if err != nil {
			return nil, err
		}
		digest, err := img.Digest()
		if err != nil {
			return nil, err
		}
		local, err := layout.Path(dir).Image(digest)
		if err != nil {
			return nil, err
		}
		return selectedBase(ctx, selection, storeImage{Image: local, blobsDir: filepath.Join(s.Root, "blobs")})
	}, nil
}

// platformImage returns the image that root itself is or selects for platform.
func platformImage(root *remote.Descriptor, platform v1.Platform) (v1.Image, error) {
	img, err := root.Image()
	if err == nil || !root.MediaType.IsIndex() {
		return img, err
	}
	idx, idxErr := root.ImageIndex()
	if idxErr != nil {
		return nil, err
	}
	manifest, idxErr := idx.IndexManifest()
	if idxErr != nil {
		return nil, err
	}
	for _, child := range manifest.Manifests {
		if child.Platform == nil || child.Platform.Satisfies(platform) {
			return nil, err
		}
	}
	return nil, sboms.PlatformMismatch(err, nil, platform)
}

// streamedImage stores its layers while they are read.
type streamedImage struct {
	v1.Image
	store Store
	ctx   context.Context
}

func (i streamedImage) Layers() ([]v1.Layer, error) {
	manifest, err := i.Manifest()
	if err != nil {
		return nil, err
	}
	layers, err := i.Image.Layers()
	if err != nil {
		return nil, err
	}
	if len(layers) != len(manifest.Layers) {
		return nil, errors.New("image layer count differs from manifest")
	}
	result := make([]v1.Layer, len(layers))
	for n, layer := range layers {
		result[n] = streamedLayer{layer, i, manifest.Layers[n]}
	}
	return result, nil
}

type streamedLayer struct {
	v1.Layer
	image streamedImage
	desc  v1.Descriptor
}

func (l streamedLayer) Compressed() (io.ReadCloser, error) {
	return l.image.store.stream(l.image.ctx, l.desc, l.Layer.Compressed)
}

// Cache the verified config even for SBOM-only scans. Subsequent requests
// still resolve mutable tags and check the platform before any catalog hit.
func (s Store) checkConfig(ctx context.Context, img v1.Image, platform v1.Platform) error {
	manifest, err := img.Manifest()
	if err != nil {
		return err
	}
	if err := s.put(ctx, manifest.Config, func() (io.ReadCloser, error) {
		config, err := img.RawConfigFile()
		if err != nil {
			return nil, err
		}
		return io.NopCloser(bytes.NewReader(config)), nil
	}); err != nil {
		return err
	}
	config, err := os.ReadFile(filepath.Join(s.Root, "blobs", manifest.Config.Digest.Algorithm, manifest.Config.Digest.Hex))
	if err != nil {
		return err
	}
	cfg, err := v1.ParseConfigFile(bytes.NewReader(config))
	if err != nil {
		return err
	}
	return sboms.CheckPlatform(cfg, platform)
}

// CacheLayout verifies and stores the selected image, returning its OCI
// layout for read-only consumers. It never resolves a mutable reference again.
func (s Store) CacheLayout(ctx context.Context, img v1.Image, platform v1.Platform) (string, error) {
	if err := s.checkConfig(ctx, img, platform); err != nil {
		return "", err
	}
	manifest, err := img.Manifest()
	if err != nil {
		return "", err
	}
	layers, err := img.Layers()
	if err != nil {
		return "", err
	}
	if err := s.layers(ctx, manifest.Layers, layers); err != nil {
		return "", err
	}
	digest, err := img.Digest()
	if err != nil {
		return "", err
	}
	raw, err := img.RawManifest()
	if err != nil {
		return "", err
	}
	mediaType, err := img.MediaType()
	if err != nil {
		return "", err
	}
	desc := v1.Descriptor{Digest: digest, Size: int64(len(raw)), MediaType: mediaType, Platform: &platform}
	if err := s.put(ctx, desc, func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(raw)), nil
	}); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	dir := filepath.Join(s.Root, "images", digest.Algorithm, digest.Hex)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}
	if err := os.Symlink("../../../blobs", filepath.Join(dir, "blobs")); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	if err := cachefs.WriteFile(filepath.Join(dir, "oci-layout"), []byte("{\"imageLayoutVersion\":\"1.0.0\"}\n"), 0644); err != nil {
		return "", err
	}
	index := v1.IndexManifest{SchemaVersion: 2, MediaType: types.OCIImageIndex, Manifests: []v1.Descriptor{desc}}
	data, err := json.Marshal(index)
	if err != nil {
		return "", err
	}
	if err := cachefs.WriteFile(filepath.Join(dir, "index.json"), data, 0644); err != nil {
		return "", err
	}
	return dir, nil
}

// ResolveRemote resolves a registry reference to its platform-specific remote
// image without downloading any layer blobs yet, letting layer-native
// catalogers download only uncached layers on demand.
func (s Store) ResolveRemote(ctx context.Context, reference string, platform v1.Platform) (v1.Image, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ref, err := name.ParseReference(reference)
	if err != nil {
		return nil, fmt.Errorf("image reference: %w", err)
	}
	if pinned, ok := ref.(name.Digest); ok {
		hash, err := v1.NewHash(pinned.DigestStr())
		if err != nil {
			return nil, err
		}
		if img, err := s.baseImage(ctx, hash, platform); !errors.Is(err, os.ErrNotExist) {
			return img, err
		}
		if selPath, err := s.selectionPath(hash, platform); err == nil {
			if data, err := os.ReadFile(selPath); err == nil {
				if selected, err := v1.NewHash(string(bytes.TrimSpace(data))); err == nil {
					if img, err := s.baseImage(ctx, selected, platform); !errors.Is(err, os.ErrNotExist) {
						return img, err
					}
				}
			}
		}
	}
	root, err := remote.Get(ref, sharedPlatformRemoteOptions(ctx, platform)...)
	if err != nil {
		return nil, fmt.Errorf("pull %s: %w", reference, err)
	}
	img, err := platformImage(root, platform)
	if err != nil {
		return nil, fmt.Errorf("pull %s: %w", reference, err)
	}
	digest, err := img.Digest()
	if err == nil {
		if local, localErr := s.baseImage(ctx, digest, platform); localErr == nil {
			return local, nil
		}
	}
	if err := s.checkConfig(ctx, img, platform); err != nil {
		return nil, err
	}
	return img, nil
}

// EnsureLayer downloads and verifies a single layer blob into the local blob
// store if not already present, returning its local blob path.
func (s Store) EnsureLayer(ctx context.Context, desc v1.Descriptor, layer v1.Layer) (string, error) {
	if err := s.put(ctx, desc, layer.Compressed); err != nil {
		return "", err
	}
	return filepath.Join(s.Root, "blobs", desc.Digest.Algorithm, desc.Digest.Hex), nil
}

func (s Store) layers(ctx context.Context, descriptors []v1.Descriptor, layers []v1.Layer) error {
	if len(descriptors) != len(layers) {
		return errors.New("image layer count differs from manifest")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan int)
	var workers sync.WaitGroup
	var once sync.Once
	var firstErr error
	for range min(8, len(layers)) {
		workers.Go(func() {
			for i := range jobs {
				if err := s.put(ctx, descriptors[i], layers[i].Compressed); err != nil {
					once.Do(func() { firstErr = err; cancel() })
				}
			}
		})
	}
	for i := range layers {
		select {
		case jobs <- i:
		case <-ctx.Done():
			close(jobs)
			workers.Wait()
			if firstErr != nil {
				return firstErr
			}
			return ctx.Err()
		}
	}
	close(jobs)
	workers.Wait()
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}

func (s Store) put(ctx context.Context, desc v1.Descriptor, open func() (io.ReadCloser, error)) error {
	if _, err := v1.NewHash(desc.Digest.String()); err != nil {
		return err
	}
	dir := filepath.Join(s.Root, "blobs", desc.Digest.Algorithm)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	path := filepath.Join(dir, desc.Digest.Hex)
	if info, err := os.Stat(path); err == nil {
		if info.Size() != desc.Size {
			return fmt.Errorf("blob %s failed integrity verification", desc.Digest)
		}
		if s.matchesVerifiedStamp(desc, info) {
			return ctx.Err()
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		if err := verify(ctx, f, desc); err != nil {
			return err
		}
		s.writeVerifiedStamp(ctx, desc, info)
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	r, err := s.download(ctx, desc, open)
	if err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, r)
	return cmp.Or(err, r.Close())
}

// stream returns a blob from the store, or downloads it while it is read.
func (s Store) stream(ctx context.Context, desc v1.Descriptor, open func() (io.ReadCloser, error)) (io.ReadCloser, error) {
	path := filepath.Join(s.Root, "blobs", desc.Digest.Algorithm, desc.Digest.Hex)
	if _, err := os.Stat(path); err == nil {
		if err := s.put(ctx, desc, open); err != nil {
			return nil, err
		}
		return os.Open(path)
	}
	return s.download(ctx, desc, open)
}

// A download enters the store on Close, after its reader reached the end and
// its size and digest match. Until then a caller must not trust its content.
type download struct {
	io.Reader
	source io.Closer
	hash   hash.Hash
	tmp    *os.File
	ctx    context.Context
	store  Store
	desc   v1.Descriptor
}

func (s Store) download(ctx context.Context, desc v1.Descriptor, open func() (io.ReadCloser, error)) (io.ReadCloser, error) {
	h, err := v1.Hasher(desc.Digest.Algorithm)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(s.Root, "blobs", desc.Digest.Algorithm)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	r, err := open()
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return nil, cmp.Or(err, r.Close())
	}
	reader := io.TeeReader(contextReader{ctx, r}, io.MultiWriter(h, tmp))
	return &download{Reader: reader, source: r, hash: h, tmp: tmp, ctx: ctx, store: s, desc: desc}, nil
}

func (d *download) Close() error {
	defer os.Remove(d.tmp.Name())
	defer d.source.Close()
	defer d.tmp.Close()
	if n, err := io.Copy(io.Discard, io.LimitReader(d, 1)); err != nil {
		return err
	} else if n != 0 {
		return errors.New("blob download was not read to its end")
	}
	size, err := d.tmp.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	if size != d.desc.Size || hex.EncodeToString(d.hash.Sum(nil)) != d.desc.Digest.Hex {
		return fmt.Errorf("blob %s failed integrity verification", d.desc.Digest)
	}
	if err := cmp.Or(d.tmp.Close(), d.ctx.Err()); err != nil {
		return err
	}
	path := filepath.Join(filepath.Dir(d.tmp.Name()), d.desc.Digest.Hex)
	if err := os.Rename(d.tmp.Name(), path); err != nil {
		return err
	}
	if info, err := os.Stat(path); err == nil {
		d.store.writeVerifiedStamp(d.ctx, d.desc, info)
	}
	return nil
}

func blobStatTuple(info os.FileInfo) (string, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", false
	}
	return strings.Join([]string{
		strconv.FormatUint(uint64(st.Dev), 10),
		strconv.FormatUint(st.Ino, 10),
		strconv.FormatInt(st.Size, 10),
		strconv.FormatInt(st.Mtim.Sec, 10),
		strconv.FormatInt(st.Mtim.Nsec, 10),
		strconv.FormatInt(st.Ctim.Sec, 10),
		strconv.FormatInt(st.Ctim.Nsec, 10),
	}, ":"), true
}

func (s Store) verifiedStampPath(desc v1.Descriptor) string {
	return filepath.Join(s.Root, "verified", desc.Digest.Algorithm, desc.Digest.Hex)
}

func (s Store) matchesVerifiedStamp(desc v1.Descriptor, info os.FileInfo) bool {
	want, ok := blobStatTuple(info)
	if !ok {
		return false
	}
	got, err := os.ReadFile(s.verifiedStampPath(desc))
	return err == nil && strings.TrimSpace(string(got)) == want
}

func (s Store) writeVerifiedStamp(ctx context.Context, desc v1.Descriptor, info os.FileInfo) {
	tuple, ok := blobStatTuple(info)
	if !ok {
		return
	}
	p := s.verifiedStampPath(desc)
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		return
	}
	_ = cachefs.WriteFile(p, []byte(tuple+"\n"), 0644)
}

func verify(ctx context.Context, reader io.Reader, desc v1.Descriptor) error {
	h, err := v1.Hasher(desc.Digest.Algorithm)
	if err != nil {
		return err
	}
	n, err := io.Copy(h, contextReader{ctx, reader})
	if err != nil {
		return err
	}
	if n != desc.Size || hex.EncodeToString(h.Sum(nil)) != desc.Digest.Hex {
		return fmt.Errorf("blob %s failed integrity verification", desc.Digest)
	}
	return ctx.Err()
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}
