package oci

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/Visorian/bomscan/engine/internal/rootfs"
)

type observedImage struct {
	v1.Image
	cancel context.CancelFunc
	read   *atomic.Int64
}

func (i observedImage) Layers() ([]v1.Layer, error) {
	layers, err := i.Image.Layers()
	if err != nil {
		return nil, err
	}
	for n, l := range layers {
		layers[n] = observedLayer{Layer: l, cancel: i.cancel, read: i.read}
	}
	return layers, nil
}

type observedLayer struct {
	v1.Layer
	cancel context.CancelFunc
	read   *atomic.Int64
}

func (l observedLayer) Compressed() (io.ReadCloser, error) {
	r, err := l.Layer.Compressed()
	if err != nil {
		return nil, err
	}
	return observedReader{ReadCloser: r, cancel: l.cancel, read: l.read}, nil
}

type observedReader struct {
	io.ReadCloser
	cancel context.CancelFunc
	read   *atomic.Int64
}

func (r observedReader) Read(data []byte) (int, error) {
	n, err := r.ReadCloser.Read(data)
	if n > 0 {
		r.read.Add(int64(n))
		r.cancel()
	}
	return n, err
}

func TestExportStopsAfterCancellation(t *testing.T) {
	data := make([]byte, 1<<20)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	t.Run("OCI layout copy", func(t *testing.T) {
		img := testImage(t, "amd64", string(data))
		layers, err := img.Layers()
		if err != nil {
			t.Fatal(err)
		}
		size, err := layers[0].Size()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var read atomic.Int64
		_, err = WriteLayout(ctx, filepath.Join(t.TempDir(), "oci"), observedImage{Image: img, cancel: cancel, read: &read})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("layout copy ignored cancellation: %v", err)
		}
		if read.Load() >= size {
			t.Fatal("layout copied the entire blob after cancellation")
		}
	})
}

func TestRegistryPullCachesVerifiedPlatformImage(t *testing.T) {
	ctx := context.Background()
	var blobReads atomic.Int64
	handler := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/blobs/") {
			blobReads.Add(1)
		}
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	ref, err := name.NewTag(strings.TrimPrefix(server.URL, "http://") + "/test/image:production")
	if err != nil {
		t.Fatal(err)
	}
	amd64 := testImage(t, "amd64", "amd64 production")
	arm64 := testImage(t, "arm64", "arm64 production")
	index := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: amd64, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: arm64, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
	)
	if err := remote.WriteIndex(ref, index); err != nil {
		t.Fatal(err)
	}
	store := Store{Root: t.TempDir()}
	platform := v1.Platform{OS: "linux", Architecture: "arm64"}
	img, err := store.Pull(ctx, ref.Name(), platform)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	want, err := arm64.Digest()
	if err != nil || digest != want {
		t.Fatalf("selected %s instead of arm64 image %s: %v", digest, want, err)
	}
	firstReads := blobReads.Load()
	if _, err := store.Pull(ctx, ref.Name(), platform); err != nil {
		t.Fatal(err)
	}
	if blobReads.Load() != firstReads {
		t.Fatalf("re-downloaded cached image layers: %d blob reads", blobReads.Load()-firstReads)
	}
	if err := remote.Write(ref, testImage(t, "arm64", "updated production")); err != nil {
		t.Fatal(err)
	}
	updated, err := store.Pull(ctx, ref.Name(), platform)
	if err != nil {
		t.Fatal(err)
	}
	updatedDigest, err := updated.Digest()
	if err != nil || updatedDigest == digest {
		t.Fatalf("mutable tag reused stale content: %s, %v", updatedDigest, err)
	}
	manifest, err := updated.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(store.Root, "blobs", manifest.Layers[0].Digest.Algorithm, manifest.Layers[0].Digest.Hex)
	if err := os.WriteFile(badPath, []byte("corrupted"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pull(ctx, ref.Name(), platform); err == nil || !strings.Contains(err.Error(), "integrity") {
		t.Fatalf("corrupt cached blob was accepted: %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := store.Pull(cancelled, ref.Name(), platform); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled pull: %v", err)
	}
}

func TestCorruptDownloadIsNotPublished(t *testing.T) {
	img := testImage(t, "amd64", "production")
	manifest, err := img.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	handler := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	var corrupt atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if corrupt.Load() && r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/blobs/"+manifest.Layers[0].Digest.String()) {
			_, _ = w.Write([]byte("invalid blob"))
			return
		}
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	ref, err := name.NewTag(strings.TrimPrefix(server.URL, "http://") + "/corrupt/image:production")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatal(err)
	}
	corrupt.Store(true)
	store := Store{Root: t.TempDir()}
	if _, err := store.Pull(context.Background(), ref.Name(), v1.Platform{OS: "linux", Architecture: "amd64"}); err == nil {
		t.Fatal("corrupt download succeeded")
	}
	if _, err := os.Stat(filepath.Join(store.Root, "images")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed pull published complete image metadata: %v", err)
	}
}

func TestOpenBaseStoresLayersWhileTheyAreUnpacked(t *testing.T) {
	var layers []v1.Layer
	for _, name := range []string{"first", "second", "third"} {
		layers = append(layers, testLayer(t, name, name))
	}
	img, err := mutate.AppendLayers(testImage(t, "amd64", "production"), layers...)
	if err != nil {
		t.Fatal(err)
	}
	last, err := layers[2].Digest()
	if err != nil {
		t.Fatal(err)
	}
	valid, err := layers[2].Compressed()
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := io.ReadAll(valid)
	if err != nil {
		t.Fatal(err)
	}
	wrong[9]++ // The gzip header's operating system does not affect decompression.
	handler := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	var corrupt atomic.Bool
	var reads atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/blobs/") {
			reads.Add(1)
			if corrupt.Load() && strings.HasSuffix(r.URL.Path, last.String()) {
				_, _ = w.Write(wrong)
				return
			}
		}
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	ref, err := name.NewTag(strings.TrimPrefix(server.URL, "http://") + "/bases/streamed:production")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatal(err)
	}
	platform := v1.Platform{OS: "linux", Architecture: "amd64"}
	store := Store{Root: t.TempDir()}

	// A valid archive with the wrong digest unpacks, but must not be accepted.
	corrupt.Store(true)
	base, _, err := store.OpenBase(t.Context(), ref.Name(), platform)
	if err != nil {
		t.Fatal(err)
	}
	if err := rootfs.Unpack(t.Context(), t.TempDir(), base); err == nil || !strings.Contains(err.Error(), "verif") {
		t.Fatalf("unpacked a corrupt layer: %v", err)
	}
	blob := filepath.Join(store.Root, "blobs", last.Algorithm, last.Hex)
	if _, err := os.Stat(blob); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stored a corrupt layer: %v", err)
	}
	if leftovers, err := filepath.Glob(filepath.Join(filepath.Dir(blob), ".download-*")); err != nil || len(leftovers) > 0 {
		t.Fatalf("partial downloads remain: %v, %v", leftovers, err)
	}

	corrupt.Store(false)
	base, commit, err := store.OpenBase(t.Context(), ref.Name(), platform)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := rootfs.Unpack(t.Context(), root, base); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(root, "third")); err != nil || string(data) != "third" {
		t.Fatalf("unpacked %q: %v", data, err)
	}
	before := reads.Load()
	committed, err := commit(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if reads.Load() != before {
		t.Fatalf("commit downloaded %d blobs again", reads.Load()-before)
	}
	digest, err := committed.Digest()
	if err != nil {
		t.Fatal(err)
	}
	server.Close()
	if _, err := store.ResolveBase(t.Context(), ref.Context().Digest(digest.String()).Name(), platform); err != nil {
		t.Fatalf("committed base is not available offline: %v", err)
	}
}

func TestBuildBasesResolvePinnedPlatformsOffline(t *testing.T) {
	server := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	defer server.Close()
	ref, err := name.NewTag(strings.TrimPrefix(server.URL, "http://") + "/bases/runtime:production")
	if err != nil {
		t.Fatal(err)
	}
	amd64 := testImage(t, "amd64", "amd64 runtime")
	arm64 := testImage(t, "arm64", "arm64 runtime")
	index := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: amd64, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: arm64, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
	)
	if err := remote.WriteIndex(ref, index); err != nil {
		t.Fatal(err)
	}
	rootDigest, err := index.Digest()
	if err != nil {
		t.Fatal(err)
	}
	pinned := ref.Context().Digest(rootDigest.String()).Name()
	store := Store{Root: t.TempDir()}
	for _, arch := range []string{"amd64", "arm64"} {
		if _, err := store.ResolveBase(t.Context(), pinned, v1.Platform{OS: "linux", Architecture: arch}); err != nil {
			t.Fatal(err)
		}
	}
	platform := v1.Platform{OS: "linux", Architecture: "arm64"}
	first, err := store.ResolveBase(t.Context(), ref.Name(), platform)
	if err != nil {
		t.Fatal(err)
	}
	firstDigest, err := first.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, testImage(t, "arm64", "updated runtime")); err != nil {
		t.Fatal(err)
	}
	updated, err := store.ResolveBase(t.Context(), ref.Name(), platform)
	if err != nil {
		t.Fatal(err)
	}
	updatedDigest, err := updated.Digest()
	if err != nil || updatedDigest == firstDigest {
		t.Fatalf("build reused stale tag: %s, %v", updatedDigest, err)
	}

	server.Close()
	for _, image := range []v1.Image{amd64, arm64} {
		cfg, err := image.ConfigFile()
		if err != nil {
			t.Fatal(err)
		}
		platform := v1.Platform{OS: cfg.OS, Architecture: cfg.Architecture}
		want, err := image.Digest()
		if err != nil {
			t.Fatal(err)
		}
		for _, reference := range []string{pinned, ref.Context().Digest(want.String()).Name()} {
			local, err := store.ResolveBase(t.Context(), reference, platform)
			if err != nil {
				t.Fatalf("offline %s: %v", reference, err)
			}
			got, err := local.Digest()
			if err != nil || got != want {
				t.Fatalf("offline platform %s resolved %s instead of %s: %v", platform, got, want, err)
			}
		}
	}
	armDigest, err := arm64.Digest()
	if err != nil {
		t.Fatal(err)
	}
	armReference := ref.Context().Digest(armDigest.String()).Name()
	if _, err := store.ResolveBase(t.Context(), armReference, v1.Platform{OS: "linux", Architecture: "amd64"}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("accepted cached wrong-platform manifest: %v", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := store.ResolveBase(cancelled, pinned, platform); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled local resolution: %v", err)
	}
	if err := os.RemoveAll(filepath.Join(store.Root, "images", armDigest.Algorithm, armDigest.Hex)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err := store.ResolveBase(ctx, pinned, platform); err == nil {
		t.Fatal("index selection survived deletion of the cached image")
	}
}

func testLayer(t *testing.T, name, content string) v1.Layer {
	t.Helper()
	var buffer bytes.Buffer
	tw := tar.NewWriter(&buffer)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Uid: os.Getuid(), Gid: os.Getgid(), Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(tw, content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(buffer.Bytes())), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return layer
}

func testImage(t *testing.T, arch, content string) v1.Image {
	t.Helper()
	img, err := mutate.AppendLayers(empty.Image, testLayer(t, "runtime", content))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Architecture, cfg.OS = arch, "linux"
	img, err = mutate.ConfigFile(img, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return img
}
