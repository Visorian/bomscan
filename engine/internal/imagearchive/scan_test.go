package imagearchive

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/catalog"
	"github.com/Visorian/bomscan/engine/internal/errcode"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/klauspost/compress/zstd"
)

type contents map[string][]byte

func tarBytes(t *testing.T, files contents) []byte {
	t.Helper()
	var result bytes.Buffer
	tw := tar.NewWriter(&result)
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return result.Bytes()
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func digest(t *testing.T, data []byte) v1.Hash {
	t.Helper()
	hash, _, err := v1.SHA256(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func (f contents) addBlob(t *testing.T, media types.MediaType, data []byte) v1.Descriptor {
	t.Helper()
	hash := digest(t, data)
	f["blobs/sha256/"+hash.Hex] = data
	return v1.Descriptor{MediaType: media, Size: int64(len(data)), Digest: hash}
}

func TestArchiveParityAndIntegrity(t *testing.T) {
	const pkg = "app/node_modules/demo/package.json"
	base := tarBytes(t, contents{
		"app/main.mjs":                          []byte("const exported = true;"),
		pkg:                                     []byte(`{"name":"demo","version":"1.0.0"}`),
		"app/node_modules/removed/package.json": []byte(`{"name":"removed","version":"0.1.0"}`),
	})
	top := tarBytes(t, contents{
		"app/main.mjs.map":             []byte(`{"version":3,"sources":["../node_modules/.bun/nested@1.2.3/node_modules/nested/index.js"],"mappings":"AAAA"}`),
		pkg:                            []byte(`{"name":"demo","version":"2.0.0"}`),
		"app/node_modules/.wh.removed": nil,
	})
	config := encode(t, v1.ConfigFile{
		OS: "linux", Architecture: "amd64",
		RootFS: v1.RootFS{Type: "layers", DiffIDs: []v1.Hash{digest(t, base), digest(t, top)}},
	})
	docker := contents{
		"base/layer.tar": base,
		"top/layer.tar":  top,
		"config.json":    config,
		"manifest.json":  []byte(`[{"Config":"config.json","Layers":["base/layer.tar","top/layer.tar"]}]`),
	}
	var gz bytes.Buffer
	g := gzip.NewWriter(&gz)
	if _, err := g.Write(base); err != nil {
		t.Fatal(err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	z, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	oci := contents{"oci-layout": []byte(`{"imageLayoutVersion":"1.0.0"}`)}
	manifest := v1.Manifest{
		SchemaVersion: 2,
		Config:        oci.addBlob(t, types.OCIConfigJSON, config),
		Layers: []v1.Descriptor{
			oci.addBlob(t, types.OCILayer, gz.Bytes()),
			oci.addBlob(t, types.OCILayerZStd, z.EncodeAll(top, nil)),
		},
	}
	image := oci.addBlob(t, types.OCIManifestSchema1, encode(t, manifest))
	oci["index.json"] = encode(t, v1.IndexManifest{SchemaVersion: 2, Manifests: []v1.Descriptor{image}})

	run := func(t *testing.T, body []byte) []byte {
		t.Helper()
		var events [][2]int
		result, err := Scan(t.Context(), bytes.NewReader(body), int64(len(body)), Options{Name: "demo", Version: "test", Progress: func(n, total int) {
			events = append(events, [2]int{n, total})
		}})
		if err != nil {
			t.Fatal(err)
		}
		if platform := result.Platform; platform == nil || platform.OS != "linux" || platform.Architecture != "amd64" {
			t.Fatalf("expected the config's platform, got %+v", platform)
		}
		if !result.Coverage.Complete {
			t.Fatalf("a scan without gaps is incomplete: %+v", result.Coverage)
		}
		if !slices.Equal(events, [][2]int{{1, 2}, {2, 2}}) {
			t.Fatalf("progress = %v", events)
		}
		return result.SBOM
	}
	dockerBody := tarBytes(t, docker)
	got := run(t, dockerBody)
	if !bytes.Equal(got, run(t, tarBytes(t, oci))) {
		t.Fatal("the Docker and OCI SBOMs differ")
	}
	var bom catalog.BOM
	if err := json.Unmarshal(got, &bom); err != nil {
		t.Fatal(err)
	}
	if len(bom.Components) != 2 || bom.Components[0].PURL != "pkg:npm/demo@2.0.0" || bom.Components[1].PURL != "pkg:npm/nested@1.2.3" {
		t.Fatalf("wrong visible packages: %s", got)
	}

	reject := func(t *testing.T, data []byte, want string) {
		t.Helper()
		got, err := Scan(t.Context(), bytes.NewReader(data), int64(len(data)), Options{})
		if got != nil || err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q without a partial result, got %v", want, err)
		}
	}
	reject(t, dockerBody[:len(dockerBody)-1], "unexpected EOF")
	reject(t, dockerBody[:len(dockerBody)-512], "unexpected EOF")
	// Flip the gzip timestamp. The contents and gzip CRC still match, but
	// the compressed bytes are no longer the ones identified by the manifest.
	gz.Bytes()[4] ^= 1
	reject(t, tarBytes(t, oci), "invalid compressed layer digest")
	delete(oci, "blobs/sha256/"+image.Digest.Hex)
	reject(t, tarBytes(t, oci), "missing or incomplete")
	docker["top/layer.tar"] = base
	reject(t, tarBytes(t, docker), "invalid uncompressed layer digest")
	docker["manifest.json"] = []byte(`[{},{}]`)
	reject(t, tarBytes(t, docker), "exactly one")
}

func TestNoPartialResults(t *testing.T) {
	raw := tarBytes(t, contents{"var/lib/rpm/Packages": []byte("unsupported")})
	docker := contents{
		"manifest.json": []byte(`[{"Config":"config.json","Layers":["layer.tar"]}]`),
		"config.json": encode(t, v1.ConfigFile{
			OS: "linux", RootFS: v1.RootFS{Type: "layers", DiffIDs: []v1.Hash{digest(t, raw)}},
		}),
		"layer.tar": raw,
	}
	src := bytes.NewReader(tarBytes(t, docker))
	data, err := Scan(t.Context(), src, src.Size(), Options{})
	if data != nil || !errors.As(err, new(*catalog.UnsupportedEcosystemError)) {
		t.Fatalf("unsupported layer: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	data, err = Scan(ctx, src, src.Size(), Options{})
	if data != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled scan: %v", err)
	}
}

func TestSelectPlatform(t *testing.T) {
	archive := contents{}
	layer := tarBytes(t, contents{"app": nil})
	add := func(arch, variant string) v1.Descriptor {
		config := encode(t, v1.ConfigFile{
			OS: "linux", Architecture: arch, Variant: variant,
			RootFS: v1.RootFS{Type: "layers", DiffIDs: []v1.Hash{digest(t, layer)}},
		})
		image := archive.addBlob(t, types.OCIManifestSchema1, encode(t, v1.Manifest{
			SchemaVersion: 2,
			Config:        archive.addBlob(t, types.OCIConfigJSON, config),
			Layers:        []v1.Descriptor{archive.addBlob(t, types.OCIUncompressedLayer, layer)},
		}))
		image.Platform = &v1.Platform{OS: "linux", Architecture: arch, Variant: variant}
		return image
	}
	index := func(images ...v1.Descriptor) []byte {
		return encode(t, v1.IndexManifest{SchemaVersion: 2, Manifests: images})
	}
	as := func(image v1.Descriptor, platform *v1.Platform) v1.Descriptor {
		image.Platform = platform
		return image
	}
	amd64, armv6, armv7 := add("amd64", ""), add("arm", "v6"), add("arm", "v7")
	attestation := as(amd64, &v1.Platform{OS: "unknown", Architecture: "unknown"})
	nested := archive.addBlob(t, types.OCIImageIndex, index(attestation, amd64, armv7))
	for _, test := range []struct {
		name, platform string
		index          []byte
		want           v1.Descriptor
		code           string
	}{
		{"nested index", "linux/arm/v7", index(nested), armv7, ""},
		{"variant left out", "linux/arm", index(amd64, armv7), armv7, ""},
		{"descriptor without platform", "linux/amd64", index(as(amd64, nil)), amd64, ""},
		{"config contradicts missing platform", "linux/amd64", index(as(armv7, nil)), v1.Descriptor{}, errcode.PlatformMismatch},
		{"config contradicts index", "linux/amd64", index(as(armv7, amd64.Platform)), v1.Descriptor{}, errcode.PlatformMismatch},
		{"variant contradicts index", "linux/arm", index(as(armv7, armv6.Platform)), v1.Descriptor{}, errcode.PlatformMismatch},
		{"missing platform", "linux/s390x", index(nested), v1.Descriptor{}, errcode.PlatformMismatch},
		{"several variants", "linux/arm", index(armv6, armv7), v1.Descriptor{}, errcode.InvalidArchive},
		{"possible second match", "linux/amd64", index(amd64, as(armv7, nil)), v1.Descriptor{}, errcode.InvalidArchive},
		{"index beside an image", "linux/amd64", index(amd64, nested), v1.Descriptor{}, errcode.InvalidArchive},
	} {
		t.Run(test.name, func(t *testing.T) {
			platform, err := v1.ParsePlatform(test.platform)
			if err != nil {
				t.Fatal(err)
			}
			archive["index.json"] = test.index
			src := bytes.NewReader(tarBytes(t, archive))
			got, err := Scan(t.Context(), src, src.Size(), Options{Platform: platform})
			if test.code != "" {
				if got != nil || errcode.Of(err) != test.code {
					t.Fatalf("expected %s, got %v, %v", test.code, got, err)
				}
				return
			}
			if err != nil || got.Digest != test.want.Digest.String() {
				t.Fatalf("expected %s, got %+v, %v", test.want.Digest, got, err)
			}
		})
	}
}
