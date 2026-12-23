package oci

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

func remoteOptions(ctx context.Context) []remote.Option {
	return []remote.Option{
		remote.WithContext(ctx),
		remote.WithAuthFromKeychain(authn.DefaultKeychain),
	}
}

func sampleCycloneDX(name, version string) []byte {
	doc := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.6",
		"components": []map[string]any{
			{
				"type":    "library",
				"name":    name,
				"version": version,
				"purl":    fmt.Sprintf("pkg:golang/%s@%s", name, version),
			},
		},
	}
	raw, _ := json.Marshal(doc)
	return raw
}

func sampleBomscanBundle(images ...map[string]any) []byte {
	doc := map[string]any{
		"schema":    "bomscan.sboms/v1",
		"scannedAt": "2026-11-27T00:00:00Z",
		"images":    images,
	}
	raw, _ := json.Marshal(doc)
	return raw
}

func makeOCIArtifact(t *testing.T, mediaType string, payload []byte, subject *v1.Descriptor, annotations map[string]string) v1.Image {
	t.Helper()
	layer := static.NewLayer(payload, types.MediaType(mediaType))
	img, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		t.Fatal(err)
	}
	img = mutate.MediaType(img, types.OCIManifestSchema1)
	img = mutate.ConfigMediaType(img, types.MediaType(mediaType))
	if len(annotations) > 0 {
		img = mutate.Annotations(img, annotations).(v1.Image)
	}
	if subject != nil {
		img = mutate.Subject(img, *subject).(v1.Image)
	}
	return img
}

func makeSigstoreBundle(t *testing.T, subjectDigest, predicateType string, predicate []byte, signer crypto.Signer, tamperPayload bool) []byte {
	t.Helper()
	hexDigest := strings.TrimPrefix(subjectDigest, "sha256:")
	stmt := map[string]any{
		"_type": "https://in-toto.io/Statement/v1",
		"subject": []map[string]any{
			{
				"name":   "subject",
				"digest": map[string]string{"sha256": hexDigest},
			},
		},
		"predicateType": predicateType,
		"predicate":     json.RawMessage(predicate),
	}
	payload, err := json.Marshal(stmt)
	if err != nil {
		t.Fatal(err)
	}
	pae := DSSEPAE(MediaTypeInToto, payload)
	var sig []byte
	switch key := signer.(type) {
	case *ecdsa.PrivateKey:
		sum := sha256.Sum256(pae)
		sig, err = ecdsa.SignASN1(rand.Reader, key, sum[:])
	case *rsa.PrivateKey:
		sum := sha256.Sum256(pae)
		sig, err = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	case ed25519.PrivateKey:
		sig = ed25519.Sign(key, pae)
	default:
		t.Fatalf("unsupported signer %T", signer)
	}
	if err != nil {
		t.Fatal(err)
	}
	encodedPayload := payload
	if tamperPayload {
		encodedPayload = bytes.Replace(payload, []byte("1.0.0"), []byte("9.9.9"), 1)
	}
	bundle := map[string]any{
		"mediaType": MediaTypeSigstoreBundle,
		"dsseEnvelope": map[string]any{
			"payloadType": MediaTypeInToto,
			"payload":     base64.StdEncoding.EncodeToString(encodedPayload),
			"signatures": []map[string]any{
				{"sig": base64.StdEncoding.EncodeToString(sig)},
			},
		},
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func writePEMPublicKey(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "pub.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func imageDescriptor(t *testing.T, img v1.Image) v1.Descriptor {
	t.Helper()
	d, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := img.RawManifest()
	if err != nil {
		t.Fatal(err)
	}
	mt, err := img.MediaType()
	if err != nil {
		t.Fatal(err)
	}
	return v1.Descriptor{
		MediaType: mt,
		Digest:    d,
		Size:      int64(len(raw)),
	}
}

func TestDirectArtifactAuthAndCacheIsolation(t *testing.T) {
	ctx := context.Background()
	var requests atomic.Int64
	reg := registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "ci-bot" || pass != "secret-token" {
			w.Header().Set("WWW-Authenticate", `Basic realm="test-registry"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		requests.Add(1)
		reg.ServeHTTP(w, r)
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")
	dockerCfgDir := t.TempDir()
	authVal := base64.StdEncoding.EncodeToString([]byte("ci-bot:secret-token"))
	dockerCfg := fmt.Sprintf(`{"auths":{"%s":{"auth":"%s"}}}`, host, authVal)
	if err := os.WriteFile(filepath.Join(dockerCfgDir, "config.json"), []byte(dockerCfg), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCKER_CONFIG", dockerCfgDir)

	// Push an OCI index with distinct amd64 and arm64 CycloneDX artifacts.
	amd64Payload := sampleCycloneDX("example.com/amd64pkg", "1.0.0")
	arm64Payload := sampleCycloneDX("example.com/arm64pkg", "2.0.0")
	amd64Art := makeOCIArtifact(t, MediaTypeCycloneDX, amd64Payload, nil, nil)
	arm64Art := makeOCIArtifact(t, MediaTypeCycloneDX, arm64Payload, nil, nil)
	index := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: amd64Art, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: arm64Art, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
	)
	tagRef, err := name.NewTag(host + "/sboms/direct:latest")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(tagRef, index, remoteOptions(ctx)...); err != nil {
		t.Fatal(err)
	}
	indexDigest, err := index.Digest()
	if err != nil {
		t.Fatal(err)
	}
	pinnedRef := tagRef.Context().Digest(indexDigest.String()).Name()

	cacheRoot := t.TempDir()
	amd64Opts := SBOMResolveOptions{
		CacheRoot:      cacheRoot,
		Platform:       v1.Platform{OS: "linux", Architecture: "amd64"},
		KeyFingerprint: "unsigned",
	}

	// First pull of pinned reference fetches from credentialed registry.
	requests.Store(0)
	items, err := ResolveDirectSBOMArtifact(ctx, "svc-a", pinnedRef, amd64Opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Source != "oci" || items[0].Service != "svc-a" || !strings.Contains(string(items[0].SBOM), "amd64pkg") {
		t.Fatalf("unexpected direct resolution: %+v", items)
	}
	if requests.Load() == 0 {
		t.Fatal("expected initial pull to hit registry")
	}

	// Second pull of pinned reference MUST make zero HTTP requests and respect defaultService override cleanly.
	requests.Store(0)
	cachedItems, err := ResolveDirectSBOMArtifact(ctx, "", pinnedRef, amd64Opts)
	if err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 0 {
		t.Fatalf("expected 0 registry HTTP requests on cached pinned artifact, got %d", requests.Load())
	}
	if len(cachedItems) != 1 || !cachedItems[0].Cached || cachedItems[0].Service != "" {
		t.Fatalf("unexpected cached direct item: %+v", cachedItems)
	}

	// Changing platform MUST NOT reuse the amd64 cache entry.
	arm64Opts := amd64Opts
	arm64Opts.Platform = v1.Platform{OS: "linux", Architecture: "arm64"}
	requests.Store(0)
	armItems, err := ResolveDirectSBOMArtifact(ctx, "svc-arm", pinnedRef, arm64Opts)
	if err != nil {
		t.Fatal(err)
	}
	if requests.Load() == 0 || !strings.Contains(string(armItems[0].SBOM), "arm64pkg") {
		t.Fatalf("platform change reused stale cache: requests=%d sbom=%s", requests.Load(), string(armItems[0].SBOM))
	}

	// Changing verification policy (supplying a public key) MUST NOT reuse the unsigned cache entry.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys, keyFP, err := LoadPublicKeys([]string{writePEMPublicKey(t, &ecKey.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	verifiedOpts := amd64Opts
	verifiedOpts.PublicKeys = keys
	verifiedOpts.KeyFingerprint = keyFP
	if _, err := ResolveDirectSBOMArtifact(ctx, "svc-a", pinnedRef, verifiedOpts); err == nil {
		t.Fatal("expected unsigned cached artifact to be refused when public key is supplied")
	}

	// Mutable tag moving MUST resolve to the new artifact digest and payload.
	firstTagItems, err := ResolveDirectSBOMArtifact(ctx, "svc-tag", tagRef.Name(), amd64Opts)
	if err != nil {
		t.Fatal(err)
	}
	updatedArt := makeOCIArtifact(t, MediaTypeCycloneDX, sampleCycloneDX("example.com/updated", "3.0.0"), nil, nil)
	if err := remote.Write(tagRef, updatedArt, remoteOptions(ctx)...); err != nil {
		t.Fatal(err)
	}
	secondTagItems, err := ResolveDirectSBOMArtifact(ctx, "svc-tag", tagRef.Name(), amd64Opts)
	if err != nil {
		t.Fatal(err)
	}
	if secondTagItems[0].Digest == firstTagItems[0].Digest || !strings.Contains(string(secondTagItems[0].SBOM), "example.com/updated") {
		t.Fatalf("mutable tag reused stale digest %s", secondTagItems[0].Digest)
	}
}

func TestReferrersBundlesAttestationsAndSBOMRepo(t *testing.T) {
	ctx := context.Background()
	reg := registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(reg)
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherECKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	ecKeys, ecFP, err := LoadPublicKeys([]string{writePEMPublicKey(t, &ecKey.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	otherKeys, otherFP, err := LoadPublicKeys([]string{writePEMPublicKey(t, &otherECKey.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	rsaKeys, rsaFP, err := LoadPublicKeys([]string{writePEMPublicKey(t, &rsaKey.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	edKeys, edFP, err := LoadPublicKeys([]string{writePEMPublicKey(t, edPriv.Public())})
	if err != nil {
		t.Fatal(err)
	}

	plat := v1.Platform{OS: "linux", Architecture: "amd64"}

	// 1. Multi-image bomscan.sboms/v1 artifact: direct pull retains all entries; image referrer selects only requested digest.
	imgA := testImage(t, "amd64", "service-a")
	imgB := testImage(t, "amd64", "service-b")
	digA, err := imgA.Digest()
	if err != nil {
		t.Fatal(err)
	}
	digB, err := imgB.Digest()
	if err != nil {
		t.Fatal(err)
	}
	refA, _ := name.NewTag(host + "/apps/a:v1")
	if err := remote.Write(refA, imgA); err != nil {
		t.Fatal(err)
	}
	bundleBytes := sampleBomscanBundle(
		map[string]any{
			"service":   "api",
			"reference": host + "/apps/a@" + digA.String(),
			"digest":    digA.String(),
			"source":    "oci",
			"sbom":      json.RawMessage(sampleCycloneDX("example.com/api-dep", "1.0.0")),
		},
		map[string]any{
			"service":   "worker",
			"reference": host + "/apps/b@" + digB.String(),
			"digest":    digB.String(),
			"source":    "syft",
			"platform":  map[string]any{"os": "linux", "architecture": "arm64", "variant": "v8"},
			"sbom":      json.RawMessage(sampleCycloneDX("example.com/worker-dep", "2.0.0")),
		},
	)
	directBundleRef, _ := name.NewTag(host + "/bundles/release:v1")
	directBundleArt := makeOCIArtifact(t, MediaTypeBomscanBundle, bundleBytes, nil, nil)
	if err := remote.Write(directBundleRef, directBundleArt); err != nil {
		t.Fatal(err)
	}
	allBundleItems, err := ResolveDirectSBOMArtifact(ctx, "", directBundleRef.Name(), SBOMResolveOptions{
		CacheRoot:      t.TempDir(),
		Platform:       plat,
		KeyFingerprint: "unsigned",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(allBundleItems) != 2 || allBundleItems[0].Service != "api" || allBundleItems[1].Service != "worker" || allBundleItems[0].Source != "oci" || allBundleItems[1].Source != "syft" {
		t.Fatalf("direct multi-image bundle mismatch: %+v", allBundleItems)
	}
	if worker := allBundleItems[1].Platform; allBundleItems[0].Platform != nil || worker == nil || worker.Architecture != "arm64" || worker.Variant != "v8" {
		t.Fatalf("expected each entry to keep its own platform, got %+v and %+v", allBundleItems[0].Platform, worker)
	}

	// Attach same multi-image bundle as an OCI 1.1 referrer on imgA; image lookup selects ONLY digA.
	subjA := imageDescriptor(t, imgA)
	refBundleArt := makeOCIArtifact(t, MediaTypeBomscanBundle, bundleBytes, &subjA, nil)
	refBundleDig, _ := refBundleArt.Digest()
	if err := remote.Write(refA.Context().Digest(refBundleDig.String()), refBundleArt); err != nil {
		t.Fatal(err)
	}
	selectedItems, _, err := ResolveImageSBOM(ctx, "api-override", refA.Name(), SBOMResolveOptions{
		CacheRoot:      t.TempDir(),
		Platform:       plat,
		KeyFingerprint: "unsigned",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(selectedItems) != 1 || selectedItems[0].Digest != digA.String() || selectedItems[0].Service != "api-override" {
		t.Fatalf("expected single matching digest entry from referrer bundle, got: %+v", selectedItems)
	}
	if platform := selectedItems[0].Platform; platform == nil || platform.Architecture != "amd64" {
		t.Fatalf("expected the image's own platform, got %+v", platform)
	}

	// 2. Sigstore DSSE attestations: ECDSA P-256, RSA, Ed25519 + SLSA skip + wrong key + tamper + wrong subject.
	imgAtt := testImage(t, "amd64", "attested-app")
	digAtt, _ := imgAtt.Digest()
	refAtt, _ := name.NewTag(host + "/apps/attested:v1")
	if err := remote.Write(refAtt, imgAtt); err != nil {
		t.Fatal(err)
	}
	subjAtt := imageDescriptor(t, imgAtt)

	// Attach a non-CycloneDX SLSA provenance attestation to verify it is skipped cleanly.
	slsaBundle := makeSigstoreBundle(t, digAtt.String(), "https://slsa.dev/provenance/v1", []byte(`{"buildType":"test"}`), ecKey, false)
	slsaArt := makeOCIArtifact(t, MediaTypeSigstoreBundle, slsaBundle, &subjAtt, map[string]string{
		"dev.sigstore.bundle.predicateType": "https://slsa.dev/provenance/v1",
	})
	slsaDig, _ := slsaArt.Digest()
	if err := remote.Write(refAtt.Context().Digest(slsaDig.String()), slsaArt); err != nil {
		t.Fatal(err)
	}

	// Attach valid ECDSA P-256 CycloneDX attestation referrer.
	validCdx := sampleCycloneDX("example.com/signed-dep", "1.0.0")
	ecBundle := makeSigstoreBundle(t, digAtt.String(), PredicateTypeCycloneDX, validCdx, ecKey, false)
	ecArt := makeOCIArtifact(t, MediaTypeSigstoreBundle, ecBundle, &subjAtt, map[string]string{
		"dev.sigstore.bundle.predicateType": PredicateTypeCycloneDX,
	})
	ecArtDig, _ := ecArt.Digest()
	if err := remote.Write(refAtt.Context().Digest(ecArtDig.String()), ecArt); err != nil {
		t.Fatal(err)
	}

	cacheRoot := t.TempDir()
	verified, _, err := ResolveImageSBOM(ctx, "attested", refAtt.Name(), SBOMResolveOptions{
		CacheRoot:      cacheRoot,
		Platform:       plat,
		PublicKeys:     ecKeys,
		KeyFingerprint: ecFP,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(verified) != 1 || verified[0].Source != "attestation" || verified[0].SubjectDigest != digAtt.String() || verified[0].BundleDigest != ecArtDig.String() {
		t.Fatalf("unexpected verified attestation result: %+v", verified)
	}

	// Wrong key MUST be rejected even with the same warm cache!
	if _, _, err := ResolveImageSBOM(ctx, "attested", refAtt.Name(), SBOMResolveOptions{
		CacheRoot:      cacheRoot,
		Platform:       plat,
		PublicKeys:     otherKeys,
		KeyFingerprint: otherFP,
	}); err == nil {
		t.Fatal("expected wrong key to reject attestation")
	}

	// Direct Sigstore bundle reference reports signed subject separately from bundle digest,
	// and rejects wrong key even when cached under the valid key.
	directSigRef := refAtt.Context().Digest(ecArtDig.String()).Name()
	directSigItems, err := ResolveDirectSBOMArtifact(ctx, "direct-signed", directSigRef, SBOMResolveOptions{
		CacheRoot:      cacheRoot,
		Platform:       plat,
		PublicKeys:     ecKeys,
		KeyFingerprint: ecFP,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(directSigItems) != 1 || directSigItems[0].SubjectDigest != digAtt.String() || directSigItems[0].BundleDigest != ecArtDig.String() || directSigItems[0].SubjectDigest == directSigItems[0].BundleDigest {
		t.Fatalf("direct Sigstore bundle must distinguish subjectDigest from bundleDigest: %+v", directSigItems)
	}
	if _, err := ResolveDirectSBOMArtifact(ctx, "direct-signed", directSigRef, SBOMResolveOptions{
		CacheRoot:      cacheRoot,
		Platform:       plat,
		PublicKeys:     otherKeys,
		KeyFingerprint: otherFP,
	}); err == nil {
		t.Fatal("expected direct Sigstore bundle cache to isolate different verification keys")
	}

	// RSA & Ed25519 verification + tampered payload rejection + mismatched subject rejection.
	for _, tc := range []struct {
		name    string
		signer  crypto.Signer
		keys    []crypto.PublicKey
		fp      string
		subject string
		tamper  bool
		wantErr bool
	}{
		{"rsa-valid", rsaKey, rsaKeys, rsaFP, digB.String(), false, false},
		{"ed25519-valid", edPriv, edKeys, edFP, digB.String(), false, false},
		{"tampered-payload", ecKey, ecKeys, ecFP, digB.String(), true, true},
		{"wrong-subject", ecKey, ecKeys, ecFP, digA.String(), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bundle := makeSigstoreBundle(t, tc.subject, PredicateTypeCycloneDX, validCdx, tc.signer, tc.tamper)
			_, gotSubj, err := parseAttestationBytes(bundle, tc.keys, []string{digB.String()})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("%s: expected error, got subject %s", tc.name, gotSubj)
				}
				return
			}
			if err != nil || gotSubj != digB.String() {
				t.Fatalf("%s: unexpected result subj=%s err=%v", tc.name, gotSubj, err)
			}
		})
	}

	// 3. --sbom-repo digest-tag fallback (<repo>:sha256-<hex>): unsigned works without key, refused with key; verified works with key.
	imgFallback := testImage(t, "amd64", "fallback-app")
	digFallback, _ := imgFallback.Digest()
	refFallback, _ := name.NewTag(host + "/apps/fallback:v1")
	if err := remote.Write(refFallback, imgFallback); err != nil {
		t.Fatal(err)
	}
	sbomRepoName := host + "/sbom-store/catalog"
	sbomTag, _ := name.NewTag(sbomRepoName + ":" + digFallback.Algorithm + "-" + digFallback.Hex)
	unsignedFallbackArt := makeOCIArtifact(t, MediaTypeCycloneDX, sampleCycloneDX("example.com/fallback-dep", "1.2.3"), nil, nil)
	if err := remote.Write(sbomTag, unsignedFallbackArt); err != nil {
		t.Fatal(err)
	}

	fallbackItems, _, err := ResolveImageSBOM(ctx, "fallback", refFallback.Name(), SBOMResolveOptions{
		CacheRoot:      t.TempDir(),
		Platform:       plat,
		SBOMRepo:       sbomRepoName,
		KeyFingerprint: "unsigned",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(fallbackItems) != 1 || fallbackItems[0].Source != "oci" || !strings.Contains(string(fallbackItems[0].SBOM), "fallback-dep") {
		t.Fatalf("unexpected fallback resolution: %+v", fallbackItems)
	}

	// Same unsigned --sbom-repo tag MUST be refused when --public-key is supplied!
	if _, _, err := ResolveImageSBOM(ctx, "fallback", refFallback.Name(), SBOMResolveOptions{
		CacheRoot:      t.TempDir(),
		Platform:       plat,
		SBOMRepo:       sbomRepoName,
		PublicKeys:     ecKeys,
		KeyFingerprint: ecFP,
	}); err == nil {
		t.Fatal("expected unsigned --sbom-repo fallback to be refused when public keys are configured")
	}

	// Replace --sbom-repo tag with a valid signed attestation bound to digFallback -> succeeds!
	signedFallbackBundle := makeSigstoreBundle(t, digFallback.String(), PredicateTypeCycloneDX, sampleCycloneDX("example.com/fallback-signed", "2.0.0"), rsaKey, false)
	signedFallbackArt := makeOCIArtifact(t, MediaTypeSigstoreBundle, signedFallbackBundle, nil, nil)
	if err := remote.Write(sbomTag, signedFallbackArt); err != nil {
		t.Fatal(err)
	}
	verifiedFallback, _, err := ResolveImageSBOM(ctx, "fallback", refFallback.Name(), SBOMResolveOptions{
		CacheRoot:      t.TempDir(),
		Platform:       plat,
		SBOMRepo:       sbomRepoName,
		PublicKeys:     rsaKeys,
		KeyFingerprint: rsaFP,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(verifiedFallback) != 1 || verifiedFallback[0].Source != "attestation" || verifiedFallback[0].SubjectDigest != digFallback.String() {
		t.Fatalf("unexpected verified fallback result: %+v", verifiedFallback)
	}

	// 4. Image with no SBOM returns ErrSBOMNotFound.
	imgEmpty := testImage(t, "amd64", "no-sbom-app")
	refEmpty, _ := name.NewTag(host + "/apps/empty:v1")
	if err := remote.Write(refEmpty, imgEmpty); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ResolveImageSBOM(ctx, "empty", refEmpty.Name(), SBOMResolveOptions{
		CacheRoot:      t.TempDir(),
		Platform:       plat,
		KeyFingerprint: "unsigned",
	}); !errors.Is(err, ErrSBOMNotFound) {
		t.Fatalf("expected ErrSBOMNotFound, got %v", err)
	}
}

func TestReadBoundedRejectsOversizedPayload(t *testing.T) {
	if _, err := readBounded(bytes.NewReader(make([]byte, 17)), 16); err == nil {
		t.Fatal("expected readBounded to reject payload larger than limit")
	}
	got, err := readBounded(bytes.NewReader(make([]byte, 16)), 16)
	if err != nil || len(got) != 16 {
		t.Fatalf("expected exact-limit read to succeed, got len=%d err=%v", len(got), err)
	}
}

func TestMultiPlatformIndexAttestationAndSBOMRepoBinding(t *testing.T) {
	ctx := context.Background()
	reg := registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(reg)
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys, keyFP, err := LoadPublicKeys([]string{writePEMPublicKey(t, &ecKey.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}

	amd64Img := testImage(t, "amd64", "multi-amd64")
	arm64Img := testImage(t, "arm64", "multi-arm64")
	digAmd64, err := amd64Img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	digArm64, err := arm64Img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	index := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: amd64Img, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: arm64Img, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
	)
	indexDigest, err := index.Digest()
	if err != nil {
		t.Fatal(err)
	}
	indexRaw, err := index.RawManifest()
	if err != nil {
		t.Fatal(err)
	}
	indexMT, err := index.MediaType()
	if err != nil {
		t.Fatal(err)
	}
	indexSubj := v1.Descriptor{MediaType: indexMT, Digest: indexDigest, Size: int64(len(indexRaw))}

	tagRef, err := name.NewTag(host + "/multi/app:v1")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(tagRef, index); err != nil {
		t.Fatal(err)
	}

	// 1. Attach an attestation signed ONLY for the parent index digest (not platform manifest digests)
	// plus an unsigned CycloneDX artifact attached to the index. Both MUST be rejected for platform pulls.
	indexOnlyAtt := makeSigstoreBundle(t, indexDigest.String(), PredicateTypeCycloneDX, sampleCycloneDX("example.com/index-only", "1.0.0"), ecKey, false)
	indexOnlyArt := makeOCIArtifact(t, MediaTypeSigstoreBundle, indexOnlyAtt, &indexSubj, map[string]string{
		"dev.sigstore.bundle.predicateType": PredicateTypeCycloneDX,
	})
	indexOnlyDig, _ := indexOnlyArt.Digest()
	if err := remote.Write(tagRef.Context().Digest(indexOnlyDig.String()), indexOnlyArt); err != nil {
		t.Fatal(err)
	}
	unsignedIndexArt := makeOCIArtifact(t, MediaTypeCycloneDX, sampleCycloneDX("example.com/unsigned-index", "1.0.0"), &indexSubj, nil)
	unsignedIndexDig, _ := unsignedIndexArt.Digest()
	if err := remote.Write(tagRef.Context().Digest(unsignedIndexDig.String()), unsignedIndexArt); err != nil {
		t.Fatal(err)
	}

	amd64Plat := v1.Platform{OS: "linux", Architecture: "amd64"}
	arm64Plat := v1.Platform{OS: "linux", Architecture: "arm64"}

	if _, _, err := ResolveImageSBOM(ctx, "app", tagRef.Name(), SBOMResolveOptions{
		CacheRoot:      t.TempDir(),
		Platform:       amd64Plat,
		PublicKeys:     keys,
		KeyFingerprint: keyFP,
	}); err == nil {
		t.Fatal("expected index-only signed attestation to be rejected for linux/amd64")
	}
	if _, _, err := ResolveImageSBOM(ctx, "app", tagRef.Name(), SBOMResolveOptions{
		CacheRoot:      t.TempDir(),
		Platform:       amd64Plat,
		KeyFingerprint: "unsigned",
	}); !errors.Is(err, ErrSBOMNotFound) {
		t.Fatalf("expected index-only unsigned artifacts to be ignored (ErrSBOMNotFound), got %v", err)
	}

	// 2. Attach platform-bound attestations (for arm64 and amd64) on the parent index.
	// Each platform request MUST resolve only the attestation whose signed subject is its selected manifest digest.
	armAtt := makeSigstoreBundle(t, digArm64.String(), PredicateTypeCycloneDX, sampleCycloneDX("example.com/arm64-signed", "2.0.0"), ecKey, false)
	armArt := makeOCIArtifact(t, MediaTypeSigstoreBundle, armAtt, &indexSubj, map[string]string{
		"dev.sigstore.bundle.predicateType": PredicateTypeCycloneDX,
	})
	armArtDig, _ := armArt.Digest()
	if err := remote.Write(tagRef.Context().Digest(armArtDig.String()), armArt); err != nil {
		t.Fatal(err)
	}
	amdAtt := makeSigstoreBundle(t, digAmd64.String(), PredicateTypeCycloneDX, sampleCycloneDX("example.com/amd64-signed", "1.0.0"), ecKey, false)
	amdArt := makeOCIArtifact(t, MediaTypeSigstoreBundle, amdAtt, &indexSubj, map[string]string{
		"dev.sigstore.bundle.predicateType": PredicateTypeCycloneDX,
	})
	amdArtDig, _ := amdArt.Digest()
	if err := remote.Write(tagRef.Context().Digest(amdArtDig.String()), amdArt); err != nil {
		t.Fatal(err)
	}

	gotAmd, gotAmdDig, err := ResolveImageSBOM(ctx, "app", tagRef.Name(), SBOMResolveOptions{
		CacheRoot:      t.TempDir(),
		Platform:       amd64Plat,
		PublicKeys:     keys,
		KeyFingerprint: keyFP,
	})
	if err != nil {
		t.Fatalf("expected amd64 platform-bound attestation on index to verify: %v", err)
	}
	if gotAmdDig.Digest != digAmd64 || len(gotAmd) != 1 || gotAmd[0].SubjectDigest != digAmd64.String() || !strings.Contains(string(gotAmd[0].SBOM), "amd64-signed") {
		t.Fatalf("unexpected amd64 result: dig=%s items=%+v", gotAmdDig.Digest, gotAmd)
	}
	gotArm, gotArmDig, err := ResolveImageSBOM(ctx, "app", tagRef.Name(), SBOMResolveOptions{
		CacheRoot:      t.TempDir(),
		Platform:       arm64Plat,
		PublicKeys:     keys,
		KeyFingerprint: keyFP,
	})
	if err != nil {
		t.Fatalf("expected arm64 platform-bound attestation on index to verify: %v", err)
	}
	if gotArmDig.Digest != digArm64 || len(gotArm) != 1 || gotArm[0].SubjectDigest != digArm64.String() || !strings.Contains(string(gotArm[0].SBOM), "arm64-signed") {
		t.Fatalf("unexpected arm64 result: dig=%s items=%+v", gotArmDig.Digest, gotArm)
	}

	for arch, got := range map[string]ResolvedSBOM{"amd64": gotAmd[0], "arm64": gotArm[0]} {
		if got.Platform == nil || got.Platform.OS != "linux" || got.Platform.Architecture != arch {
			t.Errorf("expected linux/%s from the index, got %+v", arch, got.Platform)
		}
	}

	// 3. Same strict selected-manifest binding for --sbom-repo index tags.
	tagNoRef, err := name.NewTag(host + "/multi/noref:v1")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(tagNoRef, index); err != nil {
		t.Fatal(err)
	}
	sbomRepo := host + "/multi-sboms/store"
	indexTag, _ := name.NewTag(sbomRepo + ":" + indexDigest.Algorithm + "-" + indexDigest.Hex)
	if err := remote.Write(indexTag, makeOCIArtifact(t, MediaTypeSigstoreBundle, indexOnlyAtt, nil, nil)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ResolveImageSBOM(ctx, "app", tagNoRef.Name(), SBOMResolveOptions{
		CacheRoot:      t.TempDir(),
		Platform:       amd64Plat,
		SBOMRepo:       sbomRepo,
		PublicKeys:     keys,
		KeyFingerprint: keyFP,
	}); err == nil {
		t.Fatal("expected --sbom-repo index-only attestation to be rejected for linux/amd64")
	}

	// Replace with an attestation under the index tag whose subject IS digAmd64: passes for amd64, fails for arm64.
	if err := remote.Write(indexTag, makeOCIArtifact(t, MediaTypeSigstoreBundle, amdAtt, nil, nil)); err != nil {
		t.Fatal(err)
	}
	sbomRepoAmd, _, err := ResolveImageSBOM(ctx, "app", tagNoRef.Name(), SBOMResolveOptions{
		CacheRoot:      t.TempDir(),
		Platform:       amd64Plat,
		SBOMRepo:       sbomRepo,
		PublicKeys:     keys,
		KeyFingerprint: keyFP,
	})
	if err != nil || len(sbomRepoAmd) != 1 || sbomRepoAmd[0].SubjectDigest != digAmd64.String() {
		t.Fatalf("expected --sbom-repo amd64-bound attestation to pass, got %+v err=%v", sbomRepoAmd, err)
	}
	if _, _, err := ResolveImageSBOM(ctx, "app", tagNoRef.Name(), SBOMResolveOptions{
		CacheRoot:      t.TempDir(),
		Platform:       arm64Plat,
		SBOMRepo:       sbomRepo,
		PublicKeys:     keys,
		KeyFingerprint: keyFP,
	}); err == nil {
		t.Fatal("expected --sbom-repo amd64-bound attestation to be rejected for linux/arm64")
	}

	// 4. A validly signed sibling-platform (arm64) attestation on the parent index MUST NOT block
	// a valid signed amd64 attestation in --sbom-repo when resolving linux/amd64 with public keys.
	tagSibling, err := name.NewTag(host + "/multi/sibling:v1")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(tagSibling, index); err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(tagSibling.Context().Digest(armArtDig.String()), armArt); err != nil {
		t.Fatal(err)
	}
	amdSBOMRepoTag, _ := name.NewTag(sbomRepo + ":" + digAmd64.Algorithm + "-" + digAmd64.Hex)
	if err := remote.Write(amdSBOMRepoTag, makeOCIArtifact(t, MediaTypeSigstoreBundle, amdAtt, nil, nil)); err != nil {
		t.Fatal(err)
	}
	fromFallback, _, err := ResolveImageSBOM(ctx, "app", tagSibling.Name(), SBOMResolveOptions{
		CacheRoot:      t.TempDir(),
		Platform:       amd64Plat,
		SBOMRepo:       sbomRepo,
		PublicKeys:     keys,
		KeyFingerprint: keyFP,
	})
	if err != nil {
		t.Fatalf("sibling arm64 attestation on index blocked valid --sbom-repo amd64 fallback: %v", err)
	}
	if len(fromFallback) != 1 || fromFallback[0].SubjectDigest != digAmd64.String() || !strings.Contains(string(fromFallback[0].SBOM), "amd64-signed") {
		t.Fatalf("unexpected fallback result: %+v", fromFallback)
	}
}

func TestDirectSBOMRefDiscoversReferrerWithoutFetchingSubjectLayers(t *testing.T) {
	ctx := context.Background()
	var subjectLayerDigest string
	var subjectLayerGets atomic.Int64
	reg := registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subjectLayerDigest != "" && strings.Contains(r.URL.Path, "/blobs/"+subjectLayerDigest) {
			subjectLayerGets.Add(1)
		}
		reg.ServeHTTP(w, r)
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys, keyFP, err := LoadPublicKeys([]string{writePEMPublicKey(t, &ecKey.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	plat := v1.Platform{OS: "linux", Architecture: "amd64"}

	// Case 1: 0-layer release record manifest carrying a CycloneDX referrer + verified attestation referrer.
	zeroLayer := mutate.MediaType(empty.Image, types.OCIManifestSchema1)
	zeroLayer = mutate.ConfigMediaType(zeroLayer, types.MediaType("application/vnd.example.release.v1+json"))
	zeroRef, _ := name.NewTag(host + "/releases/empty-record:v1")
	if err := remote.Write(zeroRef, zeroLayer); err != nil {
		t.Fatal(err)
	}
	zeroSubj := imageDescriptor(t, zeroLayer)
	zeroCdxArt := makeOCIArtifact(t, MediaTypeCycloneDX, sampleCycloneDX("example.com/zero-layer-dep", "1.0.0"), &zeroSubj, nil)
	zeroCdxDig, _ := zeroCdxArt.Digest()
	if err := remote.Write(zeroRef.Context().Digest(zeroCdxDig.String()), zeroCdxArt); err != nil {
		t.Fatal(err)
	}
	zeroItems, err := ResolveDirectSBOMArtifact(ctx, "release", zeroRef.Name(), SBOMResolveOptions{
		CacheRoot:      t.TempDir(),
		Platform:       plat,
		KeyFingerprint: "unsigned",
	})
	if err != nil {
		t.Fatalf("0-layer direct subject referrer failed: %v", err)
	}
	if len(zeroItems) != 1 || !strings.Contains(string(zeroItems[0].SBOM), "zero-layer-dep") {
		t.Fatalf("unexpected 0-layer result: %+v", zeroItems)
	}

	// Case 2: Subject manifest with an application/octet-stream layer that MUST NOT be downloaded
	// when discovering its attached SBOM or verified attestation referrer.
	subjLayer := static.NewLayer([]byte("large-opaque-image-payload-never-fetch"), types.MediaType("application/octet-stream"))
	subjLayerDig, err := subjLayer.Digest()
	if err != nil {
		t.Fatal(err)
	}
	subjectLayerDigest = subjLayerDig.String()
	subjImg, err := mutate.AppendLayers(empty.Image, subjLayer)
	if err != nil {
		t.Fatal(err)
	}
	subjImg = mutate.MediaType(subjImg, types.OCIManifestSchema1)
	subjRef, _ := name.NewTag(host + "/releases/opaque-subject:v1")
	if err := remote.Write(subjRef, subjImg); err != nil {
		t.Fatal(err)
	}
	subjDesc := imageDescriptor(t, subjImg)
	attBundle := makeSigstoreBundle(t, subjDesc.Digest.String(), PredicateTypeCycloneDX, sampleCycloneDX("example.com/attested-subject-dep", "3.0.0"), ecKey, false)
	attArt := makeOCIArtifact(t, MediaTypeSigstoreBundle, attBundle, &subjDesc, map[string]string{
		"dev.sigstore.bundle.predicateType": PredicateTypeCycloneDX,
	})
	attDig, _ := attArt.Digest()
	if err := remote.Write(subjRef.Context().Digest(attDig.String()), attArt); err != nil {
		t.Fatal(err)
	}

	subjectLayerGets.Store(0)
	attestedItems, err := ResolveDirectSBOMArtifact(ctx, "opaque", subjRef.Name(), SBOMResolveOptions{
		CacheRoot:      t.TempDir(),
		Platform:       plat,
		PublicKeys:     keys,
		KeyFingerprint: keyFP,
	})
	if err != nil {
		t.Fatalf("direct subject attestation referrer failed: %v", err)
	}
	if len(attestedItems) != 1 || attestedItems[0].Source != "attestation" || !strings.Contains(string(attestedItems[0].SBOM), "attested-subject-dep") {
		t.Fatalf("unexpected direct subject attestation result: %+v", attestedItems)
	}
	if subjectLayerGets.Load() != 0 {
		t.Fatalf("expected 0 GET requests for subject layer blob, got %d", subjectLayerGets.Load())
	}

	// Case 3: Direct --sbom-ref pointing to an OCI index carrying a bomscan.sboms/v1 bundle referrer
	// on the index itself retains ALL bundle entries (both for multi-arch indexes and platform-less indexes).
	amd64Img := testImage(t, "amd64", "rel-amd64")
	arm64Img := testImage(t, "arm64", "rel-arm64")
	multiIdx := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: amd64Img, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: arm64Img, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
	)
	multiIdxRef, _ := name.NewTag(host + "/releases/multi-idx:v1")
	if err := remote.WriteIndex(multiIdxRef, multiIdx); err != nil {
		t.Fatal(err)
	}
	multiIdxDig, _ := multiIdx.Digest()
	multiIdxRaw, _ := multiIdx.RawManifest()
	multiIdxMT, _ := multiIdx.MediaType()
	multiIdxSubj := v1.Descriptor{MediaType: multiIdxMT, Digest: multiIdxDig, Size: int64(len(multiIdxRaw))}
	relBundle := sampleBomscanBundle(
		map[string]any{
			"service":   "svc-one",
			"reference": host + "/apps/one:v1",
			"digest":    "sha256:" + strings.Repeat("1", 64),
			"source":    "oci",
			"sbom":      json.RawMessage(sampleCycloneDX("example.com/one", "1.0.0")),
		},
		map[string]any{
			"service":   "svc-two",
			"reference": host + "/apps/two:v1",
			"digest":    "sha256:" + strings.Repeat("2", 64),
			"source":    "oci",
			"sbom":      json.RawMessage(sampleCycloneDX("example.com/two", "2.0.0")),
		},
	)
	relBundleArt := makeOCIArtifact(t, MediaTypeBomscanBundle, relBundle, &multiIdxSubj, nil)
	relBundleDig, _ := relBundleArt.Digest()
	if err := remote.Write(multiIdxRef.Context().Digest(relBundleDig.String()), relBundleArt); err != nil {
		t.Fatal(err)
	}
	idxBundleItems, err := ResolveDirectSBOMArtifact(ctx, "", multiIdxRef.Name(), SBOMResolveOptions{
		CacheRoot:      t.TempDir(),
		Platform:       plat,
		KeyFingerprint: "unsigned",
	})
	if err != nil {
		t.Fatalf("direct --sbom-ref index referrer bundle failed: %v", err)
	}
	if len(idxBundleItems) != 2 || idxBundleItems[0].Service != "svc-one" || idxBundleItems[1].Service != "svc-two" {
		t.Fatalf("expected all bundle entries from index referrer, got %+v", idxBundleItems)
	}

	// Case 4: Multi-layer subject with no SBOM referrer MUST NOT download any layer blob.
	layer1 := static.NewLayer([]byte("first-small-layer"), types.MediaType("application/octet-stream"))
	layer2 := static.NewLayer([]byte("second-layer"), types.MediaType("application/octet-stream"))
	layer1Dig, _ := layer1.Digest()
	subjectLayerDigest = layer1Dig.String()
	multiLayerImg, err := mutate.AppendLayers(empty.Image, layer1, layer2)
	if err != nil {
		t.Fatal(err)
	}
	multiLayerImg = mutate.MediaType(multiLayerImg, types.OCIManifestSchema1)
	multiLayerRef, _ := name.NewTag(host + "/releases/multi-layer:v1")
	if err := remote.Write(multiLayerRef, multiLayerImg); err != nil {
		t.Fatal(err)
	}
	subjectLayerGets.Store(0)
	if _, err := ResolveDirectSBOMArtifact(ctx, "ml", multiLayerRef.Name(), SBOMResolveOptions{
		CacheRoot:      t.TempDir(),
		Platform:       plat,
		KeyFingerprint: "unsigned",
	}); err == nil {
		t.Fatal("expected multi-layer non-SBOM image without referrer to fail")
	}
	if subjectLayerGets.Load() != 0 {
		t.Fatalf("expected 0 GET requests on multi-layer image layers, got %d", subjectLayerGets.Load())
	}

	// Case 5: Untyped single-layer CycloneDX fallback MUST NOT cache as immutable so a later-attached
	// preferred SBOM referrer is discovered even with a warm cache.
	untypedLayer := static.NewLayer(sampleCycloneDX("example.com/untyped-orig", "1.0.0"), types.MediaType("application/octet-stream"))
	untypedArt, err := mutate.AppendLayers(empty.Image, untypedLayer)
	if err != nil {
		t.Fatal(err)
	}
	untypedArt = mutate.MediaType(untypedArt, types.OCIManifestSchema1)
	untypedRef, _ := name.NewTag(host + "/releases/untyped:v1")
	if err := remote.Write(untypedRef, untypedArt); err != nil {
		t.Fatal(err)
	}
	untypedSubj := imageDescriptor(t, untypedArt)
	pinnedUntyped := untypedRef.Context().Digest(untypedSubj.Digest.String()).Name()
	warmCache := t.TempDir()
	firstUntyped, err := ResolveDirectSBOMArtifact(ctx, "untyped", pinnedUntyped, SBOMResolveOptions{
		CacheRoot:      warmCache,
		Platform:       plat,
		KeyFingerprint: "unsigned",
	})
	if err != nil || len(firstUntyped) != 1 || !strings.Contains(string(firstUntyped[0].SBOM), "untyped-orig") {
		t.Fatalf("expected untyped single-layer CycloneDX fallback to resolve, got %+v err=%v", firstUntyped, err)
	}
	// Now attach a preferred typed CycloneDX referrer to the same pinned digest.
	preferredArt := makeOCIArtifact(t, MediaTypeCycloneDX, sampleCycloneDX("example.com/preferred-referrer", "2.0.0"), &untypedSubj, nil)
	preferredDig, _ := preferredArt.Digest()
	if err := remote.Write(untypedRef.Context().Digest(preferredDig.String()), preferredArt); err != nil {
		t.Fatal(err)
	}
	secondUntyped, err := ResolveDirectSBOMArtifact(ctx, "untyped", pinnedUntyped, SBOMResolveOptions{
		CacheRoot:      warmCache,
		Platform:       plat,
		KeyFingerprint: "unsigned",
	})
	if err != nil || len(secondUntyped) != 1 || !strings.Contains(string(secondUntyped[0].SBOM), "preferred-referrer") {
		t.Fatalf("expected warm cache NOT to hide newly attached referrer, got %+v err=%v", secondUntyped, err)
	}
}

func TestUntypedSingleLayerFetchErrorPropagates(t *testing.T) {
	ctx := context.Background()
	reg := registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0)))
	var failBlobDigest string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failBlobDigest != "" && r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/blobs/"+failBlobDigest) {
			http.Error(w, "simulated storage error", http.StatusInternalServerError)
			return
		}
		reg.ServeHTTP(w, r)
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")

	layer := static.NewLayer(sampleCycloneDX("example.com/err-test", "1.0.0"), types.MediaType("application/octet-stream"))
	layerDig, _ := layer.Digest()
	img, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		t.Fatal(err)
	}
	img = mutate.MediaType(img, types.OCIManifestSchema1)
	ref, _ := name.NewTag(host + "/releases/err-probe:v1")
	if err := remote.Write(ref, img); err != nil {
		t.Fatal(err)
	}
	failBlobDigest = layerDig.String()

	_, err = ResolveDirectSBOMArtifact(ctx, "err", ref.Name(), SBOMResolveOptions{
		CacheRoot:      t.TempDir(),
		Platform:       v1.Platform{OS: "linux", Architecture: "amd64"},
		KeyFingerprint: "unsigned",
	})
	if err == nil || strings.Contains(err.Error(), "neither a CycloneDX/bundle artifact") {
		t.Fatalf("expected underlying blob fetch error to propagate, got: %v", err)
	}
}
