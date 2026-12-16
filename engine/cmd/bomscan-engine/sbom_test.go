package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/oci"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

func testFakeSyft(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fake-syft")
	script := `#!/bin/sh
if [ "$1" = "version" ]; then
  echo "syft 1.55.0-fake"
  exit 0
fi
out=""
for arg in "$@"; do
  case "$arg" in
    cyclonedx-json=*) out="${arg#cyclonedx-json=}" ;;
  esac
done
if [ -z "$out" ]; then
  echo "missing output flag" >&2
  exit 2
fi
printf '%s\n' '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"example.com/scanned-by-syft","version":"0.1.0","purl":"pkg:golang/example.com/scanned-by-syft@0.1.0"}]}' > "$out"
`
	if err := os.WriteFile(path, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSBOMSubcommandDirectCredentialedWithoutSyftAndScanMissing(t *testing.T) {
	ctx := context.Background()
	reg := registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "reader" || pass != "top-secret" {
			w.Header().Set("WWW-Authenticate", `Basic realm="bomscan-test"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		reg.ServeHTTP(w, r)
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")

	dockerDir := t.TempDir()
	auth := base64.StdEncoding.EncodeToString([]byte("reader:top-secret"))
	if err := os.WriteFile(filepath.Join(dockerDir, "config.json"), []byte(fmt.Sprintf(`{"auths":{"%s":{"auth":"%s"}}}`, host, auth)), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCKER_CONFIG", dockerDir)
	// Ensure Syft is not discoverable on PATH for the direct OCI artifact test.
	t.Setenv("PATH", t.TempDir())

	cdx := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"example.com/direct","version":"1.0.0","purl":"pkg:golang/example.com/direct@1.0.0"}]}`)
	art, err := mutate.AppendLayers(empty.Image, static.NewLayer(cdx, types.MediaType(oci.MediaTypeCycloneDX)))
	if err != nil {
		t.Fatal(err)
	}
	art = mutate.MediaType(art, types.OCIManifestSchema1)
	art = mutate.ConfigMediaType(art, types.MediaType(oci.MediaTypeCycloneDX))
	sbomRef, _ := name.NewTag(host + "/artifacts/api-sbom:v1")
	if err := remote.Write(sbomRef, art, remote.WithAuthFromKeychain(authn.DefaultKeychain)); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(t.TempDir(), "direct-out")
	cacheDir := t.TempDir()
	var stdout, stderr bytes.Buffer
	err = runSBOMWithStdin(ctx, []string{
		"sbom",
		"--sbom-ref", "api=" + sbomRef.Name(),
		"--syft", "/nonexistent/syft-must-not-be-invoked",
		"--cache", cacheDir,
		"--output", outDir,
	}, strings.NewReader(""), &stdout, &stderr)
	if err != nil {
		t.Fatalf("direct OCI pull with Syft absent failed: %v (stderr: %s)", err, stderr.String())
	}

	bundleBytes, err := os.ReadFile(filepath.Join(outDir, "bomscan-sboms.json"))
	if err != nil {
		t.Fatal(err)
	}
	rcptBytes, err := os.ReadFile(filepath.Join(outDir, "receipt.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rcpt sbomReceipt
	if err := json.Unmarshal(rcptBytes, &rcpt); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(bundleBytes)
	if rcpt.SchemaVersion != "bomscan.sbom-receipt/v1" || rcpt.Output.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("invalid receipt: %+v", rcpt)
	}
	if len(rcpt.Items) != 1 || rcpt.Items[0].Service != "api" || rcpt.Items[0].Source != "oci" {
		t.Fatalf("unexpected receipt items: %+v", rcpt.Items)
	}

	// Push a plain image with NO OCI SBOM.
	plainImg := registryImageWithFile(t, "app/main.js", "// ../node_modules/.bun/nested@1.2.3/node_modules/nested/index.js\nvar kept = true;\n")
	plainRef, _ := name.NewTag(host + "/apps/plain:v1")
	if err := remote.Write(plainRef, plainImg, remote.WithAuthFromKeychain(authn.DefaultKeychain)); err != nil {
		t.Fatal(err)
	}

	// Default --scan-missing=false MUST refuse missing OCI SBOM.
	err = runSBOMWithStdin(ctx, []string{
		"sbom",
		"--image", "plain=" + plainRef.Name(),
		"--cache", cacheDir,
		"--output", filepath.Join(t.TempDir(), "no-scan"),
	}, strings.NewReader(""), &stdout, &stderr)
	if err == nil {
		t.Fatal("expected missing OCI SBOM to fail when --scan-missing=false")
	}

	// With --public-key supplied, --scan-missing=true MUST STILL REFUSE!
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "pub.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	fakeSyft := testFakeSyft(t)
	err = runSBOMWithStdin(ctx, []string{
		"sbom",
		"--image", "plain=" + plainRef.Name(),
		"--public-key", keyPath,
		"--scan-missing",
		"--syft", fakeSyft,
		"--cache", cacheDir,
		"--output", filepath.Join(t.TempDir(), "verified-no-scan"),
	}, strings.NewReader(""), &stdout, &stderr)
	if err == nil {
		t.Fatal("expected --public-key to refuse --scan-missing fallback")
	}

	// Without --public-key, --scan-missing=true via --manifest - catalogs via Syft and records source="syft".
	manifestJSON := fmt.Sprintf(`{"scanMissing":true,"items":[{"service":"plain","image":%q}]}`, plainRef.Name())
	scanOut := filepath.Join(t.TempDir(), "scanned-out")
	stdout.Reset()
	stderr.Reset()
	err = runSBOMWithStdin(ctx, []string{
		"sbom",
		"--manifest", "-",
		"--cataloger", "syft",
		"--syft", fakeSyft,
		"--cache", cacheDir,
		"--output", scanOut,
	}, strings.NewReader(manifestJSON), &stdout, &stderr)
	if err != nil {
		t.Fatalf("--scan-missing=true failed: %v (stderr: %s)", err, stderr.String())
	}
	var scanRcpt sbomReceipt
	if err := json.Unmarshal(stdout.Bytes(), &scanRcpt); err != nil {
		t.Fatal(err)
	}
	if len(scanRcpt.Items) != 1 || scanRcpt.Items[0].Source != "syft" {
		t.Fatalf("expected source=syft from --scan-missing, got %+v", scanRcpt.Items)
	}
	raw, err := os.ReadFile(filepath.Join(scanOut, "bomscan-sboms.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"pkg:golang/example.com/scanned-by-syft@0.1.0", "pkg:npm/nested@1.2.3", "bomscan:bundled-js"} {
		if !bytes.Contains(raw, []byte(expected)) {
			t.Errorf("Syft scan missing %s", expected)
		}
	}
	// Output directory must contain ONLY bomscan-sboms.json and receipt.json (no staged image layers).
	entries, err := os.ReadDir(scanOut)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if strings.Join(names, ",") != "bomscan-sboms.json,receipt.json" {
		t.Fatalf("unexpected files published to --output during --scan-missing: %v", names)
	}
}

func TestSBOMRejectsDuplicateServicesFromRemoteBundle(t *testing.T) {
	ctx := context.Background()
	reg := registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(reg)
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")

	cdx := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"example.com/pkg","version":"1.0.0"}]}`
	bundle := fmt.Sprintf(`{"schema":"bomscan.sboms/v1","scannedAt":"2026-11-27T00:00:00Z","images":[
		{"service":"api","reference":"example.com/a:1","digest":"sha256:%s","source":"oci","sbom":%s},
		{"service":"api","reference":"example.com/b:1","digest":"sha256:%s","source":"oci","sbom":%s}
	]}`, strings.Repeat("a", 64), cdx, strings.Repeat("b", 64), cdx)

	art, err := mutate.AppendLayers(empty.Image, static.NewLayer([]byte(bundle), types.MediaType(oci.MediaTypeBomscanBundle)))
	if err != nil {
		t.Fatal(err)
	}
	art = mutate.MediaType(art, types.OCIManifestSchema1)
	art = mutate.ConfigMediaType(art, types.MediaType(oci.MediaTypeBomscanBundle))
	ref, _ := name.NewTag(host + "/bundles/dup:v1")
	if err := remote.Write(ref, art); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	err = runSBOMWithStdin(ctx, []string{
		"sbom",
		"--sbom-ref", ref.Name(),
		"--cache", t.TempDir(),
		"--output", filepath.Join(t.TempDir(), "out"),
	}, strings.NewReader(""), &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), `duplicate service name "api"`) {
		t.Fatalf("expected duplicate service name error, got %v", err)
	}
}

func TestSBOMScanMissingPinsResolvedDigestAcrossTagMove(t *testing.T) {
	ctx := context.Background()
	reg := registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0)))

	imgV1 := makeRegistryTestImage(t, "first")
	digV1, err := imgV1.Digest()
	if err != nil {
		t.Fatal(err)
	}
	imgV2 := makeRegistryTestImage(t, "second")
	digV2, err := imgV2.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if digV1 == digV2 {
		t.Fatal("expected distinct image digests for v1 and v2")
	}

	var tagRef name.Tag
	var moved bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// After referrer discovery for digV1 completes, mutate the tag to imgV2 before scan-missing pulls.
		if !moved && strings.Contains(r.URL.Path, "/referrers/"+digV1.String()) {
			moved = true
			reg.ServeHTTP(w, r)
			go func() {
				_ = remote.Write(tagRef, imgV2)
			}()
			return
		}
		reg.ServeHTTP(w, r)
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")

	tagRef, err = name.NewTag(host + "/apps/mutable:latest")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(tagRef, imgV1); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(t.TempDir(), "pinned-out")
	var stdout, stderr bytes.Buffer
	err = runSBOMWithStdin(ctx, []string{
		"sbom",
		"--image", "app=" + tagRef.Name(),
		"--scan-missing",
		"--cataloger", "syft",
		"--syft", testFakeSyft(t),
		"--cache", t.TempDir(),
		"--output", outDir,
	}, strings.NewReader(""), &stdout, &stderr)
	if err != nil {
		t.Fatalf("--scan-missing failed: %v (stderr: %s)", err, stderr.String())
	}
	var rcpt sbomReceipt
	if err := json.Unmarshal(stdout.Bytes(), &rcpt); err != nil {
		t.Fatal(err)
	}
	if len(rcpt.Items) != 1 || rcpt.Items[0].Digest != digV1.String() {
		t.Fatalf("expected --scan-missing to pull pinned digest %s, got %+v", digV1, rcpt.Items)
	}
}

func TestReadBoundedFileRejectsOversizedManifest(t *testing.T) {
	p := filepath.Join(t.TempDir(), "manifest.json")
	if err := os.WriteFile(p, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBoundedFile(p, 16); err == nil {
		t.Fatal("expected oversized manifest file to fail")
	}
	got, err := readBoundedFile(p, 32)
	if err != nil || len(got) != 32 {
		t.Fatalf("expected exact-limit manifest file to succeed, got len=%d err=%v", len(got), err)
	}
}

func TestScanMissingAutoDoesNotReuseForcedSyft(t *testing.T) {
	server := httptest.NewServer(registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0))))
	defer server.Close()
	ref, err := name.NewTag(strings.TrimPrefix(server.URL, "http://") + "/apps/test:v1")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, makeRegistryTestImage(t, "ordinary file")); err != nil {
		t.Fatal(err)
	}
	syft, cache := testFakeSyft(t), t.TempDir()
	for _, mode := range []string{"syft", "auto"} {
		var stdout, stderr bytes.Buffer
		err := runSBOMWithStdin(t.Context(), []string{
			"sbom", "--image", "test=" + ref.Name(), "--scan-missing",
			"--cataloger", mode, "--syft", syft, "--cache", cache,
			"--output", filepath.Join(t.TempDir(), "output"),
		}, strings.NewReader(""), &stdout, &stderr)
		if err != nil {
			t.Fatalf("%s: %v (%s)", mode, err, stderr.String())
		}
		var receipt sbomReceipt
		if err := json.Unmarshal(stdout.Bytes(), &receipt); err != nil {
			t.Fatal(err)
		}
		if mode == "auto" && (len(receipt.Items) != 1 || receipt.Items[0].Source != "engine") {
			t.Fatalf("expected native scan of supported image, got %s", stdout.String())
		}
	}
}
