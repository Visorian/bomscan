package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/oci"
	"github.com/Visorian/bomscan/engine/internal/sboms"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

func setVersion(t *testing.T, value string) {
	t.Helper()
	previous := version
	version = value
	t.Cleanup(func() { version = previous })
}

// pushArtifact pushes payload as a one-layer artifact, attached to subject unless that is nil.
func pushArtifact(t *testing.T, repository name.Repository, mediaType string, payload []byte, subject *v1.Descriptor) string {
	t.Helper()
	artifact, err := mutate.AppendLayers(empty.Image, static.NewLayer(payload, types.MediaType(mediaType)))
	if err != nil {
		t.Fatal(err)
	}
	artifact = mutate.ConfigMediaType(mutate.MediaType(artifact, types.OCIManifestSchema1), types.MediaType(mediaType))
	if subject != nil {
		artifact = mutate.Subject(artifact, *subject).(v1.Image)
	}
	digest, err := artifact.Digest()
	if err != nil {
		t.Fatal(err)
	}
	ref := repository.Digest(digest.String())
	if err := remote.Write(ref, artifact); err != nil {
		t.Fatal(err)
	}
	return ref.Name()
}

// signedAttestation returns a Sigstore bundle and the PEM file of its public key.
func signedAttestation(t *testing.T, subject v1.Hash, predicate string) ([]byte, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	statement := fmt.Appendf(nil, `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"app","digest":{"sha256":%q}}],"predicateType":%q,"predicate":%s}`,
		subject.Hex, oci.PredicateTypeCycloneDX, predicate)
	signature := ed25519.Sign(private, oci.DSSEPAE(oci.MediaTypeInToto, statement))
	return fmt.Appendf(nil, `{"mediaType":%q,"dsseEnvelope":{"payloadType":%q,"payload":%q,"signatures":[{"sig":%q}]}}`,
		oci.MediaTypeSigstoreBundle, oci.MediaTypeInToto,
		base64.StdEncoding.EncodeToString(statement), base64.StdEncoding.EncodeToString(signature)), key
}

func collectBundle(t *testing.T, args ...string) ([]byte, *sboms.Bundle, sbomReceipt) {
	t.Helper()
	output := filepath.Join(t.TempDir(), "out")
	var stdout, stderr bytes.Buffer
	args = append([]string{"sbom", "--output", output}, args...)
	if err := runSBOMWithStdin(t.Context(), args, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatalf("%v: %v (%s)", args, err, stderr.String())
	}
	raw, err := os.ReadFile(filepath.Join(output, "bomscan-sboms.json"))
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := sboms.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	var receipt sbomReceipt
	if err := json.Unmarshal(stdout.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	return raw, bundle, receipt
}

func TestSBOMRecordsWhatItEstablishedAndKeepsSuppliedMetadata(t *testing.T) {
	server := httptest.NewServer(registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0))))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")
	const cdx = `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`
	push := func(app string) (name.Repository, v1.Descriptor) {
		image := makeRegistryTestImage(t, app)
		ref, err := name.NewTag(host + "/apps/" + app + ":v1")
		if err != nil {
			t.Fatal(err)
		}
		if err := remote.Write(ref, image); err != nil {
			t.Fatal(err)
		}
		desc, err := remote.Get(ref)
		if err != nil {
			t.Fatal(err)
		}
		return ref.Context(), desc.Descriptor
	}
	signed, signedDesc := push("signed")
	unsigned, _ := push("unsigned")
	attestation, key := signedAttestation(t, signedDesc.Digest, cdx)
	attestationRef := pushArtifact(t, signed, oci.MediaTypeSigstoreBundle, attestation, &signedDesc)

	setVersion(t, "1.0.0")
	first := &sboms.Generator{Name: "bomscan-engine", Version: "1.0.0"}
	amd64 := &sboms.Platform{OS: "linux", Architecture: "amd64"}
	verified := &sboms.Verification{Signature: sboms.Verified, TransparencyLog: sboms.NotChecked}
	unchecked := &sboms.Verification{Signature: sboms.NotChecked, TransparencyLog: sboms.NotChecked}
	cache := t.TempDir()
	var signedBundle []byte
	for _, test := range []struct {
		name         string
		args         []string
		source       string
		platform     *sboms.Platform
		verification *sboms.Verification
	}{
		{"signed image", []string{"--image", "app=" + signed.Tag("v1").Name(), "--public-key", key}, "attestation", amd64, verified},
		{"signed image without a key", []string{"--image", "app=" + signed.Tag("v1").Name()}, "oci", amd64, unchecked},
		{"unsigned image", []string{"--image", "app=" + unsigned.Tag("v1").Name(), "--scan-missing", "--cataloger", "native"}, "engine", amd64, unchecked},
		// Only the requested platform is known here, which says nothing about the image.
		{"attestation alone", []string{"--sbom-ref", "app=" + attestationRef, "--public-key", key}, "attestation", nil, verified},
	} {
		raw, bundle, receipt := collectBundle(t, append(test.args, "--cache", cache)...)
		if signedBundle == nil {
			signedBundle = raw
		}
		image, item := bundle.Images[0], receipt.Items[0]
		if !reflect.DeepEqual(bundle.Generator, first) || !reflect.DeepEqual(image.Generator, first) || image.Source != test.source ||
			!reflect.DeepEqual(image.Platform, test.platform) || !reflect.DeepEqual(image.Verification, test.verification) {
			t.Errorf("%s: unexpected record %+v (platform %+v, verification %+v)", test.name, image, image.Platform, image.Verification)
		}
		if !reflect.DeepEqual(item.Platform, test.platform) || !reflect.DeepEqual(item.Verification, test.verification) ||
			receipt.Verified != (test.verification == verified) || receipt.Platform.Architecture != "amd64" {
			t.Errorf("%s: unexpected receipt %+v", test.name, receipt)
		}
	}

	// A newer engine copies the record and marks its checks as supplied, with and without the cache.
	setVersion(t, "2.0.0")
	bundles, err := name.NewRepository(host + "/bundles")
	if err != nil {
		t.Fatal(err)
	}
	ref := pushArtifact(t, bundles, oci.MediaTypeBomscanBundle, signedBundle, nil)
	for range 2 {
		_, bundle, receipt := collectBundle(t, "--sbom-ref", ref, "--cache", cache)
		image := bundle.Images[0]
		claimed := &sboms.Verification{Signature: sboms.Verified, TransparencyLog: sboms.NotChecked, Supplied: true}
		if bundle.Generator.Version != "2.0.0" || !reflect.DeepEqual(image.Generator, first) || image.Source != "attestation" ||
			!reflect.DeepEqual(image.Platform, amd64) || !reflect.DeepEqual(image.Verification, claimed) {
			t.Fatalf("lost supplied metadata: %+v (verification %+v)", image, image.Verification)
		}
		if receipt.Verified || !reflect.DeepEqual(receipt.Items[0].Verification, claimed) {
			t.Fatalf("the receipt passes a claim off as a check: %+v", receipt)
		}
	}

	// What an earlier bundle leaves out stays unknown.
	old := fmt.Sprintf(`{"schema":"bomscan.sboms/v1","images":[{"service":"app","reference":"abc · Bundle only.","source":"Direct browser build","sbom":%s}]}`, cdx)
	raw, bundle, _ := collectBundle(t, "--sbom-ref", pushArtifact(t, bundles, oci.MediaTypeBomscanBundle, []byte(old), nil), "--cache", cache)
	image := bundle.Images[0]
	if image.Source != "engine" || image.Generator != nil || image.Platform != nil || image.Verification != nil || bytes.Contains(raw, []byte(`"digest"`)) {
		t.Fatalf("made up metadata for an earlier bundle: %s", raw)
	}
}

func TestMergeCommand(t *testing.T) {
	setVersion(t, "1.2.3")
	dir := t.TempDir()
	write := func(file, service string) string {
		path := filepath.Join(dir, file)
		data := fmt.Sprintf(`{"schema":"bomscan.sboms/v1","build":null,"images":[{"service":%q,"reference":"example/app","source":"file","sbom":{"bomFormat":"CycloneDX","specVersion":"1.6"}}]}`, service)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	web, api := write("1.json", "web"), write("2.json", "api")
	var stdout, stderr bytes.Buffer
	merge := func(output string, inputs ...string) error {
		return run(t.Context(), append([]string{"merge", "--output", output}, inputs...), nil, &stdout, &stderr)
	}
	output := filepath.Join(dir, "new", "bomscan-sboms.json")
	if err := merge(output, web, api); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := sboms.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Images) != 2 || bundle.Images[0].Service != "api" || *bundle.Generator != (sboms.Generator{Name: "bomscan-engine", Version: "1.2.3"}) {
		t.Fatalf("unexpected bundle: %s", raw)
	}
	if err := merge(output, api); err == nil {
		t.Error("replaced an existing file")
	}
	broken := filepath.Join(dir, "broken.json")
	if err := os.WriteFile(broken, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := merge(filepath.Join(dir, "other.json"), api, broken); err == nil || !strings.Contains(err.Error(), broken) {
		t.Errorf("expected an error naming the unreadable bundle, got %v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(output))
	if err != nil || len(entries) != 1 {
		t.Errorf("left files beside the output: %v, %v", entries, err)
	}
}
