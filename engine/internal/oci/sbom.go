package oci

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Visorian/bomscan/engine/internal/cachefs"
	"github.com/Visorian/bomscan/engine/internal/coverage"
	"github.com/Visorian/bomscan/engine/internal/errcode"
	"github.com/Visorian/bomscan/engine/internal/sboms"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

const (
	// MaxSBOMBytes bounds individual SBOM and attestation downloads (64 MiB).
	MaxSBOMBytes = 64 * 1024 * 1024

	MediaTypeCycloneDX      = "application/vnd.cyclonedx+json"
	MediaTypeBomscanBundle  = "application/vnd.bomscan.sboms.v1+json"
	MediaTypeSigstoreBundle = "application/vnd.dev.sigstore.bundle.v0.3+json"
	MediaTypeDSSEEnvelope   = "application/vnd.dsse.envelope.v1+json"
	MediaTypeInToto         = "application/vnd.in-toto+json"
	PredicateTypeCycloneDX  = "https://cyclonedx.org/bom"

	directSBOMCacheSchema = "bomscan.oci-sbom-cache/v2"
)

// ErrSBOMNotFound indicates that no OCI SBOM artifact or attestation exists for
// the requested image (distinct from registry, auth, format, or verification errors).
var ErrSBOMNotFound = errors.New("no OCI SBOM or attestation found")

var (
	errNonCycloneDXPredicate = errors.New("non-CycloneDX in-toto predicateType")
	errSubjectMismatch       = errors.New("attestation subject does not match requested digest")
)

// SBOMResolveOptions configures OCI SBOM and attestation resolution.
type SBOMResolveOptions struct {
	CacheRoot      string
	Platform       v1.Platform
	PublicKeys     []crypto.PublicKey
	KeyFingerprint string
	SBOMRepo       string
}

// ResolvedSBOM represents one resolved CycloneDX document and its provenance.
type ResolvedSBOM struct {
	Service        string          `json:"service"`
	Reference      string          `json:"reference"`
	Digest         string          `json:"digest"`
	SubjectDigest  string          `json:"subjectDigest,omitempty"`
	BundleDigest   string          `json:"bundleDigest,omitempty"`
	ArtifactDigest string          `json:"artifactDigest,omitempty"`
	Source         string          `json:"source"`
	SBOM           json.RawMessage `json:"sbom"`
	Cached         bool            `json:"cached"`
	// Platform is the one the image's index or config names, or a bundle's claim.
	Platform *sboms.Platform `json:"platform,omitempty"`
	// Supplied marks an entry of a bundle. Its generator and verification are
	// that bundle's claims. The caller sets both on other entries.
	Supplied     bool                `json:"supplied,omitempty"`
	Generator    *sboms.Generator    `json:"generator,omitempty"`
	Verification *sboms.Verification `json:"verification,omitempty"`
	// Coverage is known for the engine's own scans and as a bundle's claim.
	Coverage *coverage.Report `json:"coverage,omitempty"`
}

// suppliedSBOM returns a bundle's record with the metadata the bundle has for it.
func suppliedSBOM(image sboms.Image, artifactDigest v1.Hash, cached bool) ResolvedSBOM {
	source, known := sboms.Source(image.Source)
	if !known {
		source = "oci"
	}
	if image.Verification != nil {
		claimed := *image.Verification
		claimed.Supplied = true
		image.Verification = &claimed
	}
	return ResolvedSBOM{
		Service:        image.Service,
		Reference:      image.Reference,
		Digest:         image.Digest,
		ArtifactDigest: artifactDigest.String(),
		Source:         source,
		SBOM:           image.SBOM,
		Cached:         cached,
		Platform:       image.Platform,
		Supplied:       true,
		Generator:      image.Generator,
		Verification:   image.Verification,
		Coverage:       image.Coverage,
	}
}

func suppliedSBOMs(bundle *sboms.Bundle, artifactDigest v1.Hash, cached bool) []ResolvedSBOM {
	out := make([]ResolvedSBOM, 0, len(bundle.Images))
	for _, image := range bundle.Images {
		out = append(out, suppliedSBOM(image, artifactDigest, cached))
	}
	return out
}

// setPlatform records the platform of the resolved image on its SBOMs. The
// image overrules a bundle that names another one.
func setPlatform(items []ResolvedSBOM, image v1.Descriptor) {
	platform := sboms.PlatformOf(image.Platform)
	if platform == nil {
		return
	}
	for i, item := range items {
		if item.Digest == image.Digest.String() &&
			(item.Platform == nil || item.Platform.OS != platform.OS || item.Platform.Architecture != platform.Architecture) {
			items[i].Platform = platform
		}
	}
}

// LoadPublicKeys parses one or more PEM files (each may hold multiple PUBLIC KEY blocks)
// and returns the parsed keys along with a deterministic fingerprint of the key set.
func LoadPublicKeys(paths []string) ([]crypto.PublicKey, string, error) {
	if len(paths) == 0 {
		return nil, "unsigned", nil
	}
	var keys []crypto.PublicKey
	var derFingerprints []string
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, "", fmt.Errorf("read public key %s: %w", path, err)
		}
		found := 0
		rest := raw
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			var key crypto.PublicKey
			var err error
			switch block.Type {
			case "PUBLIC KEY":
				key, err = x509.ParsePKIXPublicKey(block.Bytes)
			case "RSA PUBLIC KEY":
				key, err = x509.ParsePKCS1PublicKey(block.Bytes)
			default:
				continue
			}
			if err != nil {
				return nil, "", fmt.Errorf("parse public key %s: %w", path, err)
			}
			switch key.(type) {
			case *ecdsa.PublicKey, *rsa.PublicKey, ed25519.PublicKey:
			default:
				return nil, "", fmt.Errorf("unsupported public key type in %s: %T", path, key)
			}
			pkix, err := x509.MarshalPKIXPublicKey(key)
			if err != nil {
				return nil, "", fmt.Errorf("marshal public key %s: %w", path, err)
			}
			sum := sha256.Sum256(pkix)
			keys = append(keys, key)
			derFingerprints = append(derFingerprints, hex.EncodeToString(sum[:]))
			found++
		}
		if found == 0 {
			return nil, "", fmt.Errorf("public key file %s contains no PEM PUBLIC KEY block", path)
		}
	}
	sort.Strings(derFingerprints)
	h := sha256.New()
	for _, fp := range derFingerprints {
		fmt.Fprintln(h, fp)
	}
	return keys, "verified:" + hex.EncodeToString(h.Sum(nil)), nil
}

type sigstoreBundle struct {
	MediaType    string        `json:"mediaType"`
	DSSEEnvelope *dsseEnvelope `json:"dsseEnvelope"`
}

type dsseEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []dsseSignature `json:"signatures"`
}

type dsseSignature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"`
}

type inTotoStatement struct {
	Type          string          `json:"_type"`
	Subject       []inTotoSubject `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

type inTotoSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// DSSEPAE constructs the DSSE v1 Pre-Authentication Encoding for payloadType and payload.
func DSSEPAE(payloadType string, payload []byte) []byte {
	header := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, 0, len(header)+len(payload))
	out = append(out, header...)
	out = append(out, payload...)
	return out
}

func verifyDSSE(env *dsseEnvelope, keys []crypto.PublicKey) ([]byte, error) {
	if env == nil {
		return nil, errors.New("Sigstore bundle is missing dsseEnvelope")
	}
	if env.PayloadType != MediaTypeInToto {
		return nil, fmt.Errorf("unexpected DSSE payloadType %q (expected %q)", env.PayloadType, MediaTypeInToto)
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("decode DSSE payload: %w", err)
	}
	if len(keys) == 0 {
		return payload, nil
	}
	if len(env.Signatures) == 0 {
		return nil, signatureError(errcode.MissingSignature, errors.New("DSSE envelope has no signatures"))
	}
	pae := DSSEPAE(env.PayloadType, payload)
	for _, entry := range env.Signatures {
		sig, err := base64.StdEncoding.DecodeString(entry.Sig)
		if err != nil || len(sig) == 0 {
			continue
		}
		for _, key := range keys {
			if verifySignature(key, pae, sig) {
				return payload, nil
			}
		}
	}
	return nil, signatureError(errcode.InvalidSignature, errors.New("DSSE attestation signature did not verify against any configured public key"))
}

func signatureError(code string, err error) error {
	return &errcode.Failure{Code: code, Err: err}
}

// refusal codes err, the join of the reasons why each attestation was refused.
// The signature is only missing if every attestation lacks one.
func refusal(reasons []error, err error) error {
	code := errcode.MissingSignature
	for _, reason := range reasons {
		if errcode.Of(reason) != errcode.MissingSignature {
			code = errcode.InvalidSignature
		}
	}
	return signatureError(code, err)
}

func verifySignature(key crypto.PublicKey, pae, sig []byte) bool {
	switch pub := key.(type) {
	case *ecdsa.PublicKey:
		var digest []byte
		switch pub.Curve {
		case elliptic.P256():
			sum := sha256.Sum256(pae)
			digest = sum[:]
		case elliptic.P384():
			sum := sha512.Sum384(pae)
			digest = sum[:]
		case elliptic.P521():
			sum := sha512.Sum512(pae)
			digest = sum[:]
		default:
			sum := sha256.Sum256(pae)
			digest = sum[:]
		}
		return ecdsa.VerifyASN1(pub, digest, sig)
	case *rsa.PublicKey:
		s256 := sha256.Sum256(pae)
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, s256[:], sig) == nil {
			return true
		}
		if rsa.VerifyPSS(pub, crypto.SHA256, s256[:], sig, nil) == nil {
			return true
		}
		s384 := sha512.Sum384(pae)
		if rsa.VerifyPKCS1v15(pub, crypto.SHA384, s384[:], sig) == nil {
			return true
		}
		if rsa.VerifyPSS(pub, crypto.SHA384, s384[:], sig, nil) == nil {
			return true
		}
		s512 := sha512.Sum512(pae)
		if rsa.VerifyPKCS1v15(pub, crypto.SHA512, s512[:], sig) == nil {
			return true
		}
		return rsa.VerifyPSS(pub, crypto.SHA512, s512[:], sig, nil) == nil
	case ed25519.PublicKey:
		return ed25519.Verify(pub, pae, sig)
	default:
		return false
	}
}

func parseAttestationBytes(raw []byte, keys []crypto.PublicKey, expectedSubjects []string) (json.RawMessage, string, error) {
	var env *dsseEnvelope
	var bundle sigstoreBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, "", fmt.Errorf("parse attestation JSON: %w", err)
	}
	if bundle.DSSEEnvelope != nil {
		env = bundle.DSSEEnvelope
	} else {
		var direct dsseEnvelope
		if err := json.Unmarshal(raw, &direct); err == nil && direct.PayloadType != "" && direct.Payload != "" {
			env = &direct
		}
	}
	payload, err := verifyDSSE(env, keys)
	if err != nil {
		return nil, "", err
	}
	var stmt inTotoStatement
	if err := json.Unmarshal(payload, &stmt); err != nil {
		return nil, "", fmt.Errorf("parse in-toto statement: %w", err)
	}
	if stmt.PredicateType != PredicateTypeCycloneDX {
		return nil, "", fmt.Errorf("%w: %q (expected %q)", errNonCycloneDXPredicate, stmt.PredicateType, PredicateTypeCycloneDX)
	}
	if err := sboms.CheckCycloneDX(stmt.Predicate); err != nil {
		return nil, "", fmt.Errorf("attestation predicate is invalid CycloneDX: %w", err)
	}
	subjects := collectSHA256Subjects(stmt.Subject)
	if len(subjects) == 0 {
		return nil, "", errors.New("in-toto statement has no sha256 subject digest")
	}
	if len(expectedSubjects) > 0 {
		for _, want := range expectedSubjects {
			for _, got := range subjects {
				if got == want {
					return stmt.Predicate, got, nil
				}
			}
		}
		return nil, "", fmt.Errorf("%w: got %s, want %s", errSubjectMismatch, strings.Join(subjects, ", "), strings.Join(expectedSubjects, ", "))
	}
	if len(subjects) > 1 {
		return nil, "", fmt.Errorf("direct attestation names multiple distinct sha256 subjects: %s", strings.Join(subjects, ", "))
	}
	return stmt.Predicate, subjects[0], nil
}

func collectSHA256Subjects(subjects []inTotoSubject) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, s := range subjects {
		sum := strings.ToLower(strings.TrimSpace(s.Digest["sha256"]))
		if len(sum) != 64 || !isLowerHex(sum) {
			continue
		}
		d := "sha256:" + sum
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func isLowerHex(value string) bool {
	for i := range len(value) {
		c := value[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ErrorCode returns the code of a registry's refusal, or "" for other errors.
func ErrorCode(err error) string {
	if isNotFoundErr(err) {
		return errcode.NotFound
	}
	var terr *transport.Error
	if !errors.As(err, &terr) {
		return ""
	}
	denied := terr.StatusCode == http.StatusUnauthorized || terr.StatusCode == http.StatusForbidden
	for _, d := range terr.Errors {
		denied = denied || d.Code == transport.UnauthorizedErrorCode || d.Code == transport.DeniedErrorCode
	}
	if denied {
		return errcode.AccessDenied
	}
	return ""
}

func isNotFoundErr(err error) bool {
	var terr *transport.Error
	if errors.As(err, &terr) {
		if terr.StatusCode == http.StatusNotFound {
			return true
		}
		for _, d := range terr.Errors {
			if d.Code == transport.ManifestUnknownErrorCode || d.Code == transport.NameUnknownErrorCode || d.Code == transport.BlobUnknownErrorCode {
				return true
			}
		}
	}
	return false
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, limitError("OCI SBOM payload", limit)
	}
	return data, nil
}

func limitError(what string, limit int64) error {
	return &errcode.Failure{Code: errcode.LimitExceeded, Err: fmt.Errorf("%s exceeds %d-byte limit", what, limit)}
}

func pullRemoteOptions(ctx context.Context) []remote.Option {
	return sharedPullOptions(ctx)
}

func mediaTypeBase(mt string) string {
	base, _, _ := strings.Cut(mt, ";")
	return strings.TrimSpace(strings.ToLower(base))
}

func isSigstoreMediaType(mt string) bool {
	base := mediaTypeBase(mt)
	return base == MediaTypeSigstoreBundle || base == MediaTypeDSSEEnvelope || base == MediaTypeInToto
}

func isCycloneDXMediaType(mt string) bool {
	return mediaTypeBase(mt) == MediaTypeCycloneDX
}

func isBomscanBundleMediaType(mt string) bool {
	return mediaTypeBase(mt) == MediaTypeBomscanBundle
}

func descriptorKind(desc v1.Descriptor) string {
	if desc.Annotations != nil {
		if pt := desc.Annotations["dev.sigstore.bundle.predicateType"]; pt != "" && pt != PredicateTypeCycloneDX {
			return ""
		}
		if desc.Annotations["dev.sigstore.bundle.predicateType"] == PredicateTypeCycloneDX {
			return "attestation"
		}
	}
	if isSigstoreMediaType(desc.ArtifactType) || isSigstoreMediaType(string(desc.MediaType)) {
		return "attestation"
	}
	if isBomscanBundleMediaType(desc.ArtifactType) || isBomscanBundleMediaType(string(desc.MediaType)) {
		return "bundle"
	}
	if isCycloneDXMediaType(desc.ArtifactType) || isCycloneDXMediaType(string(desc.MediaType)) {
		return "cyclonedx"
	}
	return ""
}

func manifestKind(m *v1.Manifest) string {
	if isSigstoreMediaType(m.ArtifactType) || isSigstoreMediaType(string(m.Config.MediaType)) {
		return "attestation"
	}
	if m.Annotations != nil && m.Annotations["dev.sigstore.bundle.predicateType"] == PredicateTypeCycloneDX {
		return "attestation"
	}
	if isBomscanBundleMediaType(m.ArtifactType) || isBomscanBundleMediaType(string(m.Config.MediaType)) {
		return "bundle"
	}
	if isCycloneDXMediaType(m.ArtifactType) || isCycloneDXMediaType(string(m.Config.MediaType)) {
		return "cyclonedx"
	}
	for _, layer := range m.Layers {
		if isSigstoreMediaType(string(layer.MediaType)) {
			return "attestation"
		}
		if isBomscanBundleMediaType(string(layer.MediaType)) {
			return "bundle"
		}
		if isCycloneDXMediaType(string(layer.MediaType)) {
			return "cyclonedx"
		}
	}
	return ""
}

// fetchArtifactPayload fetches the first layer payload of an OCI artifact/attestation manifest,
// caching verified blob bytes immutably by repository and digest under <cacheRoot>/oci-sboms/blobs/.
func fetchArtifactPayload(ctx context.Context, cacheRoot string, repo name.Repository, manifestDigest v1.Hash) (*v1.Manifest, []byte, bool, error) {
	return fetchArtifactPayloadWithManifest(ctx, cacheRoot, repo, manifestDigest, nil, nil)
}

func fetchArtifactPayloadWithManifest(ctx context.Context, cacheRoot string, repo name.Repository, manifestDigest v1.Hash, rawManifest []byte, manifest *v1.Manifest) (*v1.Manifest, []byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, false, err
	}
	if cacheRoot != "" {
		if m, payload, ok := readCachedArtifactBlob(cacheRoot, repo.Name(), manifestDigest); ok {
			return m, payload, true, nil
		}
	}
	var rc io.ReadCloser
	if manifest != nil && len(rawManifest) > 0 {
		if len(manifest.Layers) == 0 {
			return nil, nil, false, fmt.Errorf("OCI artifact %s@%s has no layers", repo.Name(), manifestDigest.String())
		}
		layerIdx := selectSBOMLayerIndex(manifest)
		ldesc := manifest.Layers[layerIdx]
		if ldesc.Size > MaxSBOMBytes {
			return nil, nil, false, limitError("OCI SBOM payload", MaxSBOMBytes)
		}
		layer, err := remote.Layer(repo.Digest(ldesc.Digest.String()), pullRemoteOptions(ctx)...)
		if err != nil {
			return nil, nil, false, fmt.Errorf("fetch OCI artifact layer %s@%s: %w", repo.Name(), ldesc.Digest.String(), err)
		}
		rc, err = layer.Compressed()
		if err != nil {
			return nil, nil, false, err
		}
		defer rc.Close()
		payload, err := readBounded(rc, MaxSBOMBytes)
		if err != nil {
			return nil, nil, false, err
		}
		if ldesc.Digest.Algorithm == "sha256" {
			gotSum := sha256.Sum256(payload)
			if hex.EncodeToString(gotSum[:]) != ldesc.Digest.Hex {
				return nil, nil, false, fmt.Errorf("artifact layer %s failed sha256 integrity check", ldesc.Digest)
			}
		}
		if cacheRoot != "" {
			_ = writeCachedArtifactBlob(ctx, cacheRoot, repo.Name(), manifestDigest, rawManifest, payload)
		}
		return manifest, payload, false, nil
	}
	img, err := remote.Image(repo.Digest(manifestDigest.String()), pullRemoteOptions(ctx)...)
	if err != nil {
		return nil, nil, false, fmt.Errorf("fetch OCI artifact %s@%s: %w", repo.Name(), manifestDigest.String(), err)
	}
	rawManifest, err = img.RawManifest()
	if err != nil {
		return nil, nil, false, err
	}
	if int64(len(rawManifest)) > MaxSBOMBytes {
		return nil, nil, false, limitError("OCI artifact manifest", MaxSBOMBytes)
	}
	actualDigest, _, err := v1.SHA256(bytes.NewReader(rawManifest))
	if err != nil {
		return nil, nil, false, err
	}
	if actualDigest != manifestDigest {
		return nil, nil, false, fmt.Errorf("artifact manifest %s failed integrity check (got %s)", manifestDigest, actualDigest)
	}
	manifest, err = v1.ParseManifest(bytes.NewReader(rawManifest))
	if err != nil {
		return nil, nil, false, err
	}
	layers, err := img.Layers()
	if err != nil {
		return nil, nil, false, err
	}
	if len(layers) == 0 {
		return nil, nil, false, fmt.Errorf("OCI artifact %s@%s has no layers", repo.Name(), manifestDigest.String())
	}
	layerIdx := selectSBOMLayerIndex(manifest)
	if layerIdx < len(manifest.Layers) && manifest.Layers[layerIdx].Size > MaxSBOMBytes {
		return nil, nil, false, limitError("OCI SBOM payload", MaxSBOMBytes)
	}
	rc, err = layers[layerIdx].Compressed()
	if err != nil {
		return nil, nil, false, err
	}
	defer rc.Close()
	payload, err := readBounded(rc, MaxSBOMBytes)
	if err != nil {
		return nil, nil, false, err
	}
	if layerIdx < len(manifest.Layers) && manifest.Layers[layerIdx].Digest.Algorithm == "sha256" {
		gotSum := sha256.Sum256(payload)
		if hex.EncodeToString(gotSum[:]) != manifest.Layers[layerIdx].Digest.Hex {
			return nil, nil, false, fmt.Errorf("artifact layer %s failed sha256 integrity check", manifest.Layers[layerIdx].Digest)
		}
	}
	if cacheRoot != "" {
		_ = writeCachedArtifactBlob(ctx, cacheRoot, repo.Name(), manifestDigest, rawManifest, payload)
	}
	return manifest, payload, false, nil
}

func selectSBOMLayerIndex(manifest *v1.Manifest) int {
	for i, ldesc := range manifest.Layers {
		mt := string(ldesc.MediaType)
		if isSigstoreMediaType(mt) || isBomscanBundleMediaType(mt) || isCycloneDXMediaType(mt) {
			return i
		}
	}
	return 0
}

type cachedArtifactEnvelope struct {
	Repository     string `json:"repository"`
	ManifestDigest string `json:"manifestDigest"`
	Manifest       string `json:"manifest"`
	PayloadBase64  string `json:"payloadBase64"`
	PayloadSHA256  string `json:"payloadSha256"`
}

func artifactBlobCachePath(cacheRoot, repoName string, digest v1.Hash) string {
	repoSum := sha256.Sum256([]byte(repoName))
	return filepath.Join(cacheRoot, "oci-sboms", "blobs", hex.EncodeToString(repoSum[:16]), digest.Algorithm, digest.Hex+".json")
}

func readCachedArtifactBlob(cacheRoot, repoName string, digest v1.Hash) (*v1.Manifest, []byte, bool) {
	if digest.Algorithm != "sha256" || !isLowerHex(digest.Hex) {
		return nil, nil, false
	}
	raw, err := os.ReadFile(artifactBlobCachePath(cacheRoot, repoName, digest))
	if err != nil {
		return nil, nil, false
	}
	var env cachedArtifactEnvelope
	if json.Unmarshal(raw, &env) != nil || env.Repository != repoName || env.ManifestDigest != digest.String() {
		return nil, nil, false
	}
	actual, _, err := v1.SHA256(strings.NewReader(env.Manifest))
	if err != nil || actual != digest {
		return nil, nil, false
	}
	payload, err := base64.StdEncoding.DecodeString(env.PayloadBase64)
	if err != nil {
		return nil, nil, false
	}
	sum := sha256.Sum256(payload)
	if hex.EncodeToString(sum[:]) != env.PayloadSHA256 {
		return nil, nil, false
	}
	manifest, err := v1.ParseManifest(strings.NewReader(env.Manifest))
	if err != nil {
		return nil, nil, false
	}
	return manifest, payload, true
}

func writeCachedArtifactBlob(ctx context.Context, cacheRoot, repoName string, digest v1.Hash, rawManifest, payload []byte) error {
	if digest.Algorithm != "sha256" || !isLowerHex(digest.Hex) {
		return nil
	}
	path := artifactBlobCachePath(cacheRoot, repoName, digest)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	sum := sha256.Sum256(payload)
	data, err := json.Marshal(cachedArtifactEnvelope{
		Repository:     repoName,
		ManifestDigest: digest.String(),
		Manifest:       string(rawManifest),
		PayloadBase64:  base64.StdEncoding.EncodeToString(payload),
		PayloadSHA256:  hex.EncodeToString(sum[:]),
	})
	if err != nil {
		return err
	}
	return cachefs.WriteFile(path, append(data, '\n'), 0644)
}

type directCacheRecord struct {
	SchemaVersion string         `json:"schemaVersion"`
	CacheKey      string         `json:"cacheKey"`
	Items         []ResolvedSBOM `json:"items"`
	ItemsSHA256   string         `json:"itemsSha256"`
}

func directCacheKey(repo, digest, platform, sbomRepo, keyFingerprint string) string {
	h := sha256.New()
	fmt.Fprintln(h, directSBOMCacheSchema)
	fmt.Fprintln(h, repo)
	fmt.Fprintln(h, digest)
	fmt.Fprintln(h, platform)
	fmt.Fprintln(h, sbomRepo)
	fmt.Fprintln(h, keyFingerprint)
	return hex.EncodeToString(h.Sum(nil))
}

func readDirectCache(cacheRoot, key string) ([]ResolvedSBOM, bool) {
	if cacheRoot == "" {
		return nil, false
	}
	path := filepath.Join(cacheRoot, "oci-sboms", "direct", key+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var rec directCacheRecord
	if json.Unmarshal(raw, &rec) != nil || rec.SchemaVersion != directSBOMCacheSchema || rec.CacheKey != key || len(rec.Items) == 0 {
		return nil, false
	}
	encoded, err := json.Marshal(rec.Items)
	if err != nil {
		return nil, false
	}
	sum := sha256.Sum256(encoded)
	if hex.EncodeToString(sum[:]) != rec.ItemsSHA256 {
		return nil, false
	}
	for i := range rec.Items {
		if err := sboms.CheckCycloneDX(rec.Items[i].SBOM); err != nil {
			return nil, false
		}
		rec.Items[i].Cached = true
	}
	return rec.Items, true
}

func writeDirectCache(ctx context.Context, cacheRoot, key string, items []ResolvedSBOM) error {
	if cacheRoot == "" || len(items) == 0 {
		return nil
	}
	dir := filepath.Join(cacheRoot, "oci-sboms", "direct")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	toStore := make([]ResolvedSBOM, len(items))
	copy(toStore, items)
	for i := range toStore {
		toStore[i].Cached = false
	}
	encoded, err := json.Marshal(toStore)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(encoded)
	data, err := json.Marshal(directCacheRecord{
		SchemaVersion: directSBOMCacheSchema,
		CacheKey:      key,
		Items:         toStore,
		ItemsSHA256:   hex.EncodeToString(sum[:]),
	})
	if err != nil {
		return err
	}
	return cachefs.WriteFile(filepath.Join(dir, key+".json"), append(data, '\n'), 0644)
}

// ResolveDirectSBOMArtifact pulls a direct OCI SBOM artifact, multi-image bomscan.sboms/v1 bundle,
// or Sigstore bundle (or resolves an SBOM/attestation referrer attached to the referenced manifest).
// Pinned @sha256: references hit the immutable local cache without contacting the registry when
// source repository, platform, and verification key set match. Mutable tags always resolve live.
func ResolveDirectSBOMArtifact(ctx context.Context, defaultService, reference string, opts SBOMResolveOptions) ([]ResolvedSBOM, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ref, err := name.ParseReference(reference)
	if err != nil {
		return nil, fmt.Errorf("SBOM reference %q: %w", reference, err)
	}
	keyFP := opts.KeyFingerprint
	if keyFP == "" {
		if len(opts.PublicKeys) == 0 {
			keyFP = "unsigned"
		} else {
			return nil, errors.New("KeyFingerprint is required when PublicKeys are configured")
		}
	}
	platStr := opts.Platform.String()
	repoName := ref.Context().Name()
	pinned, isDigest := ref.(name.Digest)
	if isDigest {
		cacheKey := directCacheKey(repoName, pinned.DigestStr(), platStr, opts.SBOMRepo, keyFP)
		if cached, ok := readDirectCache(opts.CacheRoot, cacheKey); ok {
			return applyDefaultService(cached, defaultService), nil
		}
	}

	desc, err := remote.Get(ref, pullRemoteOptions(ctx)...)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", reference, err)
	}
	resolvedDigest := desc.Digest
	var platform *v1.Platform
	var indexDigest *v1.Hash
	if desc.MediaType.IsIndex() {
		idxDig := desc.Digest
		indexDigest = &idxDig
		idx, err := desc.ImageIndex()
		if err != nil {
			return nil, fmt.Errorf("read index %s: %w", reference, err)
		}
		sel, selErr := selectPlatformDescriptor(idx, opts.Platform)
		if selErr != nil {
			// A release or artifact index without platform descriptors may still carry an
			// SBOM bundle or attestation referrer directly on the referenced index digest.
			refItems, refErr := resolveFromReferrers(ctx, "", ref.Context(), []v1.Hash{desc.Digest}, desc.Digest, opts, true)
			if refErr == nil {
				return applyDefaultService(refItems, defaultService), nil
			}
			if !errors.Is(refErr, ErrSBOMNotFound) {
				return nil, refErr
			}
			return nil, fmt.Errorf("select platform %s for %s: %w", opts.Platform.String(), reference, selErr)
		}
		resolvedDigest = sel.Digest
		platform = sel.Platform
	} else if img, err := desc.Image(); err == nil {
		if cfg, err := img.ConfigFile(); err == nil && (cfg.OS != "" || cfg.Architecture != "") {
			if err := sboms.CheckPlatform(cfg, opts.Platform); err != nil {
				return nil, fmt.Errorf("artifact %s: %w", reference, err)
			}
			platform = cfg.Platform()
		}
	}

	// For a mutable tag, now that we resolved its current digest, check if we already cached it.
	if !isDigest {
		cacheKey := directCacheKey(repoName, resolvedDigest.String(), platStr, opts.SBOMRepo, keyFP)
		if cached, ok := readDirectCache(opts.CacheRoot, cacheKey); ok {
			return applyDefaultService(cached, defaultService), nil
		}
	}

	var rawManifest []byte
	var manifest *v1.Manifest
	if !desc.MediaType.IsIndex() && desc.Digest == resolvedDigest && len(desc.Manifest) > 0 {
		if int64(len(desc.Manifest)) > MaxSBOMBytes {
			return nil, limitError("OCI artifact manifest", MaxSBOMBytes)
		}
		actualDigest, _, err := v1.SHA256(bytes.NewReader(desc.Manifest))
		if err != nil {
			return nil, err
		}
		if actualDigest != resolvedDigest {
			return nil, fmt.Errorf("artifact manifest %s failed integrity check (got %s)", resolvedDigest, actualDigest)
		}
		manifest, err = v1.ParseManifest(bytes.NewReader(desc.Manifest))
		if err != nil {
			return nil, err
		}
		rawManifest = desc.Manifest
	} else {
		rawManifest, manifest, err = fetchManifestOnly(ctx, ref.Context(), resolvedDigest)
		if err != nil {
			return nil, err
		}
	}
	items, immutable, err := decodeDirectArtifactOrReferrers(ctx, ref.Context(), resolvedDigest, indexDigest, rawManifest, manifest, opts)
	if err != nil {
		return nil, err
	}
	setPlatform(items, v1.Descriptor{Digest: resolvedDigest, Platform: platform})

	// Only cache direct immutable artifacts; referrer discovery is mutable and must re-query the registry.
	if immutable {
		resolvedKey := directCacheKey(repoName, resolvedDigest.String(), platStr, opts.SBOMRepo, keyFP)
		_ = writeDirectCache(ctx, opts.CacheRoot, resolvedKey, items)
		if isDigest && pinned.DigestStr() != resolvedDigest.String() {
			pinnedKey := directCacheKey(repoName, pinned.DigestStr(), platStr, opts.SBOMRepo, keyFP)
			_ = writeDirectCache(ctx, opts.CacheRoot, pinnedKey, items)
		}
	}
	return applyDefaultService(items, defaultService), nil
}

func fetchManifestOnly(ctx context.Context, repo name.Repository, manifestDigest v1.Hash) ([]byte, *v1.Manifest, error) {
	desc, err := remote.Get(repo.Digest(manifestDigest.String()), pullRemoteOptions(ctx)...)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch OCI manifest %s@%s: %w", repo.Name(), manifestDigest.String(), err)
	}
	if int64(len(desc.Manifest)) > MaxSBOMBytes {
		return nil, nil, limitError("OCI artifact manifest", MaxSBOMBytes)
	}
	actualDigest, _, err := v1.SHA256(bytes.NewReader(desc.Manifest))
	if err != nil {
		return nil, nil, err
	}
	if actualDigest != manifestDigest {
		return nil, nil, fmt.Errorf("artifact manifest %s failed integrity check (got %s)", manifestDigest, actualDigest)
	}
	m, err := v1.ParseManifest(bytes.NewReader(desc.Manifest))
	return desc.Manifest, m, err
}

func applyDefaultService(items []ResolvedSBOM, defaultService string) []ResolvedSBOM {
	if defaultService == "" || len(items) != 1 {
		return items
	}
	out := make([]ResolvedSBOM, len(items))
	copy(out, items)
	out[0].Service = defaultService
	return out
}

func decodeDirectArtifactOrReferrers(
	ctx context.Context,
	repo name.Repository,
	artifactDigest v1.Hash,
	indexDigest *v1.Hash,
	rawManifest []byte,
	manifest *v1.Manifest,
	opts SBOMResolveOptions,
) ([]ResolvedSBOM, bool, error) {
	requireVerified := len(opts.PublicKeys) > 0
	kind := manifestKind(manifest)
	pinnedRef := repo.Digest(artifactDigest.String()).Name()

	// 1. Direct Sigstore attestation bundle manifest.
	if kind == "attestation" {
		_, payload, _, err := fetchArtifactPayloadWithManifest(ctx, opts.CacheRoot, repo, artifactDigest, rawManifest, manifest)
		if err != nil {
			return nil, false, err
		}
		sbom, subjectDigest, err := parseAttestationBytes(payload, opts.PublicKeys, nil)
		if err != nil {
			return nil, false, fmt.Errorf("verify attestation %s: %w", pinnedRef, err)
		}
		src := "oci"
		if requireVerified {
			src = "attestation"
		}
		return []ResolvedSBOM{{
			Reference:      pinnedRef,
			Digest:         subjectDigest,
			SubjectDigest:  subjectDigest,
			BundleDigest:   artifactDigest.String(),
			ArtifactDigest: artifactDigest.String(),
			Source:         src,
			SBOM:           sbom,
		}}, true, nil
	}

	// 2. Direct bomscan.sboms/v1 bundle artifact (only allowed when verification keys are not supplied,
	// unless it carries a verified attestation referrer checked without downloading unsigned subject layers).
	if kind == "bundle" {
		if requireVerified {
			items, err := resolveVerifiedReferrerForArtifact(ctx, "", repo, artifactDigest, opts)
			return items, false, err
		}
		_, payload, _, err := fetchArtifactPayloadWithManifest(ctx, opts.CacheRoot, repo, artifactDigest, rawManifest, manifest)
		if err != nil {
			return nil, false, err
		}
		bundle, err := sboms.Parse(payload)
		if err != nil {
			return nil, false, fmt.Errorf("read SBOM bundle %s: %w", pinnedRef, err)
		}
		return suppliedSBOMs(bundle, artifactDigest, false), true, nil
	}

	// 3. Direct single CycloneDX document artifact.
	if kind == "cyclonedx" {
		if requireVerified {
			items, err := resolveVerifiedReferrerForArtifact(ctx, "", repo, artifactDigest, opts)
			return items, false, err
		}
		_, payload, _, err := fetchArtifactPayloadWithManifest(ctx, opts.CacheRoot, repo, artifactDigest, rawManifest, manifest)
		if err != nil {
			return nil, false, err
		}
		if err := sboms.CheckCycloneDX(payload); err != nil {
			return nil, false, fmt.Errorf("invalid CycloneDX artifact %s: %w", pinnedRef, err)
		}
		return []ResolvedSBOM{{
			Reference:      pinnedRef,
			Digest:         artifactDigest.String(),
			ArtifactDigest: artifactDigest.String(),
			Source:         "oci",
			SBOM:           json.RawMessage(payload),
		}}, true, nil
	}

	// 4. Subject manifest is another OCI artifact (e.g. a 0-layer release record, image, or index)
	// carrying an SBOM bundle, CycloneDX document, or Sigstore attestation as an OCI 1.1 referrer.
	// Discover referrers WITHOUT downloading any layer of the subject manifest. When the original
	// reference was an OCI index, check referrers attached directly to the referenced index first
	// so multi-image release bundles attached to the index retain all entries, then fall back to
	// referrers on the selected child manifest.
	if indexDigest != nil && *indexDigest != artifactDigest {
		idxItems, idxErr := resolveFromReferrers(ctx, "", repo, []v1.Hash{*indexDigest}, *indexDigest, opts, true)
		if idxErr == nil {
			return idxItems, false, nil
		}
		if !errors.Is(idxErr, ErrSBOMNotFound) {
			return nil, false, idxErr
		}
	}
	items, err := resolveFromReferrers(ctx, "", repo, []v1.Hash{artifactDigest}, artifactDigest, opts, true)
	if err == nil {
		return items, false, nil
	}
	if !errors.Is(err, ErrSBOMNotFound) {
		return nil, false, err
	}

	// 5. Fallback for untyped single-layer SBOM blobs pushed with generic media types (unsigned mode only).
	// Only probe manifests with exactly one layer, propagate fetch/integrity errors, and mark the
	// result non-immutable so future runs still check for newly attached preferred SBOM referrers
	// (while the layer bytes themselves remain cached in the blob cache).
	if !requireVerified && len(manifest.Layers) == 1 && manifest.Layers[0].Size <= MaxSBOMBytes {
		_, payload, _, fetchErr := fetchArtifactPayloadWithManifest(ctx, opts.CacheRoot, repo, artifactDigest, rawManifest, manifest)
		if fetchErr != nil {
			return nil, false, fetchErr
		}
		if isBomscanBundlePayload(payload) {
			bundle, parseErr := sboms.Parse(payload)
			if parseErr != nil {
				return nil, false, fmt.Errorf("read SBOM bundle %s: %w", pinnedRef, parseErr)
			}
			return suppliedSBOMs(bundle, artifactDigest, false), false, nil
		}
		if sboms.CheckCycloneDX(payload) == nil {
			return []ResolvedSBOM{{
				Reference:      pinnedRef,
				Digest:         artifactDigest.String(),
				ArtifactDigest: artifactDigest.String(),
				Source:         "oci",
				SBOM:           json.RawMessage(payload),
			}}, false, nil
		}
	}

	if requireVerified {
		return nil, false, signatureError(errcode.MissingSignature, fmt.Errorf("verification key supplied, refusing unsigned or unattested OCI artifact %s", pinnedRef))
	}
	return nil, false, fmt.Errorf("%s is neither a CycloneDX/bundle artifact nor carries an SBOM referrer", pinnedRef)
}

func resolveVerifiedReferrerForArtifact(
	ctx context.Context,
	defaultService string,
	repo name.Repository,
	artifactDigest v1.Hash,
	opts SBOMResolveOptions,
) ([]ResolvedSBOM, error) {
	items, err := resolveFromReferrers(ctx, defaultService, repo, []v1.Hash{artifactDigest}, artifactDigest, opts, true)
	if err != nil {
		if errors.Is(err, ErrSBOMNotFound) {
			return nil, signatureError(errcode.MissingSignature, fmt.Errorf("verification key supplied, refusing unsigned OCI SBOM artifact %s@%s", repo.Name(), artifactDigest.String()))
		}
		return nil, err
	}
	return items, nil
}

func isBomscanBundlePayload(payload []byte) bool {
	var probe struct {
		Schema string `json:"schema"`
	}
	return json.Unmarshal(payload, &probe) == nil && probe.Schema == "bomscan.sboms/v1"
}

// ResolveImageSBOM resolves an image reference's SBOM from OCI 1.1 referrers or the optional
// digest-tagged --sbom-repo fallback. Returns ErrSBOMNotFound when no OCI SBOM exists (and no
// registry/verification error occurred), allowing callers to decide whether --scan-missing applies.
func ResolveImageSBOM(ctx context.Context, service, reference string, opts SBOMResolveOptions) ([]ResolvedSBOM, v1.Descriptor, error) {
	if err := ctx.Err(); err != nil {
		return nil, v1.Descriptor{}, err
	}
	ref, err := name.ParseReference(reference)
	if err != nil {
		return nil, v1.Descriptor{}, fmt.Errorf("image reference %q: %w", reference, err)
	}
	desc, err := remote.Get(ref, pullRemoteOptions(ctx)...)
	if err != nil {
		return nil, v1.Descriptor{}, fmt.Errorf("resolve image %s: %w", reference, err)
	}

	var candidates []v1.Hash
	var primary v1.Descriptor
	if desc.MediaType.IsIndex() {
		idx, err := desc.ImageIndex()
		if err != nil {
			return nil, v1.Descriptor{}, fmt.Errorf("read image index %s: %w", reference, err)
		}
		sel, err := selectPlatformDescriptor(idx, opts.Platform)
		if err != nil {
			return nil, v1.Descriptor{}, fmt.Errorf("select platform %s for %s: %w", opts.Platform.String(), reference, err)
		}
		primary = sel
		candidates = []v1.Hash{sel.Digest, desc.Digest}
	} else {
		primary.Digest = desc.Digest
		// Validate single-arch container image platform when config specifies OS/Arch.
		if img, err := desc.Image(); err == nil {
			if cfg, err := img.ConfigFile(); err == nil && (cfg.OS != "" || cfg.Architecture != "") {
				if err := sboms.CheckPlatform(cfg, opts.Platform); err != nil {
					return nil, v1.Descriptor{}, fmt.Errorf("image %s: %w", reference, err)
				}
				primary.Platform = cfg.Platform()
			}
		}
		candidates = []v1.Hash{desc.Digest}
	}

	// 1. Check OCI 1.1 referrers on the resolved manifest (and index if multi-arch),
	// always binding verification and bundle entry selection strictly to the primary digest.
	items, err := resolveFromReferrers(ctx, service, ref.Context(), candidates, primary.Digest, opts, false)
	if err == nil {
		setPlatform(items, primary)
		return items, primary, nil
	}
	if !errors.Is(err, ErrSBOMNotFound) {
		return nil, primary, err
	}

	// 2. Optional digest-tagged fallback repository (<sbom-repo>:sha256-<hex>).
	if opts.SBOMRepo != "" {
		items, err := resolveFromSBOMRepo(ctx, service, ref.Context(), candidates, primary.Digest, opts)
		if err == nil {
			setPlatform(items, primary)
			return items, primary, nil
		}
		if !errors.Is(err, ErrSBOMNotFound) {
			return nil, primary, err
		}
	}

	return nil, primary, fmt.Errorf("%w for %s@%s", ErrSBOMNotFound, ref.Context().Name(), primary.Digest.String())
}

func selectPlatformDescriptor(idx v1.ImageIndex, platform v1.Platform) (v1.Descriptor, error) {
	im, err := idx.IndexManifest()
	if err != nil {
		return v1.Descriptor{}, err
	}
	for _, d := range im.Manifests {
		if d.Platform == nil {
			continue
		}
		if d.Platform.OS == platform.OS && d.Platform.Architecture == platform.Architecture {
			if platform.Variant == "" || d.Platform.Variant == "" || d.Platform.Variant == platform.Variant {
				return d, nil
			}
		}
	}
	return v1.Descriptor{}, sboms.PlatformMismatch(fmt.Errorf("no manifest matching platform %s", platform.String()), nil, platform)
}

func resolveFromReferrers(
	ctx context.Context,
	service string,
	repo name.Repository,
	discoveryDigests []v1.Hash,
	selectedDigest v1.Hash,
	opts SBOMResolveOptions,
	keepAllBundleEntries bool,
) ([]ResolvedSBOM, error) {
	requireVerified := len(opts.PublicKeys) > 0
	var verifyErrors []error

	for _, discoveryDigest := range discoveryDigests {
		idx, err := remote.Referrers(repo.Digest(discoveryDigest.String()), pullRemoteOptions(ctx)...)
		if err != nil {
			if isNotFoundErr(err) {
				continue
			}
			return nil, fmt.Errorf("list OCI referrers for %s@%s: %w", repo.Name(), discoveryDigest.String(), err)
		}
		im, err := idx.IndexManifest()
		if err != nil {
			return nil, fmt.Errorf("read OCI referrers index for %s@%s: %w", repo.Name(), discoveryDigest.String(), err)
		}
		var attestationDescs, sbomDescs []v1.Descriptor
		for _, d := range im.Manifests {
			switch descriptorKind(d) {
			case "attestation":
				attestationDescs = append(attestationDescs, d)
			case "cyclonedx", "bundle":
				sbomDescs = append(sbomDescs, d)
			}
		}

		// Try attestation referrers first, binding the signed in-toto subject strictly to selectedDigest.
		for _, d := range attestationDescs {
			_, payload, cached, err := fetchArtifactPayload(ctx, opts.CacheRoot, repo, d.Digest)
			if err != nil {
				return nil, err
			}
			sbom, verifiedSubject, err := parseAttestationBytes(payload, opts.PublicKeys, []string{selectedDigest.String()})
			if err != nil {
				if errors.Is(err, errNonCycloneDXPredicate) {
					continue
				}
				// On a parent multi-arch index, a validly signed attestation targeting a sibling
				// platform digest (or the index itself) does not match selectedDigest; skip it
				// without recording a blocking error so a configured --sbom-repo fallback can still
				// satisfy selectedDigest, while signature/format failures still fail verification.
				if discoveryDigest != selectedDigest && errors.Is(err, errSubjectMismatch) {
					continue
				}
				if requireVerified {
					verifyErrors = append(verifyErrors, fmt.Errorf("referrer %s: %w", d.Digest.String(), err))
					continue
				}
				return nil, fmt.Errorf("invalid CycloneDX attestation referrer %s: %w", d.Digest.String(), err)
			}
			src := "oci"
			if requireVerified {
				src = "attestation"
			}
			return []ResolvedSBOM{{
				Service:        service,
				Reference:      repo.Digest(selectedDigest.String()).Name(),
				Digest:         verifiedSubject,
				SubjectDigest:  verifiedSubject,
				BundleDigest:   d.Digest.String(),
				ArtifactDigest: d.Digest.String(),
				Source:         src,
				SBOM:           sbom,
				Cached:         cached,
			}}, nil
		}

		// When verification keys are supplied, never accept unsigned SBOM referrers.
		if requireVerified {
			continue
		}

		// Try unsigned OCI SBOM / bundle referrers.
		for _, d := range sbomDescs {
			manifest, payload, cached, err := fetchArtifactPayload(ctx, opts.CacheRoot, repo, d.Digest)
			if err != nil {
				return nil, err
			}
			kind := manifestKind(manifest)
			if kind == "" {
				kind = descriptorKind(d)
			}
			if kind == "bundle" || isBomscanBundlePayload(payload) {
				bundle, err := sboms.Parse(payload)
				if err != nil {
					return nil, fmt.Errorf("invalid SBOM bundle referrer %s: %w", d.Digest.String(), err)
				}
				if keepAllBundleEntries {
					return suppliedSBOMs(bundle, d.Digest, cached), nil
				}
				selected := selectBundleEntriesForDigest(bundle, []v1.Hash{selectedDigest}, service, d.Digest, cached)
				if len(selected) > 0 {
					return selected, nil
				}
				continue
			}
			// A single unsigned CycloneDX referrer attached only to a multi-arch index cannot be
			// unambiguously attributed to a specific platform manifest unless it is attached to selectedDigest.
			if discoveryDigest != selectedDigest {
				continue
			}
			if err := sboms.CheckCycloneDX(payload); err != nil {
				return nil, fmt.Errorf("invalid CycloneDX referrer %s: %w", d.Digest.String(), err)
			}
			return []ResolvedSBOM{{
				Service:        service,
				Reference:      repo.Digest(selectedDigest.String()).Name(),
				Digest:         selectedDigest.String(),
				ArtifactDigest: d.Digest.String(),
				Source:         "oci",
				SBOM:           json.RawMessage(payload),
				Cached:         cached,
			}}, nil
		}
	}

	if len(verifyErrors) > 0 {
		return nil, refusal(verifyErrors, fmt.Errorf("attestation verification failed: %w", errors.Join(verifyErrors...)))
	}
	return nil, ErrSBOMNotFound
}

func selectBundleEntriesForDigest(
	bundle *sboms.Bundle,
	candidates []v1.Hash,
	service string,
	artifactDigest v1.Hash,
	cached bool,
) []ResolvedSBOM {
	want := make(map[string]struct{}, len(candidates))
	for _, c := range candidates {
		want[c.String()] = struct{}{}
	}
	var out []ResolvedSBOM
	for _, img := range bundle.Images {
		if _, ok := want[img.Digest]; !ok {
			continue
		}
		if service != "" {
			img.Service = service
		}
		out = append(out, suppliedSBOM(img, artifactDigest, cached))
	}
	return out
}

func resolveFromSBOMRepo(
	ctx context.Context,
	service string,
	imageRepo name.Repository,
	discoveryDigests []v1.Hash,
	selectedDigest v1.Hash,
	opts SBOMResolveOptions,
) ([]ResolvedSBOM, error) {
	sbomRepo, err := name.NewRepository(opts.SBOMRepo)
	if err != nil {
		return nil, fmt.Errorf("invalid --sbom-repo %q: %w", opts.SBOMRepo, err)
	}
	requireVerified := len(opts.PublicKeys) > 0
	var verifyErrors []error

	for _, discoveryDigest := range discoveryDigests {
		tagRef := sbomRepo.Tag(discoveryDigest.Algorithm + "-" + discoveryDigest.Hex)
		desc, err := remote.Get(tagRef, pullRemoteOptions(ctx)...)
		if err != nil {
			if isNotFoundErr(err) {
				continue
			}
			return nil, fmt.Errorf("fetch fallback SBOM %s: %w", tagRef.Name(), err)
		}
		manifest, payload, cached, err := fetchArtifactPayload(ctx, opts.CacheRoot, sbomRepo, desc.Digest)
		if err != nil {
			return nil, err
		}
		kind := manifestKind(manifest)

		if kind == "attestation" {
			sbom, verifiedSubject, err := parseAttestationBytes(payload, opts.PublicKeys, []string{selectedDigest.String()})
			if err != nil {
				if requireVerified {
					verifyErrors = append(verifyErrors, fmt.Errorf("fallback %s: %w", tagRef.Name(), err))
					continue
				}
				return nil, fmt.Errorf("invalid fallback attestation %s: %w", tagRef.Name(), err)
			}
			src := "oci"
			if requireVerified {
				src = "attestation"
			}
			return []ResolvedSBOM{{
				Service:        service,
				Reference:      imageRepo.Digest(selectedDigest.String()).Name(),
				Digest:         verifiedSubject,
				SubjectDigest:  verifiedSubject,
				BundleDigest:   desc.Digest.String(),
				ArtifactDigest: desc.Digest.String(),
				Source:         src,
				SBOM:           sbom,
				Cached:         cached,
			}}, nil
		}

		if requireVerified {
			// Check whether the fallback artifact itself has a verified attestation referrer bound to selectedDigest.
			items, refErr := resolveVerifiedFallbackReferrer(ctx, service, imageRepo, sbomRepo, selectedDigest, desc.Digest, opts)
			if refErr == nil {
				return items, nil
			}
			if !errors.Is(refErr, ErrSBOMNotFound) {
				verifyErrors = append(verifyErrors, refErr)
				continue
			}
			verifyErrors = append(verifyErrors, signatureError(errcode.MissingSignature, fmt.Errorf("fallback %s is unsigned while verification keys are configured", tagRef.Name())))
			continue
		}

		if kind == "bundle" || isBomscanBundlePayload(payload) {
			bundle, err := sboms.Parse(payload)
			if err != nil {
				return nil, fmt.Errorf("invalid fallback SBOM bundle %s: %w", tagRef.Name(), err)
			}
			selected := selectBundleEntriesForDigest(bundle, []v1.Hash{selectedDigest}, service, desc.Digest, cached)
			if len(selected) > 0 {
				return selected, nil
			}
			return nil, fmt.Errorf("fallback SBOM bundle %s contains no entry for %s", tagRef.Name(), selectedDigest.String())
		}

		if discoveryDigest != selectedDigest {
			continue
		}
		if err := sboms.CheckCycloneDX(payload); err != nil {
			return nil, fmt.Errorf("invalid fallback CycloneDX artifact %s: %w", tagRef.Name(), err)
		}
		return []ResolvedSBOM{{
			Service:        service,
			Reference:      imageRepo.Digest(selectedDigest.String()).Name(),
			Digest:         selectedDigest.String(),
			ArtifactDigest: desc.Digest.String(),
			Source:         "oci",
			SBOM:           json.RawMessage(payload),
			Cached:         cached,
		}}, nil
	}

	if len(verifyErrors) > 0 {
		return nil, refusal(verifyErrors, fmt.Errorf("fallback SBOM verification failed: %w", errors.Join(verifyErrors...)))
	}
	return nil, ErrSBOMNotFound
}

func resolveVerifiedFallbackReferrer(
	ctx context.Context,
	service string,
	imageRepo, sbomRepo name.Repository,
	imageDigest, fallbackArtifactDigest v1.Hash,
	opts SBOMResolveOptions,
) ([]ResolvedSBOM, error) {
	idx, err := remote.Referrers(sbomRepo.Digest(fallbackArtifactDigest.String()), pullRemoteOptions(ctx)...)
	if err != nil {
		if isNotFoundErr(err) {
			return nil, ErrSBOMNotFound
		}
		return nil, err
	}
	im, err := idx.IndexManifest()
	if err != nil {
		return nil, err
	}
	var verifyErrors []error
	for _, d := range im.Manifests {
		if descriptorKind(d) != "attestation" {
			continue
		}
		_, payload, cached, err := fetchArtifactPayload(ctx, opts.CacheRoot, sbomRepo, d.Digest)
		if err != nil {
			return nil, err
		}
		sbom, verifiedSubject, err := parseAttestationBytes(payload, opts.PublicKeys, []string{imageDigest.String()})
		if err != nil {
			verifyErrors = append(verifyErrors, fmt.Errorf("fallback referrer %s: %w", d.Digest.String(), err))
			continue
		}
		return []ResolvedSBOM{{
			Service:        service,
			Reference:      imageRepo.Digest(imageDigest.String()).Name(),
			Digest:         verifiedSubject,
			SubjectDigest:  verifiedSubject,
			BundleDigest:   d.Digest.String(),
			ArtifactDigest: d.Digest.String(),
			Source:         "attestation",
			SBOM:           sbom,
			Cached:         cached,
		}}, nil
	}
	if len(verifyErrors) > 0 {
		return nil, refusal(verifyErrors, errors.Join(verifyErrors...))
	}
	return nil, ErrSBOMNotFound
}
