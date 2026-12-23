package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/coverage"
	"github.com/Visorian/bomscan/engine/internal/errcode"
	"github.com/Visorian/bomscan/engine/internal/oci"
	"github.com/Visorian/bomscan/engine/internal/sboms"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

const apkDatabase = "P:musl\nV:1.2.5-r10\nA:x86_64\nL:MIT\n\n"

// testImage returns a Linux image with one layer that holds files.
func testImage(t *testing.T, arch string, files map[string]string) v1.Image {
	t.Helper()
	var layer bytes.Buffer
	tw := tar.NewWriter(&layer)
	for path, content := range files {
		if err := tw.WriteHeader(&tar.Header{Name: path, Mode: 0o755, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	content, err := tarball.LayerFromReader(&layer)
	if err != nil {
		t.Fatal(err)
	}
	image, err := mutate.AppendLayers(empty.Image, content)
	if err != nil {
		t.Fatal(err)
	}
	config, err := image.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	config.OS, config.Architecture = "linux", arch
	image, err = mutate.ConfigFile(image, config)
	if err != nil {
		t.Fatal(err)
	}
	return image
}

// pushImage pushes a linux/amd64 image with one layer that holds files.
func pushImage(t *testing.T, ref name.Reference, files map[string]string) v1.Descriptor {
	t.Helper()
	if err := remote.Write(ref, testImage(t, "amd64", files)); err != nil {
		t.Fatal(err)
	}
	desc, err := remote.Get(ref)
	if err != nil {
		t.Fatal(err)
	}
	return desc.Descriptor
}

func testRepository(t *testing.T, path string) name.Repository {
	t.Helper()
	server := httptest.NewServer(registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(server.Close)
	repository, err := name.NewRepository(strings.TrimPrefix(server.URL, "http://") + "/" + path)
	if err != nil {
		t.Fatal(err)
	}
	return repository
}

var postgresGap = coverage.Report{Gaps: []coverage.Gap{{Code: "unsupported-classifier", Classifier: "postgres"}}}

func TestCoverageAcrossCatalogersAndCaches(t *testing.T) {
	repository := testRepository(t, "apps/db")
	gapped, plain := repository.Tag("gapped"), repository.Tag("plain")
	pushImage(t, gapped, map[string]string{"lib/apk/db/installed": apkDatabase, "usr/local/bin/postgres": "x"})
	pushImage(t, plain, map[string]string{"lib/apk/db/installed": apkDatabase})
	syft := testFakeSyft(t)
	broken := filepath.Join(t.TempDir(), "broken-syft")
	if err := os.WriteFile(broken, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	complete := coverage.Report{Complete: true}
	type scanned struct {
		report coverage.Report
		cached bool
		sbom   []byte
	}
	fetch := func(t *testing.T, cache string, ref name.Tag, args ...string) (scanned, error) {
		out := filepath.Join(t.TempDir(), "out")
		var stdout bytes.Buffer
		args = append([]string{"fetch", "--no-export-image", "--platform", "linux/amd64", "--image", ref.Name(), "--cache", cache, "--output", out}, args...)
		if err := run(t.Context(), args, nil, &stdout, io.Discard); err != nil {
			return scanned{}, err
		}
		var result receipt
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		sbom, err := os.ReadFile(filepath.Join(out, "sbom.cdx.json"))
		if err != nil {
			t.Fatal(err)
		}
		return scanned{result.Coverage, result.SBOM.Cached, sbom}, nil
	}
	missing := func(t *testing.T, cache string, ref name.Tag, args ...string) (scanned, error) {
		out := filepath.Join(t.TempDir(), "out")
		args = append([]string{"sbom", "--scan-missing", "--image", ref.Name(), "--cache", cache, "--output", out}, args...)
		if err := runSBOMWithStdin(t.Context(), args, strings.NewReader(""), io.Discard, io.Discard); err != nil {
			return scanned{}, err
		}
		raw, err := os.ReadFile(filepath.Join(out, "bomscan-sboms.json"))
		if err != nil {
			t.Fatal(err)
		}
		bundle, err := sboms.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		var result sbomReceipt
		if raw, err = os.ReadFile(filepath.Join(out, "receipt.json")); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		image, item := bundle.Images[0], result.Items[0]
		if image.Coverage == nil || !reflect.DeepEqual(item.Coverage, image.Coverage) {
			t.Fatalf("coverage of bundle and receipt differ: %+v, %+v", image.Coverage, item.Coverage)
		}
		return scanned{*image.Coverage, item.Cached, image.SBOM}, nil
	}
	for command, scan := range map[string]func(*testing.T, string, name.Tag, ...string) (scanned, error){"fetch": fetch, "sbom": missing} {
		t.Run(command, func(t *testing.T) {
			cache := t.TempDir()
			for _, step := range []struct {
				name string
				ref  name.Tag
				args []string
				want *coverage.Report // Nil when the run fails.
				syft bool
			}{
				{"partial without Syft", gapped, []string{"--allow-partial", "--syft", ""}, &postgresGap, false},
				{"default after partial", gapped, []string{"--syft", ""}, nil, false},
				{"partial with a failing Syft", gapped, []string{"--allow-partial", "--syft", broken}, &postgresGap, false},
				{"default with a failing Syft", gapped, []string{"--syft", broken}, nil, false},
				{"native", gapped, []string{"--cataloger", "native"}, &postgresGap, false},
				{"default with Syft", gapped, []string{"--syft", syft}, &complete, true},
				{"partial with Syft", gapped, []string{"--allow-partial", "--syft", syft}, &complete, true},
				{"native scan without gaps", plain, []string{"--cataloger", "native"}, &complete, false},
				{"partial scan without gaps", plain, []string{"--allow-partial", "--syft", ""}, &complete, false},
			} {
				for _, warm := range []bool{false, true} {
					got, err := scan(t, cache, step.ref, step.args...)
					if step.want == nil {
						if err == nil {
							t.Fatalf("%s: succeeded with %+v", step.name, got.report)
						}
						continue
					}
					if err != nil {
						t.Fatalf("%s: %v", step.name, err)
					}
					if !reflect.DeepEqual(got.report, *step.want) || warm && !got.cached {
						t.Errorf("%s (warm %t): coverage %+v, cached %t", step.name, warm, got.report, got.cached)
					}
					if bytes.Contains(got.sbom, []byte("scanned-by-syft")) != step.syft || bytes.Contains(got.sbom, []byte("pkg:apk/alpine/musl@")) == step.syft {
						t.Errorf("%s: unexpected inventory %s", step.name, got.sbom)
					}
				}
			}
		})
	}
}

func TestCoverageSurvivesMergeAndImport(t *testing.T) {
	repository := testRepository(t, "apps/db")
	pushImage(t, repository.Tag("v1"), map[string]string{"lib/apk/db/installed": apkDatabase, "usr/local/bin/postgres": "x"})
	raw, _, _ := collectBundle(t, "--image", "db="+repository.Tag("v1").Name(), "--scan-missing", "--allow-partial", "--syft", "", "--cache", t.TempDir())
	dir := t.TempDir()
	supplied, unknown, merged := filepath.Join(dir, "1.json"), filepath.Join(dir, "2.json"), filepath.Join(dir, "merged.json")
	if err := os.WriteFile(supplied, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	old := `{"schema":"bomscan.sboms/v1","images":[{"service":"old","reference":"example/old","sbom":{"bomFormat":"CycloneDX","specVersion":"1.6"}}]}`
	if err := os.WriteFile(unknown, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"merge", "--output", merged, supplied, unknown}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(merged)
	if err != nil {
		t.Fatal(err)
	}
	ref, cache := pushArtifact(t, repository, oci.MediaTypeBomscanBundle, raw, nil), t.TempDir()
	for _, state := range []string{"cold", "warm"} {
		_, bundle, _ := collectBundle(t, "--sbom-ref", ref, "--cache", cache)
		if db := bundle.Images[0]; db.Service != "db" || !reflect.DeepEqual(db.Coverage, &postgresGap) {
			t.Errorf("%s: lost the gaps: %+v", state, db.Coverage)
		}
		if bundle.Images[1].Coverage != nil {
			t.Errorf("%s: made up coverage for an earlier bundle: %+v", state, bundle.Images[1].Coverage)
		}
	}
}

// engineCLI runs the engine in a process of its own.
func engineCLI(t *testing.T, args ...string) (stderr string, exit int) {
	t.Helper()
	command := exec.CommandContext(t.Context(), "/proc/self/exe", append([]string{"__engine"}, args...)...)
	var output bytes.Buffer
	command.Stderr = &output
	err := command.Run()
	var failed *exec.ExitError
	if err != nil && !errors.As(err, &failed) {
		t.Fatal(err)
	}
	return strings.TrimSuffix(output.String(), "\n"), command.ProcessState.ExitCode()
}

func lastLine(text string) string { return text[strings.LastIndexByte(text, '\n')+1:] }

func TestErrorCodes(t *testing.T) {
	repository := testRepository(t, "apps/db")
	gapped, signed := repository.Tag("gapped").Name(), repository.Tag("signed").Name()
	pushImage(t, repository.Tag("gapped"), map[string]string{"usr/local/bin/postgres": "x", "var/lib/rpm/Packages": "x"})
	signedImage := pushImage(t, repository.Tag("signed"), map[string]string{"app": "signed"})
	attestation, key := signedAttestation(t, signedImage.Digest, `{"bomFormat":"CycloneDX","specVersion":"1.6"}`)
	pushArtifact(t, repository, oci.MediaTypeSigstoreBundle, attestation, &signedImage)
	_, otherKey := signedAttestation(t, signedImage.Digest, `{}`)
	child, err := remote.Image(repository.Tag("signed"))
	if err != nil {
		t.Fatal(err)
	}
	index := repository.Tag("index")
	if err := remote.WriteIndex(index, mutate.AppendManifests(empty.Index, mutate.IndexAddendum{
		Add: child, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}},
	})); err != nil {
		t.Fatal(err)
	}
	denying := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"errors":[{"code":"DENIED","message":"no"}]}`, http.StatusForbidden)
	}))
	defer denying.Close()
	oversized := filepath.Join(t.TempDir(), "manifest.json")
	if err := os.WriteFile(oversized, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(oversized, oci.MaxSBOMBytes+1); err != nil {
		t.Fatal(err)
	}
	const amd64, arm64 = `{"os":"linux","architecture":"amd64"}`, `{"os":"linux","architecture":"arm64"}`
	for _, test := range []struct {
		name, code, details string
		exit                int
		args                []string
	}{
		{"image for another platform", errcode.PlatformMismatch, `{"platform":` + amd64 + `,"requested":` + arm64 + `}`, 1,
			[]string{"fetch", "--platform", "linux/arm64", "--image", gapped}},
		{"index without the platform", errcode.PlatformMismatch, `{"requested":` + arm64 + `}`, 1,
			[]string{"fetch", "--platform", "linux/arm64", "--image", index.Name()}},
		{"SBOM lookup for another platform", errcode.PlatformMismatch, `{"requested":` + arm64 + `}`, 1,
			[]string{"sbom", "--platform", "linux/arm64", "--image", index.Name()}},
		{"no cataloger covers the image", errcode.UnsupportedEcosystem,
			`{"gaps":[{"code":"unsupported-classifier","classifier":"postgres"},{"code":"unsupported-ecosystem","ecosystem":"rpm-db"}]}`, 1,
			[]string{"fetch", "--platform", "linux/amd64", "--syft", "", "--image", gapped}},
		{"nothing is signed", errcode.MissingSignature, "", 1, []string{"sbom", "--image", gapped, "--public-key", key}},
		{"another key signed it", errcode.InvalidSignature, "", 1, []string{"sbom", "--image", signed, "--public-key", otherKey}},
		{"oversized input", errcode.LimitExceeded, "", 1, []string{"sbom", "--manifest", oversized}},
		{"no such tag", errcode.NotFound, "", 1, []string{"fetch", "--platform", "linux/amd64", "--image", repository.Tag("absent").Name()}},
		{"no such image for a lookup", errcode.NotFound, "", 1, []string{"sbom", "--image", repository.Tag("absent").Name()}},
		{"registry refuses", errcode.AccessDenied, "", 1,
			[]string{"fetch", "--platform", "linux/amd64", "--image", strings.TrimPrefix(denying.URL, "http://") + "/apps/db:v1"}},
		{"no Syft", errcode.Failed, "", 1, []string{"fetch", "--cataloger", "syft", "--syft", "", "--image", gapped}},
		{"wrong option", errcode.Failed, "", 2, []string{"fetch", "--cataloger", "other"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := append(test.args, "--cache", t.TempDir(), "--output", filepath.Join(t.TempDir(), "out"))
			plain, plainExit := engineCLI(t, args...)
			encoded, exit := engineCLI(t, append([]string{"--json-errors"}, args...)...)
			var failure struct {
				Code, Message string
				Details       json.RawMessage
			}
			if err := json.Unmarshal([]byte(lastLine(encoded)), &failure); err != nil {
				t.Fatalf("%v: %s", err, encoded)
			}
			if failure.Code != test.code || string(failure.Details) != test.details {
				t.Errorf("got %s with details %s", failure.Code, failure.Details)
			}
			if exit != test.exit || plainExit != test.exit {
				t.Errorf("exit statuses %d and %d, want %d", exit, plainExit, test.exit)
			}
			// The default output has the same message and nothing else.
			if !strings.HasSuffix(plain, "bomscan-engine: "+failure.Message) || strings.Contains(plain, test.code+"]") {
				t.Errorf("default output %q for message %q", plain, failure.Message)
			}
		})
	}
}

func TestWorkerFailureIsOneObject(t *testing.T) {
	if os.Getenv("BOMSCAN_E2E_SYFT") == "" {
		t.Skip("set BOMSCAN_E2E_SYFT to run native CLI builds")
	}
	dir := t.TempDir()
	for file, content := range map[string]string{"Dockerfile": "FROM scratch\nCOPY postgres /usr/local/bin/postgres\n", "postgres": "x"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	workspace := t.TempDir()
	build := func(output string, args ...string) []string {
		return append(append([]string{"--json-errors", "build", "--syft", "", "--cache", filepath.Join(workspace, "cache"),
			"--output", filepath.Join(workspace, output)}, args...), dir)
	}
	stderr, exit := engineCLI(t, build("failed")...)
	if exit != 1 || strings.Count(stderr, `"message":`) != 1 || !strings.HasPrefix(lastLine(stderr), `{"code":"unsupported-ecosystem"`) {
		t.Fatalf("exit %d: %s", exit, stderr)
	}
	for i, args := range [][]string{{"--allow-partial"}, {"--allow-partial"}, {"--cataloger", "native"}} {
		output := fmt.Sprintf("partial-%d", i)
		if stderr, exit := engineCLI(t, build(output, args...)...); exit != 0 {
			t.Fatalf("exit %d: %s", exit, stderr)
		}
		raw, err := os.ReadFile(filepath.Join(workspace, output, "receipt.json"))
		if err != nil {
			t.Fatal(err)
		}
		var result receipt
		if err := json.Unmarshal(raw, &result); err != nil || !reflect.DeepEqual(result.Coverage, postgresGap) || result.SBOM.Cached != (i > 0) {
			t.Fatalf("%v: unexpected receipt %s, %v", args, raw, err)
		}
	}
	for _, state := range []string{"cold", "warm"} {
		output, manifest := filepath.Join(workspace, "batch-"+state), filepath.Join(workspace, state+".json")
		content := fmt.Sprintf(`{"schemaVersion":"bomscan.batch/v1","targets":[{"id":"db","context":%q,"output":%q}]}`, dir, output)
		if err := os.WriteFile(manifest, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if stderr, exit := engineCLI(t, "build-batch", "--allow-partial", "--syft", "", "--manifest", manifest, "--cache", filepath.Join(workspace, "batch-cache")); exit != 0 {
			t.Fatalf("exit %d: %s", exit, stderr)
		}
		raw, err := os.ReadFile(filepath.Join(output, "receipt.json"))
		if err != nil {
			t.Fatal(err)
		}
		var result receipt
		if err := json.Unmarshal(raw, &result); err != nil || !reflect.DeepEqual(result.Coverage, postgresGap) || result.SBOM.Cached != (state == "warm") {
			t.Fatalf("%s batch: unexpected receipt %s, %v", state, raw, err)
		}
	}
	// The partial build left a digest that a build for a complete inventory must not reuse.
	if stderr, exit := engineCLI(t, build("default")...); exit != 1 {
		t.Fatalf("reused a partial inventory: exit %d, %s", exit, stderr)
	}
}
