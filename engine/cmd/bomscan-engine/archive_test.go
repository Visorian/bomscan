package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/coverage"
	"github.com/Visorian/bomscan/engine/internal/errcode"
	"github.com/Visorian/bomscan/engine/internal/sboms"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// Runs the module with only /in, an optional /tmp and 384 MiB of memory.
const runModule = `
import { readFile } from 'node:fs/promises'
import { WASI } from 'node:wasi'
const [, module, archives, tmp, ...args] = process.argv
const preopens = { '/in': archives, ...(tmp && { '/tmp': tmp }) }
const wasi = new WASI({ version: 'preview1', args: ['bomscan-engine', ...args], preopens })
const { instance } = await WebAssembly.instantiate(await readFile(module), wasi.getImportObject())
process.exitCode = wasi.start(instance)
`

type archiveRun struct {
	stdout, stderr string
	exit           int
}

func runArchive(t *testing.T, command *exec.Cmd) archiveRun {
	t.Helper()
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); command.ProcessState == nil {
		t.Fatal(err)
	}
	return archiveRun{stdout.String(), lastLine(strings.TrimSpace(stderr.String())), command.ProcessState.ExitCode()}
}

// writeOCI writes an archive with an image per platform. Edit can change the
// files of its layout first.
func writeOCI(t *testing.T, file string, images map[string]v1.Image, edit func(dir string)) {
	t.Helper()
	dir := t.TempDir()
	path, err := layout.Write(dir, empty.Index)
	if err != nil {
		t.Fatal(err)
	}
	for arch, image := range images {
		if err := path.AppendImage(image, layout.WithPlatform(v1.Platform{OS: "linux", Architecture: arch})); err != nil {
			t.Fatal(err)
		}
	}
	if edit != nil {
		edit(dir)
	}
	out, err := os.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	tw := tar.NewWriter(out)
	if err := tw.AddFS(os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
}

// BOMSCAN_E2E_WASI is the path of a module built with version dev. With it, the
// module must give the same result as the engine in each case.
func TestScanArchive(t *testing.T) {
	module := os.Getenv("BOMSCAN_E2E_WASI")
	archives := t.TempDir()
	in := func(file string) string { return filepath.Join(archives, file) }
	// The scan spools an executable of this size.
	app := map[string]string{"lib/apk/db/installed": apkDatabase, "app": "\x7fELF" + strings.Repeat("\x00", 17<<20)}
	amd64, arm64 := testImage(t, "amd64", app), testImage(t, "arm64", app)
	both := map[string]v1.Image{"amd64": amd64, "arm64": arm64}
	tag, err := name.NewTag("example.com/app:v1")
	if err != nil {
		t.Fatal(err)
	}
	if err := tarball.WriteToFile(in("docker.tar"), tag, amd64); err != nil {
		t.Fatal(err)
	}
	digest := func(hash v1.Hash, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return hash.String()
	}
	writeOCI(t, in("oci.tar"), map[string]v1.Image{"amd64": amd64}, nil)
	writeOCI(t, in("multi.tar"), both, nil)
	writeOCI(t, in("damaged.tar"), both, func(dir string) {
		layers, err := arm64.Layers()
		if err != nil {
			t.Fatal(err)
		}
		blob := filepath.Join(dir, "blobs", strings.Replace(digest(layers[0].Digest()), ":", "/", 1))
		data, err := os.ReadFile(blob)
		if err != nil {
			t.Fatal(err)
		}
		data[len(data)/2] ^= 0xff
		if err := os.WriteFile(blob, data, 0o600); err != nil {
			t.Fatal(err)
		}
	})
	writeOCI(t, in("limit.tar"), both, func(dir string) {
		if err := os.Truncate(filepath.Join(dir, "index.json"), 4<<20+1); err != nil {
			t.Fatal(err)
		}
	})
	writeOCI(t, in("gap.tar"), map[string]v1.Image{"amd64": testImage(t, "amd64",
		map[string]string{"lib/apk/db/installed": apkDatabase, "usr/local/bin/postgres": "x"})}, nil)

	var bundles []string
	config := "image-config:" + digest(amd64.ConfigName())
	for _, test := range []struct {
		file, arch, reference, code string
		noTemp                      bool
		coverage                    coverage.Report
		args                        []string
	}{
		{file: "docker.tar", arch: "amd64", reference: config, coverage: coverage.Report{Complete: true}},
		{file: "oci.tar", arch: "amd64", reference: "image@" + digest(amd64.Digest()), coverage: coverage.Report{Complete: true}},
		{file: "multi.tar", arch: "arm64", reference: "image@" + digest(arm64.Digest()), coverage: coverage.Report{Complete: true}},
		{file: "gap.tar", arch: "amd64", coverage: postgresGap, args: []string{"--allow-partial"}},
		{file: "gap.tar", arch: "amd64", code: errcode.UnsupportedEcosystem},
		{file: "docker.tar", arch: "arm64", code: errcode.PlatformMismatch},
		{file: "multi.tar", arch: "s390x", code: errcode.PlatformMismatch},
		{file: "damaged.tar", arch: "arm64", code: errcode.InvalidArchive},
		{file: "limit.tar", arch: "arm64", code: errcode.LimitExceeded},
		{file: "oci.tar", arch: "amd64", code: errcode.TempUnavailable, noTemp: true},
		{file: "absent.tar", arch: "amd64", code: errcode.Failed},
	} {
		t.Run(strings.Join(append([]string{test.file, test.arch, test.code}, test.args...), " "), func(t *testing.T) {
			service := strings.TrimSuffix(test.file, ".tar")
			args := append([]string{"--json-errors", "scan-archive", "--platform", "linux/" + test.arch, "--service", service}, test.args...)
			tmp := t.TempDir()
			native := exec.CommandContext(t.Context(), "/proc/self/exe", append(append([]string{"__engine"}, args...), in(test.file))...)
			native.Env = append(os.Environ(), "TMPDIR="+tmp)
			if test.noTemp {
				native.Env = append(os.Environ(), "TMPDIR="+filepath.Join(tmp, "absent"))
			}
			got := runArchive(t, native)
			results := []archiveRun{got}
			if module != "" {
				guestTemp := tmp
				if test.noTemp {
					guestTemp = ""
				}
				node := []string{"--disable-warning=ExperimentalWarning", "--wasm-max-mem-pages=6144", "--input-type=module", "-e", runModule, "--", module, archives, guestTemp}
				guest := runArchive(t, exec.CommandContext(t.Context(), "node", append(append(node, args...), "/in/"+test.file)...))
				if withoutTime(guest.stdout) != withoutTime(got.stdout) {
					t.Errorf("the bundles differ:\n%s\n%s", got.stdout, guest.stdout)
				}
				results = append(results, guest)
			}
			for _, result := range results {
				if test.code != "" {
					var failure struct{ Code string }
					if err := json.Unmarshal([]byte(result.stderr), &failure); err != nil || failure.Code != test.code || result.exit != 1 || result.stdout != "" {
						t.Errorf("expected only the code %s, got %+v", test.code, result)
					}
				} else if result.exit != 0 || result.stderr != "" {
					t.Errorf("scan failed: %+v", result)
				}
			}
			if left, err := os.ReadDir(tmp); err != nil || len(left) > 0 {
				t.Errorf("left temporary files: %v, %v", left, err)
			}
			if test.code != "" || t.Failed() {
				return
			}
			bundle, err := sboms.Parse([]byte(got.stdout))
			if err != nil {
				t.Fatal(err)
			}
			image := bundle.Images[0]
			unsigned := &sboms.Verification{Signature: sboms.NotChecked, TransparencyLog: sboms.NotChecked}
			if len(bundle.Images) != 1 || image.Service != service || image.Source != "engine" || *image.Generator != generator() ||
				*image.Platform != (sboms.Platform{OS: "linux", Architecture: test.arch}) ||
				!reflect.DeepEqual(image.Coverage, &test.coverage) || !reflect.DeepEqual(image.Verification, unsigned) {
				t.Errorf("unexpected record: %+v", image)
			}
			if !bytes.Contains(image.SBOM, []byte("pkg:apk/alpine/musl@1.2.5-r10")) {
				t.Errorf("missing package: %s", image.SBOM)
			}
			_, manifest, _ := strings.Cut(test.reference, "@")
			if test.reference != "" && (image.Reference != test.reference || image.Digest != manifest) {
				t.Errorf("reference %q, digest %q", image.Reference, image.Digest)
			}
			file := filepath.Join(archives, service+".json")
			if err := os.WriteFile(file, []byte(got.stdout), 0o600); err != nil {
				t.Fatal(err)
			}
			bundles = append(bundles, file)
		})
	}
	merged := filepath.Join(t.TempDir(), "merged.json")
	if err := run(t.Context(), append([]string{"merge", "--output", merged}, bundles...), nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
}

var scannedAt = regexp.MustCompile(`"scannedAt":"[^"]+"`)

func withoutTime(bundle string) string { return scannedAt.ReplaceAllString(bundle, "") }
