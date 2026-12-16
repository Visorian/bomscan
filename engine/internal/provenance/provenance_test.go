package provenance_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/provenance"
	"golang.org/x/sys/unix"
)

const evidencePath = "usr/share/sbom/bomscan-native.cdx.json"

func TestRecordMatchesRenamedShippedELF(t *testing.T) {
	stage := t.TempDir()
	final := t.TempDir()
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	elf, err := os.ReadFile(program)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(elf, []byte("\x7fELF")) {
		t.Skip("requires an ELF test executable")
	}
	writeFile(t, stage, "usr/lib/os-release", []byte("ID=debian\nVERSION_ID=\"13.2\"\n"))
	if err := os.MkdirAll(filepath.Join(stage, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/lib/os-release", filepath.Join(stage, "etc/os-release")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/lib", filepath.Join(stage, "lib")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, stage, "var/lib/dpkg/status", []byte(`Package: libruntime1
Status: install ok installed
Source: runtime-source (1.2.0-3)
Version: 1.2.0-3+b1
Architecture: amd64

Package: builder-tool
Status: install ok installed
Version: 7.0-1
Architecture: amd64

Package: shared-text
Status: install ok installed
Version: 2.0-1
Architecture: all

Package: librepresented
Status: install ok installed
Version: 2.0-1
Architecture: amd64

Package: libinstalled
Status: install ok installed
Version: 3.0-1
Architecture: amd64

Package: symlink-only
Status: install ok installed
Version: 1
Architecture: amd64

Package: outside-only
Status: install ok installed
Version: 1
Architecture: amd64
`))
	writeFile(t, stage, "var/lib/dpkg/info/libruntime1:amd64.list", []byte("/lib/libruntime.so.1\n/lib/missing.so\n/usr/lib\n"))
	writeFile(t, stage, "var/lib/dpkg/info/builder-tool.list", []byte("/usr/bin/builder\n"))
	writeFile(t, stage, "var/lib/dpkg/info/shared-text.list", []byte("/usr/share/shared.txt\n"))
	writeFile(t, stage, "var/lib/dpkg/info/librepresented.list", []byte("/usr/lib/librepresented.so\n"))
	writeFile(t, stage, "var/lib/dpkg/info/libinstalled.list", []byte("/usr/lib/libinstalled.so\n"))
	writeFile(t, stage, "var/lib/dpkg/info/symlink-only.list", []byte("/usr/lib/runtime-link\n"))
	writeFile(t, stage, "var/lib/dpkg/info/outside-only.list", []byte("/outside/program\n"))
	writeFile(t, stage, "usr/lib/libruntime.so.1", elf)
	if err := os.Symlink("libruntime.so.1", filepath.Join(stage, "usr/lib/runtime-link")); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	writeFile(t, outside, "program", elf)
	if err := os.Symlink(outside, filepath.Join(stage, "outside")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, stage, "usr/bin/builder", append(bytes.Clone(elf), []byte("builder-only")...))
	writeFile(t, stage, "usr/share/shared.txt", []byte("shared non-executable data"))
	writeFile(t, final, "opt/app/renamed-runtime", elf)
	writeFile(t, final, "opt/app/shared.txt", []byte("shared non-executable data"))
	for _, name := range []string{"librepresented", "libinstalled"} {
		contents := append(bytes.Clone(elf), []byte(name)...)
		writeFile(t, stage, "usr/lib/"+name+".so", contents)
		writeFile(t, final, "usr/lib/"+name+".so", contents)
	}
	writeFile(t, final, "var/lib/dpkg/status", []byte(
		"Package: libinstalled\nStatus: install ok installed\nVersion: 3.0-1\nArchitecture: amd64\n"))
	writeFile(t, final, "var/lib/dpkg/status.d/librepresented", []byte(
		"Package: librepresented\nVersion: 2.0-1\nArchitecture: amd64\n"))
	writeFile(t, final, "var/lib/dpkg/status.d/librepresented.md5sums", []byte("checksum  usr/lib/librepresented.so\n"))
	writeFile(t, final, "var/lib/dpkg/status.d/libruntime1", []byte(
		"Package: libruntime1\nVersion: 1.1.0-1\nArchitecture: amd64\n"))
	writeFile(t, final, "usr/lib/libruntime.so.1", append(bytes.Clone(elf), []byte("older-runtime")...))
	if err := os.Symlink(filepath.Join(stage, "usr/bin/builder"), filepath.Join(final, "builder-link")); err != nil {
		t.Fatal(err)
	}
	if err := provenance.Record(context.Background(), final, []string{stage, stage}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(final, evidencePath))
	if err != nil {
		t.Fatal(err)
	}
	var bom struct {
		BOMFormat  string `json:"bomFormat"`
		Components []struct {
			Name       string `json:"name"`
			Version    string `json:"version"`
			PURL       string `json:"purl"`
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatal(err)
	}
	if bom.BOMFormat != "CycloneDX" || len(bom.Components) != 1 {
		t.Fatalf("expected only the shipped ELF owner, got %s", data)
	}
	component := bom.Components[0]
	if component.Name != "libruntime1" || component.Version != "1.2.0-3+b1" {
		t.Fatalf("lost binary package identity: %+v", component)
	}
	metadata := make(map[string]string)
	for _, property := range component.Properties {
		metadata[property.Name] = property.Value
	}
	if metadata["syft:package:metadataType"] != "dpkg-db-entry" ||
		metadata["syft:metadata:source"] != "runtime-source" ||
		metadata["syft:metadata:sourceVersion"] != "1.2.0-3" {
		t.Fatalf("missing source-package metadata for Syft/Grype consumers: %v", metadata)
	}
	purl, err := url.Parse(component.PURL)
	if err != nil {
		t.Fatal(err)
	}
	wantPURL := "pkg:deb/debian/libruntime1@1.2.0-3%2Bb1"
	if !strings.HasPrefix(component.PURL, wantPURL+"?") {
		t.Fatalf("unexpected purl: %s", component.PURL)
	}
	if purl.Query().Get("upstream") != "runtime-source@1.2.0-3" ||
		purl.Query().Get("distro") != "debian-13.2" || purl.Query().Get("arch") != "amd64" {
		t.Fatalf("missing Debian source normalization inputs: %s", component.PURL)
	}
	digest := sha256.Sum256(elf)
	wantHash := hex.EncodeToString(digest[:])
	fileProperties := 0
	for _, property := range component.Properties {
		if property.Name != "bomscan:elf-file" {
			continue
		}
		fileProperties++
		var evidence struct {
			Path       string `json:"path"`
			SHA256     string `json:"sha256"`
			SourcePath string `json:"sourcePath"`
		}
		if err := json.Unmarshal([]byte(property.Value), &evidence); err != nil {
			t.Fatal(err)
		}
		if evidence.Path != "/opt/app/renamed-runtime" || evidence.SHA256 != wantHash ||
			evidence.SourcePath != "/lib/libruntime.so.1" {
			t.Fatalf("wrong byte provenance: %+v", evidence)
		}
	}
	if fileProperties != 1 {
		t.Fatalf("expected deduplicated file evidence, got %d", fileProperties)
	}
	if err := provenance.Record(context.Background(), final, []string{stage}); err == nil {
		t.Fatal("reserved evidence must not be overwritten")
	}
	retained, err := os.ReadFile(filepath.Join(final, evidencePath))
	if err != nil || !bytes.Equal(retained, data) {
		t.Fatalf("existing evidence changed: %v", err)
	}
}

func TestRecordRejectsEscapingPackagePath(t *testing.T) {
	stage := t.TempDir()
	final := t.TempDir()
	writeFile(t, stage, "etc/os-release", []byte("ID=debian\nVERSION_ID=13\n"))
	writeFile(t, stage, "var/lib/dpkg/status", []byte(
		"Package: bad-path\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n"))
	writeFile(t, stage, "var/lib/dpkg/info/bad-path.list", []byte("/../../outside\n"))
	err := provenance.Record(context.Background(), final, []string{stage})
	if err == nil || !strings.Contains(err.Error(), "escapes image root") {
		t.Fatalf("expected path confinement failure, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(final, evidencePath)); !os.IsNotExist(err) {
		t.Fatalf("failed provenance published evidence: %v", err)
	}
}

func writeFile(t testing.TB, root, name string, content []byte) {
	t.Helper()
	target := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, content, 0o644); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkRecordNonDpkgMultiStage(b *testing.B) {
	stage1 := b.TempDir()
	final := b.TempDir()
	payload := bytes.Repeat([]byte("data"), 256)
	for i := range 2000 {
		writeFile(b, final, fmt.Sprintf("app/dir-%02d/file-%04d.txt", i%20, i), payload)
	}
	writeFile(b, stage1, "src/main.go", []byte("package main\n"))
	evidence := filepath.Join(final, evidencePath)
	b.ResetTimer()
	for range b.N {
		_ = os.Remove(evidence)
		if err := provenance.Record(context.Background(), final, []string{stage1, final}); err != nil {
			b.Fatal(err)
		}
	}
}

func makeFakeELF(seed, size int) []byte {
	buf := make([]byte, size)
	copy(buf, "\x7fELF")
	for i := 4; i < size; i++ {
		buf[i] = byte((i*31 + seed*17) & 0xff)
	}
	return buf
}

func setupDebianMultiStageFixture(tb testing.TB) (final string, stages []string, baseLayer string, upperLayers [][]string) {
	tb.Helper()
	baseLayer = tb.TempDir()
	writeFile(tb, baseLayer, "etc/os-release", []byte("ID=debian\nVERSION_ID=\"13\"\n"))
	var status strings.Builder
	copiedELFs := make([][]byte, 0, 4)
	for p := range 100 {
		pkgName := fmt.Sprintf("libpkg-%03d", p)
		fmt.Fprintf(&status, "Package: %s\nStatus: install ok installed\nVersion: 1.%d.0-1\nArchitecture: amd64\n\n", pkgName, p)
		var list strings.Builder
		for f := range 30 {
			rel := fmt.Sprintf("usr/lib/%s/file-%02d", pkgName, f)
			fmt.Fprintf(&list, "/%s\n", rel)
			if f == 0 {
				elf := makeFakeELF(p, 32*1024+p*7)
				writeFile(tb, baseLayer, rel, elf)
				if p < 4 {
					copiedELFs = append(copiedELFs, elf)
				}
			} else {
				writeFile(tb, baseLayer, rel, []byte("doc"))
			}
		}
		writeFile(tb, baseLayer, fmt.Sprintf("var/lib/dpkg/info/%s:amd64.list", pkgName), []byte(list.String()))
	}
	writeFile(tb, baseLayer, "var/lib/dpkg/status", []byte(status.String()))

	// 4 builder stages (base + 3 derived stages sharing baseLayer with small app-only deltas).
	stages = make([]string, 4)
	upperLayers = make([][]string, 4)
	stages[0] = baseLayer
	upperLayers[0] = []string{baseLayer}
	for s := 1; s < 4; s++ {
		// For standalone non-overlayfs benchmark setup, point stages[s] at baseLayer (identical visible base files)
		// with an isolated app-only delta layer stacked above baseLayer.
		delta := tb.TempDir()
		writeFile(tb, delta, fmt.Sprintf("app/stage-%d/out.js", s), []byte("console.log(1)\n"))
		stages[s] = baseLayer
		stack := []string{delta}
		stack = append(stack, upperLayers[s-1]...)
		upperLayers[s] = stack
	}

	final = tb.TempDir()
	for i, elf := range copiedELFs {
		writeFile(tb, final, fmt.Sprintf("opt/app/lib-%d.so", i), elf)
	}
	for i := range 200 {
		writeFile(tb, final, fmt.Sprintf("opt/app/asset-%03d.bin", i), make([]byte, 32*1024+i*7))
	}
	return final, stages, baseLayer, upperLayers
}

func BenchmarkRecordDebianMultiStage(b *testing.B) {
	final, stages, _, _ := setupDebianMultiStageFixture(b)
	evidence := filepath.Join(final, evidencePath)
	b.ResetTimer()
	for range b.N {
		_ = os.Remove(evidence)
		if err := provenance.Record(context.Background(), final, stages); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRecordDebianMultiStageWithLayers(b *testing.B) {
	final, stageRoots, _, layerStacks := setupDebianMultiStageFixture(b)
	stages := make([]provenance.Stage, len(stageRoots))
	for i := range stageRoots {
		stages[i] = provenance.Stage{Root: stageRoots[i], Layers: layerStacks[i]}
	}
	evidence := filepath.Join(final, evidencePath)
	b.ResetTimer()
	for range b.N {
		_ = os.Remove(evidence)
		if err := provenance.RecordWithOptions(context.Background(), final, provenance.Options{Stages: stages}); err != nil {
			b.Fatal(err)
		}
	}
}

func TestRecordShortCircuitsAndLayerReuseParity(t *testing.T) {
	t.Run("non-dpkg multi-stage build skips final-root walk and writes empty evidence", func(t *testing.T) {
		stage := t.TempDir()
		final := t.TempDir()
		writeFile(t, stage, "app/main.go", []byte("package main\n"))
		writeFile(t, final, "app/server", makeFakeELF(1, 4096))
		blocked := filepath.Join(final, "unreadable-subtree")
		if err := os.Mkdir(blocked, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(blocked, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(blocked, 0o755) })

		if err := provenance.RecordWithOptions(context.Background(), final, provenance.Options{
			Stages:              []provenance.Stage{{Root: stage}},
			ValidateFinalDistro: true,
		}); err != nil {
			t.Fatalf("non-dpkg provenance should not walk final root: %v", err)
		}
		data, err := os.ReadFile(filepath.Join(final, evidencePath))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(data, []byte(`"components": []`)) {
			t.Fatalf("expected empty native evidence document, got: %s", data)
		}
	})

	t.Run("validate final distro enforces os-release when final dpkg status has packages", func(t *testing.T) {
		final := t.TempDir()
		writeFile(t, final, "var/lib/dpkg/status", []byte("Package: base\nStatus: install ok installed\nVersion: 1.0-1\nArchitecture: amd64\n"))
		err := provenance.RecordWithOptions(context.Background(), final, provenance.Options{
			ValidateFinalDistro: true,
		})
		if err == nil || !strings.Contains(err.Error(), "os-release") {
			t.Fatalf("expected final os-release validation error, got: %v", err)
		}
	})

	t.Run("byte-identical output between Record and RecordWithOptions on multi-stage Debian chain", func(t *testing.T) {
		finalA, stageRoots, _, layerStacks := setupDebianMultiStageFixture(t)
		if err := provenance.Record(context.Background(), finalA, stageRoots); err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(filepath.Join(finalA, evidencePath))
		if err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(filepath.Join(finalA, evidencePath))
		stages := make([]provenance.Stage, len(stageRoots))
		for i := range stageRoots {
			stages[i] = provenance.Stage{Root: stageRoots[i], Layers: layerStacks[i]}
		}
		if err := provenance.RecordWithOptions(context.Background(), finalA, provenance.Options{Stages: stages}); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(finalA, evidencePath))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(want, got) {
			t.Fatalf("layer-reused output differs from Record:\nwant:\n%s\ngot:\n%s", want, got)
		}
		if !bytes.Contains(got, []byte("libpkg-000")) || !bytes.Contains(got, []byte("libpkg-003")) {
			t.Fatalf("expected copied Debian ELFs attributed in scratch final image: %s", got)
		}
	})

	t.Run("derived stage changes to ELF bytes, symlink targets, opaque ancestor, whiteout, and dpkg ownership invalidate reuse", func(t *testing.T) {
		elfBase := makeFakeELF(10, 8192)
		elfModified := makeFakeELF(20, 8192)
		elfAltSymlink := makeFakeELF(30, 8192)
		elfTargetModified := makeFakeELF(35, 8192)
		elfOpaqueNew := makeFakeELF(40, 8192)

		// Base stage (stage 0)
		base := t.TempDir()
		writeFile(t, base, "etc/os-release", []byte("ID=debian\nVERSION_ID=\"13\"\n"))
		writeFile(t, base, "var/lib/dpkg/status", []byte(`Package: libkeep
Status: install ok installed
Version: 1.0-1
Architecture: amd64

Package: libmod
Status: install ok installed
Version: 1.0-1
Architecture: amd64

Package: libsym
Status: install ok installed
Version: 1.0-1
Architecture: amd64

Package: libsymtarget
Status: install ok installed
Version: 1.0-1
Architecture: amd64

Package: libopq
Status: install ok installed
Version: 1.0-1
Architecture: amd64

Package: libwh
Status: install ok installed
Version: 1.0-1
Architecture: amd64
`))
		writeFile(t, base, "var/lib/dpkg/info/libkeep:amd64.list", []byte("/usr/lib/libkeep.so\n"))
		writeFile(t, base, "var/lib/dpkg/info/libmod:amd64.list", []byte("/usr/lib/libmod.so\n"))
		writeFile(t, base, "var/lib/dpkg/info/libsym:amd64.list", []byte("/linkdir/libsym.so\n"))
		writeFile(t, base, "var/lib/dpkg/info/libsymtarget:amd64.list", []byte("/fixedlink/libsymtarget.so\n"))
		writeFile(t, base, "var/lib/dpkg/info/libopq:amd64.list", []byte("/opqdir/libopq.so\n"))
		writeFile(t, base, "var/lib/dpkg/info/libwh:amd64.list", []byte("/usr/lib/libwh.so\n"))
		writeFile(t, base, "usr/lib/libkeep.so", elfBase)
		writeFile(t, base, "usr/lib/libmod.so", elfBase)
		writeFile(t, base, "usr/lib/libwh.so", elfBase)
		writeFile(t, base, "target1/libsym.so", elfBase)
		if err := os.Symlink("/target1", filepath.Join(base, "linkdir")); err != nil {
			t.Fatal(err)
		}
		writeFile(t, base, "fixedtarget/libsymtarget.so", elfBase)
		if err := os.Symlink("/fixedtarget", filepath.Join(base, "fixedlink")); err != nil {
			t.Fatal(err)
		}
		writeFile(t, base, "opqdir/libopq.so", elfBase)

		// Derived stage (stage 1) with modified ELF, repointed symlink, modified symlink target content,
		// opaque dir ancestor, whiteout removal of libwh, and re-owned libkeep -> libkeep-v2.
		derived := t.TempDir()
		delta := t.TempDir()
		writeFile(t, derived, "etc/os-release", []byte("ID=debian\nVERSION_ID=\"13\"\n"))
		writeFile(t, derived, "var/lib/dpkg/status", []byte(`Package: libkeep-v2
Status: install ok installed
Version: 2.0-1
Architecture: amd64

Package: libmod
Status: install ok installed
Version: 1.0-1
Architecture: amd64

Package: libsym
Status: install ok installed
Version: 1.0-1
Architecture: amd64

Package: libsymtarget
Status: install ok installed
Version: 1.0-1
Architecture: amd64

Package: libopq
Status: install ok installed
Version: 1.0-1
Architecture: amd64

Package: libwh
Status: install ok installed
Version: 1.0-1
Architecture: amd64
`))
		writeFile(t, derived, "var/lib/dpkg/info/libkeep-v2:amd64.list", []byte("/usr/lib/libkeep.so\n"))
		writeFile(t, derived, "var/lib/dpkg/info/libmod:amd64.list", []byte("/usr/lib/libmod.so\n"))
		writeFile(t, derived, "var/lib/dpkg/info/libsym:amd64.list", []byte("/linkdir/libsym.so\n"))
		writeFile(t, derived, "var/lib/dpkg/info/libsymtarget:amd64.list", []byte("/fixedlink/libsymtarget.so\n"))
		writeFile(t, derived, "var/lib/dpkg/info/libopq:amd64.list", []byte("/opqdir/libopq.so\n"))
		writeFile(t, derived, "var/lib/dpkg/info/libwh:amd64.list", []byte("/usr/lib/libwh.so\n"))
		writeFile(t, derived, "usr/lib/libkeep.so", elfBase)
		writeFile(t, derived, "usr/lib/libmod.so", elfModified)
		writeFile(t, derived, "target2/libsym.so", elfAltSymlink)
		if err := os.Symlink("/target2", filepath.Join(derived, "linkdir")); err != nil {
			t.Fatal(err)
		}
		// Keep fixedlink unchanged, modify the target file behind fixedlink.
		writeFile(t, derived, "fixedtarget/libsymtarget.so", elfTargetModified)
		if err := os.Symlink("/fixedtarget", filepath.Join(derived, "fixedlink")); err != nil {
			t.Fatal(err)
		}
		writeFile(t, derived, "opqdir/libopq.so", elfOpaqueNew)
		// libwh.so is removed in derived (whited-out).

		// Represent those changes in the overlayfs delta layer:
		writeFile(t, delta, "var/lib/dpkg/status", []byte("updated"))
		writeFile(t, delta, "var/lib/dpkg/info/libkeep-v2:amd64.list", []byte("/usr/lib/libkeep.so\n"))
		writeFile(t, delta, "usr/lib/libmod.so", elfModified)
		if err := os.Symlink("/target2", filepath.Join(delta, "linkdir")); err != nil {
			t.Fatal(err)
		}
		writeFile(t, delta, "fixedtarget/libsymtarget.so", elfTargetModified)
		// Whiteout marker in delta (empty file mimicking user.overlay.whiteout; any non-dir entry invalidates).
		writeFile(t, delta, "usr/lib/libwh.so", nil)
		// Opaque directory ancestor in delta without touching opqdir/libopq.so directly via a file in delta if xattrs supported;
		// always set xattr when filesystem supports user.*, otherwise replace opqdir/libopq.so directly.
		opqDeltaDir := filepath.Join(delta, "opqdir")
		if err := os.MkdirAll(opqDeltaDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := unix.Lsetxattr(opqDeltaDir, "user.overlay.opaque", []byte("y"), 0); err != nil {
			if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) {
				writeFile(t, delta, "opqdir/libopq.so", elfOpaqueNew)
			} else {
				t.Fatal(err)
			}
		}

		// Final scratch image ships modified, alt-symlink, target-modified, opaque-new, and unchanged libkeep ELFs.
		finalRef := t.TempDir()
		finalReuse := t.TempDir()
		for _, dir := range []string{finalRef, finalReuse} {
			writeFile(t, dir, "bin/keep", elfBase)
			writeFile(t, dir, "bin/mod", elfModified)
			writeFile(t, dir, "bin/sym", elfAltSymlink)
			writeFile(t, dir, "bin/symtarget", elfTargetModified)
			writeFile(t, dir, "bin/opq", elfOpaqueNew)
		}

		if err := provenance.Record(context.Background(), finalRef, []string{base, derived}); err != nil {
			t.Fatal(err)
		}
		if err := provenance.RecordWithOptions(context.Background(), finalReuse, provenance.Options{
			Stages: []provenance.Stage{
				{Root: base, Layers: []string{base}},
				{Root: derived, Layers: []string{delta, base}},
			},
		}); err != nil {
			t.Fatal(err)
		}

		want, err := os.ReadFile(filepath.Join(finalRef, evidencePath))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(finalReuse, evidencePath))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(want, got) {
			t.Fatalf("layer-reused output differs on dirty changes:\nwant:\n%s\ngot:\n%s", want, got)
		}
		for _, expectedPkg := range []string{"libkeep@1.0-1", "libkeep-v2@2.0-1", "libmod@1.0-1", "libsym@1.0-1", "libsymtarget@1.0-1", "libopq@1.0-1"} {
			if !bytes.Contains(got, []byte(expectedPkg)) {
				t.Fatalf("missing expected package %s in %s", expectedPkg, got)
			}
		}
	})

	t.Run("symlink targets with .. require intermediate directories to exist", func(t *testing.T) {
		elf := makeFakeELF(77, 8192)
		base := t.TempDir()
		writeFile(t, base, "etc/os-release", []byte("ID=debian\nVERSION_ID=\"13\"\n"))
		writeFile(t, base, "var/lib/dpkg/status", []byte(`Package: libmissingdotdot
Status: install ok installed
Version: 1.0-1
Architecture: amd64

Package: libvaliddotdot
Status: install ok installed
Version: 1.0-1
Architecture: amd64
`))
		writeFile(t, base, "var/lib/dpkg/info/libmissingdotdot:amd64.list", []byte("/badalias/lib.so\n"))
		writeFile(t, base, "var/lib/dpkg/info/libvaliddotdot:amd64.list", []byte("/goodalias/lib.so\n"))
		writeFile(t, base, "lib.so", elf)
		if err := os.MkdirAll(filepath.Join(base, "realdir"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("missing/..", filepath.Join(base, "badalias")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("realdir/..", filepath.Join(base, "goodalias")); err != nil {
			t.Fatal(err)
		}

		// Derived stage deletes realdir so goodalias/lib.so stops resolving too.
		derived := t.TempDir()
		delta := t.TempDir()
		writeFile(t, derived, "etc/os-release", []byte("ID=debian\nVERSION_ID=\"13\"\n"))
		writeFile(t, derived, "var/lib/dpkg/status", []byte(`Package: libmissingdotdot
Status: install ok installed
Version: 1.0-1
Architecture: amd64

Package: libvaliddotdot-derived
Status: install ok installed
Version: 2.0-1
Architecture: amd64
`))
		writeFile(t, derived, "var/lib/dpkg/info/libmissingdotdot:amd64.list", []byte("/badalias/lib.so\n"))
		writeFile(t, derived, "var/lib/dpkg/info/libvaliddotdot-derived:amd64.list", []byte("/goodalias/lib.so\n"))
		writeFile(t, derived, "lib.so", elf)
		if err := os.Symlink("missing/..", filepath.Join(derived, "badalias")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("realdir/..", filepath.Join(derived, "goodalias")); err != nil {
			t.Fatal(err)
		}
		writeFile(t, delta, "realdir", nil) // whiteout removing realdir
		writeFile(t, delta, "var/lib/dpkg/status", []byte("changed"))
		writeFile(t, delta, "var/lib/dpkg/info/libvaliddotdot-derived:amd64.list", []byte("/goodalias/lib.so\n"))

		finalRef := t.TempDir()
		finalReuse := t.TempDir()
		writeFile(t, finalRef, "opt/app/lib.so", elf)
		writeFile(t, finalReuse, "opt/app/lib.so", elf)

		if err := provenance.Record(context.Background(), finalRef, []string{base, derived}); err != nil {
			t.Fatal(err)
		}
		if err := provenance.RecordWithOptions(context.Background(), finalReuse, provenance.Options{
			Stages: []provenance.Stage{
				{Root: base, Layers: []string{base}},
				{Root: derived, Layers: []string{delta, base}},
			},
		}); err != nil {
			t.Fatal(err)
		}

		want, err := os.ReadFile(filepath.Join(finalRef, evidencePath))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(finalReuse, evidencePath))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(want, got) {
			t.Fatalf("symlink .. handling diverged from kernel Record:\nwant:\n%s\ngot:\n%s", want, got)
		}
		if bytes.Contains(got, []byte("libmissingdotdot")) {
			t.Fatalf("falsely attributed ELF through broken missing/.. symlink: %s", got)
		}
		if bytes.Contains(got, []byte("libvaliddotdot-derived")) {
			t.Fatalf("falsely attributed ELF after realdir was whited out: %s", got)
		}
		if !bytes.Contains(got, []byte("libvaliddotdot@1.0-1")) {
			t.Fatalf("expected valid realdir/.. symlink in base to match: %s", got)
		}
	})

	t.Run("dotdot .list symlink, uncleaned .list entries, and chained symlinks match ordinary Record", func(t *testing.T) {
		elfList := makeFakeELF(88, 8192)
		elfUnclean := makeFakeELF(89, 8192)
		elfChain := makeFakeELF(90, 8192)

		base := t.TempDir()
		writeFile(t, base, "etc/os-release", []byte("ID=debian\nVERSION_ID=\"13\"\n"))
		writeFile(t, base, "var/lib/dpkg/status", []byte(`Package: liblistlink
Status: install ok installed
Version: 1.0-1
Architecture: amd64

Package: libunclean
Status: install ok installed
Version: 1.0-1
Architecture: amd64

Package: libchain
Status: install ok installed
Version: 1.0-1
Architecture: amd64
`))
		// .list symlink with missing/.. target (base claims nothing yet; derived updates actual.list to claim elfList).
		writeFile(t, base, "var/lib/dpkg/info/actual.list", []byte("/usr/lib/unrelated.txt\n"))
		if err := os.Symlink("missing/../actual.list", filepath.Join(base, "var/lib/dpkg/info/liblistlink:amd64.list")); err != nil {
			t.Fatal(err)
		}
		// Uncleaned dpkg .list entry containing missing/.. that path.Clean collapses to /usr/lib/b.so.
		writeFile(t, base, "var/lib/dpkg/info/libunclean:amd64.list", []byte("/usr/lib/missing/../b.so\n"))
		// Chained symlinks without ..
		writeFile(t, base, "var/lib/dpkg/info/libchain:amd64.list", []byte("/chain1/c.so\n"))
		writeFile(t, base, "usr/lib/list-elf.so", elfList)
		writeFile(t, base, "usr/lib/b.so", elfUnclean)
		writeFile(t, base, "realchain/c.so", elfChain)
		if err := os.Symlink("/realchain", filepath.Join(base, "chain2")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("chain2", filepath.Join(base, "chain1")); err != nil {
			t.Fatal(err)
		}

		// Derived stage updates actual.list so liblistlink now claims /usr/lib/list-elf.so.
		derived := t.TempDir()
		delta := t.TempDir()
		writeFile(t, derived, "etc/os-release", []byte("ID=debian\nVERSION_ID=\"13\"\n"))
		writeFile(t, derived, "var/lib/dpkg/status", []byte(`Package: liblistlink
Status: install ok installed
Version: 1.0-1
Architecture: amd64

Package: libunclean
Status: install ok installed
Version: 1.0-1
Architecture: amd64

Package: libchain
Status: install ok installed
Version: 1.0-1
Architecture: amd64
`))
		writeFile(t, derived, "var/lib/dpkg/info/actual.list", []byte("/usr/lib/list-elf.so\n"))
		if err := os.Symlink("missing/../actual.list", filepath.Join(derived, "var/lib/dpkg/info/liblistlink:amd64.list")); err != nil {
			t.Fatal(err)
		}
		writeFile(t, derived, "var/lib/dpkg/info/libunclean:amd64.list", []byte("/usr/lib/missing/../b.so\n"))
		writeFile(t, derived, "var/lib/dpkg/info/libchain:amd64.list", []byte("/chain1/c.so\n"))
		writeFile(t, derived, "usr/lib/list-elf.so", elfList)
		writeFile(t, derived, "usr/lib/b.so", elfUnclean)
		writeFile(t, derived, "realchain/c.so", elfChain)
		if err := os.Symlink("/realchain", filepath.Join(derived, "chain2")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("chain2", filepath.Join(derived, "chain1")); err != nil {
			t.Fatal(err)
		}
		// Delta only modifies actual.list (NOT liblistlink:amd64.list).
		writeFile(t, delta, "var/lib/dpkg/info/actual.list", []byte("/usr/lib/list-elf.so\n"))

		finalRef := t.TempDir()
		finalReuse := t.TempDir()
		for _, dir := range []string{finalRef, finalReuse} {
			writeFile(t, dir, "opt/app/list-elf.so", elfList)
			writeFile(t, dir, "opt/app/b.so", elfUnclean)
			writeFile(t, dir, "opt/app/c.so", elfChain)
		}

		if err := provenance.Record(context.Background(), finalRef, []string{base, derived}); err != nil {
			t.Fatal(err)
		}
		if err := provenance.RecordWithOptions(context.Background(), finalReuse, provenance.Options{
			Stages: []provenance.Stage{
				{Root: base, Layers: []string{base}},
				{Root: derived, Layers: []string{delta, base}},
			},
		}); err != nil {
			t.Fatal(err)
		}

		want, err := os.ReadFile(filepath.Join(finalRef, evidencePath))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(finalReuse, evidencePath))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(want, got) {
			t.Fatalf("reuse diverged from ordinary Record:\nwant:\n%s\ngot:\n%s", want, got)
		}
		for _, expectedPkg := range []string{"liblistlink@1.0-1", "libunclean@1.0-1", "libchain@1.0-1"} {
			if !bytes.Contains(got, []byte(expectedPkg)) {
				t.Fatalf("missing expected package %s in %s", expectedPkg, got)
			}
		}
	})

	t.Run("invalid dpkg file-list entries after missing prefix fail like ordinary Record", func(t *testing.T) {
		elfBytes := makeFakeELF(91, 8192)
		base := t.TempDir()
		derived := t.TempDir()
		delta := t.TempDir()
		for _, dir := range []string{base, derived} {
			writeFile(t, dir, "etc/os-release", []byte("ID=debian\nVERSION_ID=\"13\"\n"))
			writeFile(t, dir, "var/lib/dpkg/status", []byte(`Package: libnul
Status: install ok installed
Version: 1.0-1
Architecture: amd64
`))
			writeFile(t, dir, "var/lib/dpkg/info/libnul:amd64.list", []byte("/missing/bad\x00name\n"))
		}

		finalRef := t.TempDir()
		finalReuse := t.TempDir()
		for _, dir := range []string{finalRef, finalReuse} {
			writeFile(t, dir, "opt/app/tool.so", elfBytes)
		}

		refErr := provenance.Record(context.Background(), finalRef, []string{base, derived})
		if refErr == nil {
			t.Fatal("expected ordinary Record to reject NUL byte in dpkg file list")
		}
		reuseErr := provenance.RecordWithOptions(context.Background(), finalReuse, provenance.Options{
			Stages: []provenance.Stage{
				{Root: base, Layers: []string{base}},
				{Root: derived, Layers: []string{delta, base}},
			},
		})
		if reuseErr == nil {
			t.Fatalf("expected RecordWithOptions with layer reuse to reject NUL byte like ordinary Record (%v)", refErr)
		}
	})
}
