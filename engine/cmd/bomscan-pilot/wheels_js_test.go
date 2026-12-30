package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func wheelTar(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var wheel bytes.Buffer
	z := zip.NewWriter(&wheel)
	for name, body := range files {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	if err := w.WriteHeader(&tar.Header{Name: "tool-1.0-py3-none-any.whl", Mode: 0o644, Size: int64(wheel.Len())}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(wheel.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

const toolMetadata = "Metadata-Version: 2.4\nName: tool\nVersion: 1.0\n\nVersion: 9\n"

func TestWheelsListVendoredAndDeclaredPackages(t *testing.T) {
	escape := wheelTar(t, map[string]string{"tool-1.0.dist-info/METADATA": toolMetadata, "tool-1.0.data/purelib/../../x": ""})
	if _, err := scanWheels(escape); err == nil || !strings.Contains(err.Error(), "invalid path") {
		t.Fatalf("accepted a path outside the wheel: %v", err)
	}
	data := wheelTar(t, map[string]string{
		"tool-1.0.dist-info/METADATA":                        toolMetadata,
		"tool-1.0.dist-info/sboms/a.cdx.json":                `{"bomFormat":"CycloneDX","components":[{"type":"library","name":"seed","version":"3.1","purl":"pkg:pypi/seed@3.1"}]}`,
		"tool/_vendor/Inner_Lib-2.0.dist-info/METADATA":      "Name: Inner_Lib\nVersion: 2.0\n",
		"tool-1.0.data/purelib/moved/x-4.dist-info/METADATA": "Name: x\nVersion: 4\n",
	})
	packages, paths, complete := scanned(t, data)
	if want := []string{"Inner_Lib@2.0", "seed@3.1", "tool@1.0", "x@4"}; !slices.Equal(packages, want) {
		t.Fatalf("packages %v, want %v", packages, want)
	}
	if !complete || !strings.Contains(paths, "/site-packages/moved/x-4.dist-info/METADATA") {
		t.Fatalf("complete %v, paths %s", complete, paths)
	}
}

func TestWheelsReportGapsBesideTheirPackages(t *testing.T) {
	packages, _, complete := scanned(t, wheelTar(t, map[string]string{
		"tool-1.0.dist-info/METADATA": toolMetadata,
		"tool/launcher.exe":           "MZ",
	}))
	if complete || !slices.Equal(packages, []string{"tool@1.0"}) {
		t.Fatalf("complete %v, packages %v", complete, packages)
	}
	if _, err := scanWheels(wheelTar(t, map[string]string{"tool/__init__.py": ""})); err == nil {
		t.Fatal("accepted an archive without wheel metadata")
	}
}

func scanned(t *testing.T, data []byte) (packages []string, raw string, complete bool) {
	t.Helper()
	out, err := scanWheels(data)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		SBOM struct {
			Components []struct{ Name, Version string }
		}
		Coverage struct {
			Complete bool
			Gaps     []struct{ Ecosystem string }
		}
	}
	if err := json.Unmarshal(out, &result); err != nil {
		t.Fatal(err)
	}
	for _, c := range result.SBOM.Components {
		packages = append(packages, c.Name+"@"+c.Version)
	}
	slices.Sort(packages)
	if !result.Coverage.Complete && result.Coverage.Gaps[0].Ecosystem != "pe-dotnet-binary" {
		t.Fatalf("gaps %v", result.Coverage.Gaps)
	}
	return packages, string(out), result.Coverage.Complete
}
