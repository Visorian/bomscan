package sboms

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const (
	cdx    = `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"a&b","size":1.10}]}`
	build1 = `{"sha":"a","runId":1,"runUrl":"https://example.com/1"}`
	build2 = `{"sha":"a","runId":2,"runUrl":"https://example.com/2"}`
	early  = `"2026-12-01T10:00:00+02:00"`
	late   = `"2026-12-01T09:00:00Z"`
)

// record has every field a writer sets. fields override it; an empty value drops a field.
func record(service string, fields map[string]string) string {
	record := map[string]json.RawMessage{
		"service":      json.RawMessage(fmt.Sprintf("%q", service)),
		"reference":    json.RawMessage(`"registry.example/app@sha256:1"`),
		"digest":       json.RawMessage(`"sha256:1"`),
		"source":       json.RawMessage(`"attestation"`),
		"generator":    json.RawMessage(`{"name":"tool","version":"1"}`),
		"platform":     json.RawMessage(`{"os":"linux","architecture":"amd64"}`),
		"verification": json.RawMessage(`{"signature":"verified","transparencyLog":"verified"}`),
		"sbom":         json.RawMessage(cdx),
	}
	for key, value := range fields {
		if record[key] = json.RawMessage(value); value == "" {
			delete(record, key)
		}
	}
	data, err := json.Marshal(record)
	if err != nil {
		panic(err)
	}
	return string(data)
}

// document leaves out an empty build or time.
func document(build, scannedAt string, records ...string) string {
	fields := []string{`"schema":"bomscan.sboms/v1"`, `"images":[` + strings.Join(records, ",") + `]`}
	if build != "" {
		fields = append(fields, `"build":`+build)
	}
	if scannedAt != "" {
		fields = append(fields, `"scannedAt":`+scannedAt)
	}
	return "{" + strings.Join(fields, ",") + "}"
}

func merge(documents ...string) ([]byte, error) {
	var merger Merger
	for _, document := range documents {
		if err := merger.Add([]byte(document)); err != nil {
			return nil, err
		}
	}
	return merger.Bundle(Generator{Name: "merger", Version: "3"})
}

// mergeAnyOrder requires every rotation and its reverse to give the same bytes.
func mergeAnyOrder(t *testing.T, documents ...string) (map[string]any, []byte) {
	t.Helper()
	want, err := merge(documents...)
	if err != nil {
		t.Fatal(err)
	}
	for range documents {
		documents = append(documents[1:len(documents):len(documents)], documents[0])
		reversed := slices.Clone(documents)
		slices.Reverse(reversed)
		for _, order := range [][]string{documents, reversed} {
			got, err := merge(order...)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("another order gave %s (%v), want %s", got, err, want)
			}
		}
	}
	if _, err := Parse(want); err != nil {
		t.Fatalf("the merged bundle is invalid: %v", err)
	}
	var bundle map[string]any
	if err := json.Unmarshal(want, &bundle); err != nil {
		t.Fatal(err)
	}
	return bundle, want
}

func TestMergeSortsServicesAndCollapsesIdenticalRecords(t *testing.T) {
	// The same record with its fields in another order.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(record("b", nil)), &fields); err != nil {
		t.Fatal(err)
	}
	reordered := fmt.Sprintf(`{"verification":%s,"sbom":%s,"platform":%s,"generator":%s,"source":%s,"digest":%s,"reference":%s,"service":"b"}`,
		`{"transparencyLog":"verified", "signature":"verified"}`, fields["sbom"], fields["platform"],
		fields["generator"], fields["source"], fields["digest"], fields["reference"])
	coverage := `{"complete":false,"gaps":[{"classifier":"postgres","code":"unsupported-classifier"}]}`
	bundle, raw := mergeAnyOrder(t,
		document(build1, late, record("c", map[string]string{"generator": `{"name":"tool","version":"2"}`}), record("b", nil)),
		document(build1, early, reordered),
		document(build1, late, record("a", map[string]string{"coverage": coverage})),
	)
	var services, versions []string
	for _, image := range bundle["images"].([]any) {
		image := image.(map[string]any)
		services = append(services, image["service"].(string))
		versions = append(versions, image["generator"].(map[string]any)["version"].(string))
	}
	if !slices.Equal(services, []string{"a", "b", "c"}) || !slices.Equal(versions, []string{"1", "1", "2"}) {
		t.Fatalf("got services %v written by versions %v", services, versions)
	}
	if generator := bundle["generator"].(map[string]any); generator["name"] != "merger" || generator["version"] != "3" {
		t.Fatalf("the bundle names %v as its generator", generator)
	}
	if bundle["scannedAt"] != "2026-12-01T08:00:00Z" {
		t.Fatalf("scannedAt is %v, want the oldest scan", bundle["scannedAt"])
	}
	if sha := bundle["build"].(map[string]any)["sha"]; sha != "a" {
		t.Fatalf("lost the build all inputs name: %v", bundle["build"])
	}
	for _, kept := range []string{`"coverage":` + coverage, `"name":"a&b"`, `"size":1.10`} {
		if !bytes.Contains(raw, []byte(kept)) {
			t.Errorf("merged bundle lacks %s", kept)
		}
	}
}

func TestMergeRejectsConflictsForOneService(t *testing.T) {
	for field, value := range map[string]string{
		"reference":    `"registry.example/other@sha256:1"`,
		"digest":       `"sha256:2"`,
		"source":       `"engine"`,
		"generator":    `{"name":"tool","version":"2"}`,
		"platform":     `{"os":"linux","architecture":"arm64"}`,
		"verification": `{"signature":"verified","transparencyLog":"not-checked"}`,
		"coverage":     `{"complete":false}`,
		"sbom":         `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`,
	} {
		inputs := []string{
			document(build1, late, record("api", nil), record("web", nil)),
			document(build1, late, record("api", map[string]string{field: value})),
		}
		for range inputs {
			slices.Reverse(inputs)
			if _, err := merge(inputs...); err == nil || err.Error() != `conflicting records for service "api": `+field+" differ" {
				t.Errorf("different %s: %v", field, err)
			}
		}
	}
	// Unknown is not the same as any known value.
	if _, err := merge(document("", "", record("api", nil)), document("", "", record("api", map[string]string{"platform": ""}))); err == nil {
		t.Error("collapsed a record with a platform and one without")
	}
	if _, err := merge(document("", "", record("api", nil), record("api", map[string]string{"digest": `"sha256:2"`}))); err == nil {
		t.Error("accepted conflicting records within one bundle")
	}
}

func TestMergeBuildsAndScanTimes(t *testing.T) {
	a, b, c := record("a", nil), record("b", nil), record("c", nil)
	inputs := []string{document(build1, late, a), document("", late, b), document(build2, late, c)}
	for range inputs {
		inputs = append(inputs[1:len(inputs):len(inputs)], inputs[0])
		if _, err := merge(inputs...); err == nil || !strings.Contains(err.Error(), "different builds") {
			t.Fatalf("merged different builds: %v", err)
		}
	}
	for _, missing := range []string{"", "null"} {
		bundle, _ := mergeAnyOrder(t, document(build1, late, a), document(missing, "", b))
		if build, ok := bundle["build"]; !ok || build != nil {
			t.Errorf("build is %v although one input names none", build)
		}
		if at, ok := bundle["scannedAt"]; ok {
			t.Errorf("scannedAt is %v although one input names none", at)
		}
	}
	// Go's zero time is a valid scan time, not a missing one.
	bundle, _ := mergeAnyOrder(t, document("", `"0001-01-01T00:00:00Z"`, a), document("", `"2001-01-01T00:00:00Z"`, a))
	if at := bundle["scannedAt"]; at != "0001-01-01T00:00:00Z" {
		t.Errorf("scannedAt is %v, want the oldest scan", at)
	}
	if _, err := merge(document("", `"yesterday"`, a)); err == nil {
		t.Error("accepted an invalid scan time")
	}
}

func TestMergeReadsEarlierBundles(t *testing.T) {
	old := map[string]string{"generator": "", "platform": "", "verification": "", "digest": "", "source": `"Direct browser build"`}
	written := map[string]string{"generator": "", "platform": "", "verification": "", "digest": `""`, "source": `"engine"`}
	bundle, _ := mergeAnyOrder(t, document("", "", record("app", old)), document("null", "", record("app", written)))
	image := bundle["images"].([]any)[0].(map[string]any)
	if image["source"] != "engine" || len(image) != 4 {
		t.Fatalf("expected only service, reference, source and sbom, got %v", image)
	}
	if _, err := merge(document("", "", record("app", map[string]string{"source": `"guess"`}))); err == nil {
		t.Error("accepted an unknown source")
	}
}

func TestMergeRejectsResultsAboveTheReadLimit(t *testing.T) {
	padded := func(service string, bytes int) string {
		return document("", "", record(service, map[string]string{
			"sbom": `{"bomFormat":"CycloneDX","specVersion":"1.6","pad":"` + strings.Repeat("x", bytes) + `"}`,
		}))
	}
	const half = MaxBytes / 2
	base, err := merge(padded("a", half), padded("b", 0))
	if err != nil {
		t.Fatal(err)
	}
	rest := MaxBytes - len(base)
	if merged, err := merge(padded("a", half), padded("b", rest)); err != nil || len(merged) != MaxBytes {
		t.Fatalf("a bundle of exactly the limit: %d bytes, %v", len(merged), err)
	}
	if _, err := merge(padded("a", half), padded("b", rest+1)); err == nil {
		t.Fatal("accepted a bundle above the limit")
	}
}

func TestParseChecksMetadata(t *testing.T) {
	for field, value := range map[string]string{
		"generator":    `{"name":"tool"}`,
		"platform":     `{"os":"linux"}`,
		"verification": `{"signature":"yes"}`,
	} {
		if _, err := Parse([]byte(document("", "", record("api", map[string]string{field: value})))); err == nil {
			t.Errorf("accepted %s %s", field, value)
		}
	}
}
