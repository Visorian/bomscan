package main

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolvePhaseSecondsPrefersReceiptAndMergesCase(t *testing.T) {
	raw := `{
		"schemaVersion": "bomscan.receipt/v1",
		"filesystemDigest": "sha256:abc",
		"build": {
			"stages": ["builder", "production"],
			"phaseSeconds": {
				"FROM": 0.125,
				"COPY": 0.075,
				"run": 2.5,
				"RUN": 40.0,
				"provenance": 0.01,
				"bundle": 0.02,
				"fingerprint": 0.2,
				"catalog": 0.65
			}
		}
	}`
	var fields map[string]any
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "build.log")
	if err := os.WriteFile(logPath, []byte("  timing RUN 999.000000\n"), 0644); err != nil {
		t.Fatal(err)
	}
	got := resolvePhaseSeconds(fields, logPath)
	want := map[string]float64{
		"FROM":        0.125,
		"COPY":        0.075,
		"RUN":         42.5,
		"provenance":  0.01,
		"bundle":      0.02,
		"fingerprint": 0.2,
		"catalog":     0.65,
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for phase, expected := range want {
		if math.Abs(got[phase]-expected) > 1e-9 {
			t.Errorf("phase %s = %f, want %f", phase, got[phase], expected)
		}
	}
	if resolvePhaseSeconds(map[string]any{"imageDigest": "sha256:def"}, filepath.Join(t.TempDir(), "missing.log")) != nil {
		t.Fatal("expected nil phaseSeconds for fetch receipt without timing log")
	}
}

func TestResolvePhaseSecondsFallsBackToLargeLog(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "build.log")
	longLine := strings.Repeat("x", 100*1024)
	content := strings.Join([]string{
		"stage builder",
		"  timing FROM 0.100000",
		longLine,
		"  timing run 1.250000",
		"  timing RUN 2.750000",
		"  timing evidence 0.300000",
		"  timing catalog 0.500000",
	}, "\n") + "\n"
	if err := os.WriteFile(logPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	got := resolvePhaseSeconds(map[string]any{"filesystemDigest": "sha256:old"}, logPath)
	want := map[string]float64{
		"FROM":     0.1,
		"RUN":      4.0,
		"evidence": 0.3,
		"catalog":  0.5,
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for phase, expected := range want {
		if math.Abs(got[phase]-expected) > 1e-9 {
			t.Errorf("phase %s = %f, want %f", phase, got[phase], expected)
		}
	}
}
