package main

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/catalog"
)

func FuzzNpmPURLRoundTrip(f *testing.F) {
	f.Add("graceful-fs", "4.2.11")
	f.Add("@scope/ui/offline", "")
	f.Add("@scope/client", "1.2.3-beta.1+build.7")
	f.Add("entry%2Fpoint", "2.0.0")

	f.Fuzz(func(t *testing.T, name, version string) {
		// npm versions cannot contain a path. The catalog omits its UNKNOWN sentinel.
		if name == "" || strings.Contains(version, "/") || version == "UNKNOWN" {
			t.Skip()
		}
		pkg := catalog.Finding{Ecosystem: "npm", Name: name, Version: version}
		purl := pkg.BuildPURL(nil)
		id, gotVersion, err := parsePURL(purl)
		if err != nil {
			t.Fatalf("parsePURL(%q): %v", purl, err)
		}
		if id.ecosystem != pkg.Ecosystem || id.name != name || gotVersion != version {
			t.Fatalf("%q decoded as %+v version %q, want npm %q version %q", purl, id, gotVersion, name, version)
		}
	})
}

func TestCompareClassifiesPackagesByEcosystem(t *testing.T) {
	build, err := parseInventory([]byte(`{"bomFormat":"CycloneDX","components":[
		{"type":"library","name":"musl","version":"1.2.5-r10","purl":"pkg:apk/alpine/musl@1.2.5-r10?arch=x86_64&distro=alpine-3.22.2"},
		{"type":"library","name":"@prisma/client","version":"7.10.0","purl":"pkg:npm/%40prisma/client@7.10.0"},
		{"type":"library","name":"graceful-fs","version":"4.2.11","purl":"pkg:npm/graceful-fs@4.2.11"},
		{"type":"library","name":"graceful-fs","version":"4.2.12","purl":"pkg:npm/graceful-fs@4.2.12"},
		{"type":"library","name":"build-only","version":"1.0.0","purl":"pkg:npm/build-only@1.0.0"},
		{"type":"operating-system","name":"alpine","version":"3.22.2"}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	fetch, err := parseInventory([]byte(`{"bomFormat":"CycloneDX","components":[
		{"type":"library","name":"musl","version":"1.2.5-r10","purl":"pkg:apk/alpine/musl@1.2.5-r10?arch=x86_64&distro=alpine-3.22.1"},
		{"type":"library","name":"@prisma/client","version":"7.10.0","purl":"pkg:npm/%40prisma/client@7.10.0#subpath"},
		{"type":"library","name":"graceful-fs","version":"4.2.11","purl":"pkg:npm/graceful-fs@4.2.11"},
		{"type":"library","name":"stdlib","version":"go1.25.4","purl":"pkg:golang/stdlib@go1.25.4"},
		{"type":"operating-system","name":"alpine","version":"3.22.2"}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	ecosystems, sum := compare(build, fetch)
	if want := (counts{BuildPackages: 6, FetchPackages: 5, Shared: 4, Missing: 1, Extra: 1, VersionMismatched: 1}); sum != want {
		t.Fatalf("totals %+v, want %+v", sum, want)
	}
	npm := ecosystems["npm"]
	if want := (counts{BuildPackages: 4, FetchPackages: 2, Shared: 2, Extra: 1, VersionMismatched: 1}); npm.counts != want {
		t.Fatalf("npm %+v, want %+v", npm.counts, want)
	}
	if !reflect.DeepEqual(npm.ExtraPackages, []string{"build-only@1.0.0"}) ||
		!reflect.DeepEqual(npm.VersionMismatchedPackages, []mismatch{{"graceful-fs", []string{"4.2.11", "4.2.12"}, []string{"4.2.11"}}}) {
		t.Fatalf("npm details %+v", npm)
	}
	if !reflect.DeepEqual(ecosystems["golang"].MissingPackages, []string{"stdlib@go1.25.4"}) {
		t.Fatalf("golang %+v", ecosystems["golang"])
	}
	if ecosystems["apk"].Shared != 1 || ecosystems["no-purl"].Shared != 1 {
		t.Fatalf("qualifiers or PURL-less components changed identity: %+v %+v", ecosystems["apk"], ecosystems["no-purl"])
	}
}

func TestOverrideBasesPinsOnlyMatchingFromImages(t *testing.T) {
	original := "FROM --platform=linux/amd64 golang:alpine AS builder\nRUN echo alpine:latest\nFROM alpine:latest\n"
	pinned := map[string]string{"golang:alpine": "golang:alpine@sha256:1", "alpine:latest": "alpine:latest@sha256:2"}
	data, err := overrideBases([]byte(original), pinned)
	if err != nil {
		t.Fatal(err)
	}
	want := "FROM --platform=linux/amd64 golang:alpine@sha256:1 AS builder\nRUN echo alpine:latest\nFROM alpine:latest@sha256:2\n"
	if string(data) != want {
		t.Fatalf("got %q", data)
	}
	if _, err := overrideBases(data, map[string]string{"node:22": "node:22@sha256:3"}); err == nil {
		t.Fatal("an unused base override was accepted")
	}
}
