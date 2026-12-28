//go:build linux

package bundle

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	groupedLicenses = "# Licenses of Bundled Dependencies\n\n# Bundled Dependencies\n\n"
	mapOf           = `{"version":3,"sourcesContent":["let kept = 1"],"sources":["`
)

func compress(t *testing.T, text string) string {
	t.Helper()
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	if _, err := w.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func evidenceIn(t *testing.T, document []byte) map[string][]evidence {
	t.Helper()
	found := make(map[string][]evidence)
	if document == nil {
		return found
	}
	var doc struct {
		Components []component `json:"components"`
	}
	if err := json.Unmarshal(document, &doc); err != nil {
		t.Fatal(err)
	}
	for _, c := range doc.Components {
		id := strings.TrimPrefix(c.PURL, "pkg:npm/")
		found[id] = nil
		for _, p := range c.Properties {
			if p.Name == "bomscan:bundled-js" {
				var e evidence
				if err := json.Unmarshal([]byte(p.Value), &e); err != nil {
					t.Fatal(err)
				}
				found[id] = append(found[id], e)
			}
		}
	}
	return found
}

// scanFiles returns the layer scanner's document after a round trip through
// the layer cache's encoding.
func scanFiles(t *testing.T, files map[string]string, build Build) []byte {
	t.Helper()
	var s Scanner
	artifacts := make(map[string]*Artifact)
	for name, text := range files {
		if a := scanEntry(t, &s, name, text); a != nil {
			artifacts[name] = a
		}
	}
	encoded, err := json.Marshal(artifacts)
	if err != nil {
		t.Fatal(err)
	}
	artifacts = nil
	if err := json.Unmarshal(encoded, &artifacts); err != nil {
		t.Fatal(err)
	}
	doc, err := DocumentForBuild(artifacts, build)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestShippedCodeWithExactVersions(t *testing.T) {
	const lib = "export const a = 1;\n"
	npmLock := func(entries string) string {
		return `{"lockfileVersion":3,"packages":{"":{"name":"app"},` + entries + `}}`
	}
	plainMap := mapOf + `../node_modules/lib/index.js"]}`
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"pnpm store", map[string]string{"dist/a.js.map": mapOf + `../node_modules/.pnpm/@s+lib@1.2.3-rc.1_react@19.0.0/node_modules/@s/lib/index.js"]}`}, []string{"%40s/lib@1.2.3-rc.1"}},
		{"script with invalid UTF-8", map[string]string{"a.js": "let a='\xff'", "a.js.map": `{"version":3,"mappings":"AAAA,ACAA","sourcesContent":["let kept",null],"sources":["../node_modules/.pnpm/lib@1.2.3/node_modules/lib/a.js","../node_modules/.pnpm/mapped@1.2.3/node_modules/mapped/a.js"]}`}, []string{"lib@1.2.3"}},
		{"path inside Bun's store", map[string]string{"node_modules/.cache/a.js.map": mapOf + `../.bun/@s+lib@1.2.3+0123456789abcdef/node_modules/@s/lib/index.js"]}`}, []string{"%40s/lib@1.2.3"}},
		{"webpack path", map[string]string{"a.js.map": mapOf + `webpack://app/./node_modules/.pnpm/lib@1.2.3/node_modules/lib/index.js?1a2b"]}`}, []string{"lib@1.2.3"}},
		{"webpack loader", map[string]string{"a.js.map": mapOf + `webpack://app/./src/App.vue?./node_modules/.pnpm/vue-loader@17.0.0/node_modules/vue-loader/index.js"]}`}, nil},
		{"Yarn archive", map[string]string{"a.js.map": mapOf + `../.yarn/cache/@s-lib-npm-1.2.3-0123456789-abcdef0123.zip/node_modules/@s/lib/index.js"]}`}, []string{"%40s/lib@1.2.3"}},
		{"nested package has no store version", map[string]string{"a.js.map": mapOf + `../node_modules/.pnpm/lib@1.2.3/node_modules/lib/node_modules/inner/index.js"]}`}, nil},
		{"unknown store version", map[string]string{
			"a.js.map":          mapOf + `../node_modules/.pnpm/lib@file+lib/node_modules/lib/index.js"]}`,
			"package-lock.json": npmLock(`"node_modules/lib":{"version":"1.2.3"}`),
		}, nil},
		{"optimizer cache", map[string]string{"a.js.map": mapOf + `../node_modules/.vite/deps/lib.js"]}`}, nil},

		{"no version", map[string]string{"dist/a.js.map": plainMap}, nil},
		{"npm lock", map[string]string{"dist/a.js.map": plainMap, "package-lock.json": npmLock(`"node_modules/lib":{"version":"1.2.3"},"node_modules/unused":{"version":"1.0.0"}`)}, []string{"lib@1.2.3"}},
		{"npm lock with two versions", map[string]string{"dist/a.js.map": plainMap, "package-lock.json": npmLock(`"node_modules/lib":{"version":"1.2.3"},"node_modules/b/node_modules/lib":{"version":"2.0.0"}`)}, nil},
		{"npm alias", map[string]string{"dist/a.js.map": plainMap, "package-lock.json": npmLock(`"node_modules/lib":{"name":"fork","version":"4.0.0"}`)}, []string{"fork@4.0.0"}},
		{"npm lock v1", map[string]string{"dist/a.js.map": plainMap, "package-lock.json": `{"lockfileVersion":1,"dependencies":{"b":{"version":"1.0.0","dependencies":{"lib":{"version":"1.2.3"}}}}}`}, []string{"lib@1.2.3"}},
		{"pnpm lock", map[string]string{"dist/a.js.map": plainMap, "pnpm-lock.yaml": "packages:\n\n  other@1.0.0:\n    dev: true\n\n# comment\n  # comment\n\n  lib@1.2.3:\n    engines: {node: '>=20'}\n\nsnapshots:\n\n  lib@1.2.3(peer@2.0.0): {}\n"}, []string{"lib@1.2.3"}},
		{"pnpm lock v5", map[string]string{"dist/a.js.map": plainMap, "pnpm-lock.yaml": "packages:\n\n  /lib/1.2.3_@s+peer@2.0.0:\n    dev: false\n"}, []string{"lib@1.2.3"}},
		{"pnpm alias", map[string]string{"dist/a.js.map": plainMap, "pnpm-lock.yaml": "importers:\n\n  .:\n    dependencies:\n      lib:\n        specifier: npm:fork@^4\n        version: fork@4.0.0(peer@1.0.0)\n\npackages:\n\n  fork@4.0.0:\n    dev: false\n\n  lib@1.2.3:\n    dev: false\n"}, nil},
		{"Yarn classic lock", map[string]string{"dist/a.js.map": plainMap, "yarn.lock": "# yarn lockfile v1\n\nlib@^1.0.0, lib@^1.2.0:\n  version \"1.2.3\"\n  dependencies:\n    other \"^9.0.0\"\n"}, []string{"lib@1.2.3"}},
		{"Yarn Berry lock", map[string]string{"dist/a.js.map": plainMap, "yarn.lock": "__metadata:\n  version: 8\n\n\"lib@npm:^1.0.0, lib@npm:^1.2.0\":\n  version: 1.2.3\n"}, []string{"lib@1.2.3"}},
		{"Yarn workspace", map[string]string{"dist/a.js.map": plainMap, "yarn.lock": "\"lib@npm:^1.0.0\":\n  version: 1.2.3\n\n\"lib@workspace:lib\":\n  version: 0.0.0-use.local\n"}, nil},
		{"Bun lock", map[string]string{"dist/a.js.map": plainMap, "bun.lock": "{\n  \"packages\": {\n    \"b/lib\": [\"lib@1.2.3\", \"\", {}, \"sha512-x\"],\n  },\n}\n"}, []string{"lib@1.2.3"}},
		{"another application's lock", map[string]string{"a/dist/a.js.map": plainMap, "b/package-lock.json": npmLock(`"node_modules/lib":{"version":"1.2.3"}`)}, nil},
		{"lockfile in a dot directory", map[string]string{"app/dist/a.js.map": plainMap, "app/.storybook/package-lock.json": npmLock(`"node_modules/lib":{"version":"1.0.0"}`)}, nil},
		{"npm remote tarball", map[string]string{"dist/a.js.map": plainMap, "package-lock.json": `{"lockfileVersion":3,"packages":{"":{"dependencies":{"lib":"https://codeload.github.com/me/lib/tar.gz/abc"}},"node_modules/lib":{"version":"1.2.3","resolved":"https://codeload.github.com/me/lib/tar.gz/abc"}}}`}, nil},
		{"Yarn classic alias without range", map[string]string{"dist/a.js.map": plainMap, "yarn.lock": "\"lib@npm:@scope/fork\":\n  version \"1.2.3\"\n"}, nil},
		{"pnpm v6 Git and registry", map[string]string{"dist/a.js.map": mapOf + `../node_modules/.pnpm/github.com+me+lib@abcdef/node_modules/lib/index.js"]}`, "pnpm-lock.yaml": "packages:\n  github.com/me/lib/abcdef:\n    name: lib\n    version: 2.0.0\n  /lib@1.2.3:\n    dev: false\n"}, nil},
		{"npm Git dependency", map[string]string{"dist/a.js.map": plainMap, "package-lock.json": npmLock(`"node_modules/lib":{"version":"1.2.3","resolved":"git+ssh://git@github.com/me/lib.git#abc"}`)}, nil},
		{"npm file dependency", map[string]string{"dist/a.js.map": plainMap, "package-lock.json": npmLock(`"node_modules/lib":{"version":"1.2.3","resolved":"file:lib.tgz"}`)}, nil},
		{"npm registry dependency", map[string]string{"dist/a.js.map": plainMap, "package-lock.json": npmLock(`"node_modules/lib":{"version":"1.2.3","resolved":"https://registry.npmjs.org/lib/-/lib-1.2.3.tgz"}`)}, []string{"lib@1.2.3"}},
		{"Yarn patch of a Git dependency", map[string]string{"dist/a.js.map": plainMap, "yarn.lock": "\"lib@patch:lib@https%3A//example.com/me/lib.git%23commit=abc#./fix.patch\":\n  version: 1.2.3\n"}, nil},
		{"Yarn GitHub shorthand", map[string]string{"dist/a.js.map": plainMap, "yarn.lock": "\"lib@me/lib\":\n  version \"1.2.3\"\n"}, nil},
		{"pnpm v5 root alias", map[string]string{"dist/a.js.map": plainMap, "pnpm-lock.yaml": "specifiers:\n  lib: npm:fork@^4\n\ndependencies:\n  lib: /fork/4.0.0\n\npackages:\n\n  /fork/4.0.0:\n    dev: false\n\n  /lib/1.2.3:\n    dev: false\n"}, nil},
		{"pnpm v6 root alias", map[string]string{"dist/a.js.map": plainMap, "pnpm-lock.yaml": "dependencies:\n  lib:\n    specifier: npm:fork@^4\n    version: /fork@4.0.0\n\npackages:\n\n  /fork@4.0.0:\n    dev: false\n"}, []string{"fork@4.0.0"}},
		{"pnpm v5 peers", map[string]string{"dist/a.js.map": plainMap, "pnpm-lock.yaml": "dependencies:\n  lib: 1.2.3_react@18.2.0\n\npackages:\n\n  /lib/1.2.3_react@18.2.0:\n    dev: false\n\n  /b/1.0.0:\n    dependencies:\n      lib: 1.2.3_react@18.2.0\n"}, []string{"lib@1.2.3"}},
		{"application lock for a dependency's bundle", map[string]string{"node_modules/dep/dist/a.js.map": plainMap, "package-lock.json": npmLock(`"node_modules/lib":{"version":"1.2.3"}`)}, nil},

		{"Vite Markdown", map[string]string{"assets/a.js.map": plainMap, ".vite/license.md": "# Licenses\n\n## lib - 1.2.3 (MIT)\n"}, []string{"lib@1.2.3"}},
		{"Vite JSON", map[string]string{"assets/a.js.map": plainMap, "licenses.json": `[{"name":"lib","version":"1.2.3","identifier":"MIT"}]`}, []string{"lib@1.2.3"}},
		{"Vite without a version", map[string]string{"assets/a.js.map": plainMap, "licenses.json": `[{"name":"lib","version":"0.0.0"}]`}, nil},
		{"rollup-plugin-license", map[string]string{"assets/a.js.map": plainMap, "third-party.txt": "Name: lib\nVersion: 1.2.3\nLicense: MIT\n"}, []string{"lib@1.2.3"}},
		{"report selects a locked version", map[string]string{
			"dist/a.js.map": plainMap, "dist/licenses.json": `[{"name":"lib","version":"1.2.3"}]`,
			"package-lock.json": npmLock(`"node_modules/lib":{"version":"1.2.3"},"node_modules/b/node_modules/lib":{"version":"2.0.0"}`),
		}, []string{"lib@1.2.3"}},
		{"report contradicts the lock", map[string]string{
			"dist/a.js.map": plainMap, "dist/licenses.json": `[{"name":"lib","version":"1.2.3"}]`,
			"package-lock.json": npmLock(`"node_modules/lib":{"version":"2.0.0"}`),
		}, nil},
		{"report lists two versions", map[string]string{"dist/a.js.map": plainMap, "dist/licenses.json": `[{"name":"lib","version":"1.2.3"},{"name":"lib","version":"1.0.0"}]`}, nil},
		{"report and lock alone", map[string]string{"dist/a.js": lib, "dist/licenses.json": `[{"name":"lib","version":"1.2.3"}]`, "package-lock.json": npmLock(`"node_modules/lib":{"version":"1.2.3"}`)}, nil},

		{"esbuild comment", map[string]string{"dist/a.js": "// node_modules/lib/index.js\nvar a = 1;\n", "package-lock.json": npmLock(`"node_modules/lib":{"version":"1.2.3"}`)}, []string{"lib@1.2.3"}},
		{"Rolldown region", map[string]string{"a.mjs": "//#region node_modules/.pnpm/lib@1.2.3/node_modules/lib/index.mjs\nconst a = 1;\n//#endregion\n"}, []string{"lib@1.2.3"}},
		{"empty Rolldown region", map[string]string{"a.mjs": "//#region node_modules/.pnpm/lib@1.2.3/node_modules/lib/index.mjs\n//#endregion\nconst own = 1;\n"}, nil},
		{"comment about a package", map[string]string{"a.mjs": "// node_modules/.pnpm/lib@1.2.3/node_modules/lib/index.mjs is patched\nconst own = 1;\n"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			layered := scanFiles(t, tc.files, Build{})
			root := t.TempDir()
			for name, text := range tc.files {
				file := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			direct, err := CollectDocument(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(direct, layered) {
				t.Fatalf("filesystem and layer evidence differ\n%s\n%s", direct, layered)
			}
			found := evidenceIn(t, layered)
			if len(found) != len(tc.want) {
				t.Fatalf("got %v, want %v", found, tc.want)
			}
			for _, id := range tc.want {
				if found[id] == nil {
					t.Errorf("got %v, want %s", found, id)
				}
			}
		})
	}
}

func TestMetafileDescribesShippedBytes(t *testing.T) {
	const script = "let kept=1;\n"
	metafile := func(output string) string {
		return `{"inputs": {}, "outputs": {"` + output + `": {"bytes": 12, "inputs": {
			"node_modules/.pnpm/kept@1.0.0/node_modules/kept/a.js": {"bytesInOutput": 11},
			"node_modules/.pnpm/dropped@1.0.0/node_modules/dropped/a.js": {"bytesInOutput": 0}}}}}`
	}
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"in the output directory", map[string]string{"app/dist/a.js": script, "app/dist/meta.json": metafile("dist/a.js")}, "/app/dist/a.js"},
		{"moved output", map[string]string{"srv/x/a.js": script, "srv/meta.json": metafile("../out/x/a.js")}, "/srv/x/a.js"},
		{"changed script", map[string]string{"dist/a.js": script + ";", "meta.json": metafile("dist/a.js")}, ""},
		{"missing script", map[string]string{"meta.json": metafile("dist/a.js")}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			found := evidenceIn(t, scanFiles(t, tc.files, Build{}))
			if tc.want == "" {
				if len(found) != 0 {
					t.Fatalf("unexpected evidence %v", found)
				}
				return
			}
			if len(found) != 1 || len(found["kept@1.0.0"]) != 1 || found["kept@1.0.0"][0].GeneratedPath != tc.want {
				t.Fatalf("got %v, want kept@1.0.0 in %s", found, tc.want)
			}
		})
	}
}

func TestReportedVendorChunks(t *testing.T) {
	const code = "const a=1;export{a};"
	files := map[string]string{
		"dist/THIRD-PARTY-LICENSES.md.gz": compress(t, groupedLicenses+
			"## @s/scoped, joined, lib, local, reexport, several, typed, uninstalled\n\nLicense: MIT\n\n> ## quoted\n\n"+
			"## @a/same, @b/same, second\n"),
		"dist/_libs/lib.mjs":           code,
		"dist/_libs/joined+second.mjs": code,
		"dist/_libs/scoped.mjs":        code,
		"dist/_libs/same.mjs":          code,
		"dist/_libs/several.mjs":       code,
		"dist/_libs/unreported.mjs":    code,
		"dist/_libs/uninstalled.mjs":   code,
		"dist/_libs/lib+own.mjs":       code,
		"dist/_libs/local.ts.mjs":      code,
		"dist/_libs/typed.d.mts":       code,
		"dist/_libs/reexport.mjs":      `import"./a.mjs";export{a as b}from"./lib.mjs";`,
		"dist/quoted.mjs":              code,
		"dist/vendor/scoped.mjs":       code,
		"node_modules/x/_libs/lib.mjs": code,
	}
	installed := map[string][]string{"several": {"1.0.0", "2.0.0"}, "unused": {"1.0.0"}}
	for _, name := range []string{"@s/scoped", "@a/same", "@b/same", "joined", "second", "lib", "local", "reexport", "typed", "unreported", "own", "quoted"} {
		installed[name] = []string{"1.2.3"}
	}
	if doc := scanFiles(t, files, Build{}); doc != nil {
		t.Fatalf("resolved versions without a source: %s", doc)
	}
	found := evidenceIn(t, scanFiles(t, files, Build{Versions: installed}))
	want := map[string]string{
		"%40s/scoped@1.2.3": "/dist/_libs/scoped.mjs",
		"joined@1.2.3":      "/dist/_libs/joined+second.mjs",
		"second@1.2.3":      "/dist/_libs/joined+second.mjs",
		"lib@1.2.3":         "/dist/_libs/lib.mjs",
	}
	if len(found) != len(want) {
		t.Fatalf("got %v, want %v", found, want)
	}
	for id, chunk := range want {
		expected := evidence{Path: chunk, Kind: "reported-vendor-chunk", Source: "/dist/THIRD-PARTY-LICENSES.md.gz", Supporting: true, VersionSource: "installed packages"}
		if !slices.Equal(found[id], []evidence{expected}) {
			t.Errorf("%s has %v, want %v", id, found[id], expected)
		}
	}
	delete(files, "dist/THIRD-PARTY-LICENSES.md.gz")
	if doc := scanFiles(t, files, Build{Versions: installed}); doc != nil {
		t.Fatalf("chunk names alone became evidence: %s", doc)
	}
}

func TestMalformedMetadataIsIgnored(t *testing.T) {
	files := map[string]string{
		"a.js.map":          mapOf + `node_modules/lib/index.js"]}`,
		"package-lock.json": `{"packages":`, "bun.lock": "\x00", "yarn.lock": ":\n  version", "pnpm-lock.yaml": "packages:\n  :\n    @: @\n  /:\n",
		"meta.json": `{"inputs":{`, "licenses.json": `{}`, "license.md.gz": "not gzip", "third-party.txt": "Version: 1.2.3\n",
	}
	if doc := scanFiles(t, files, Build{Versions: map[string][]string{"lib": {"latest"}, "": {"1.0.0"}}}); doc != nil {
		t.Fatalf("unexpected evidence %s", doc)
	}
	var s Scanner
	reader := strings.NewReader("{}")
	if a, err := s.Scan(t.Context(), "package-lock.json", maxMetadataBytes+1, reader); a != nil || err != nil || reader.Len() != 2 {
		t.Fatalf("oversized lockfile: %v, %v", a, err)
	}
	// A small file can decompress to more than the limit.
	if facts := parseLicenseReport("license.md.gz", []byte(compress(t, "## lib - 1.2.3 (MIT)\n"+strings.Repeat("\n", maxMetadataBytes)))); facts != nil {
		t.Fatalf("read past the limit: %v", facts)
	}
}

func TestTruncatedStoreVersion(t *testing.T) {
	for _, hash := range []string{strings.Repeat("ab", 16), strings.Repeat("ab", 13)} {
		name := strings.Repeat("n", 60-len("@1.2.3_")-len(hash))
		pkg, ok := packageOf("node_modules/.pnpm/" + name + "@1.2.3_" + hash + "/node_modules/" + name + "/index.js")
		if !ok || pkg != (identity{name: name}) {
			t.Errorf("accepted a version that pnpm may have cut: %v", pkg)
		}
	}
}

func TestCopiedScriptsKeepOnlyTheirOwnVersions(t *testing.T) {
	const lock = `{"packages":{"node_modules/lib":{"version":"1.2.3"}}}`
	files := map[string]string{
		"package-lock.json":           lock,
		"dist/a.js":                   "// node_modules/lib/a.js\nlet a=1\n",
		"dist/a.js.map":               mapOf + `../node_modules/lib/a.js"]}`,
		"dist/meta.json":              `{"inputs":{},"outputs":{"dist/a.js":{"bytes":33,"inputs":{"node_modules/lib/a.js":{"bytesInOutput":8}}}}}`,
		"dist/exact.js.map":           mapOf + `../node_modules/.pnpm/exact@2.0.0/node_modules/exact/a.js"]}`,
		"dist/_libs/lib.mjs":          "let a=1",
		"dist/licenses.md":            groupedLicenses + "## lib\n",
		"dist/reported/a.js.map":      mapOf + `../node_modules/lib/a.js"]}`,
		"dist/reported/licenses.json": `[{"name":"lib","version":"1.2.3"}]`,
	}
	versions := map[string][]string{"lib": {"1.2.3"}}
	kinds := func(build Build) []string {
		t.Helper()
		var got []string
		for id, items := range evidenceIn(t, scanFiles(t, files, build)) {
			for _, item := range items {
				entry := id + " " + item.Path + " " + item.Kind
				if item.Supporting {
					entry += " supporting"
				}
				got = append(got, entry)
			}
		}
		slices.Sort(got)
		return got
	}
	const exact, reported = "exact@2.0.0 /dist/exact.js.map source-map-content", "lib@1.2.3 /dist/reported/a.js.map source-map-content"
	chunk := "lib@1.2.3 /dist/_libs/lib.mjs reported-vendor-chunk supporting"
	all := []string{exact, chunk,
		"lib@1.2.3 /dist/a.js module-boundary supporting",
		"lib@1.2.3 /dist/a.js.map source-map-content supporting",
		"lib@1.2.3 /dist/meta.json bundler-metafile supporting",
		reported,
	}
	slices.Sort(all)
	if got := kinds(Build{Versions: versions}); !slices.Equal(got, all) {
		t.Errorf("without copies: got %q, want %q", got, all)
	}
	// Either file of a pair protects both, whether the version would come from
	// the installation or the lockfile.
	for _, copied := range []string{"dist/a.js", "./dist/a.js.map"} {
		for _, build := range []Build{{Copied: []string{copied, "dist/exact.js.map"}}, {Copied: []string{copied, "dist/exact.js.map"}, Versions: versions}} {
			if got, want := kinds(build), []string{exact, chunk, reported}; !slices.Equal(got, want) {
				t.Errorf("%v: got %q, want %q", build, got, want)
			}
		}
	}
	if got, want := kinds(Build{Copied: []string{"dist/a.js", "dist/_libs/lib.mjs", "dist/reported/a.js"}}), []string{exact}; !slices.Equal(got, want) {
		t.Errorf("all copied: got %q, want %q", got, want)
	}
}
