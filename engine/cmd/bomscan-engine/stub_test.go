package main

import (
	"debug/buildinfo"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Visorian/bomscan/engine/internal/kernel"
)

// file finds a file of the built image in the snapshots of the cache.
func (w *restrictedWorkers) file(t *testing.T, b isolatedBuild, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(w.cache, "snapshots", b.receipt.Build.SnapshotSHA256, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var state struct{ Layers []string }
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	for _, layer := range state.Layers {
		if _, err := os.Stat(filepath.Join(layer, name)); err == nil {
			return filepath.Join(layer, name)
		}
	}
	t.Fatalf("no %s in the image\n%s", name, b.logs)
	return ""
}

func TestGoStubsMatchCompiledPrograms(t *testing.T) {
	w := newRestrictedWorkers(t)
	w.timeout = 8 * time.Minute // Go and GCC are large downloads.
	base := "alpine:3.22"
	if override := os.Getenv("BOMSCAN_E2E_BASE"); override != "" {
		base = override
	}
	// cgo selects another module than a build without it, and net links libc.
	tools := "FROM " + base + ` AS tools
RUN --mount=type=cache,target=/etc/apk/cache apk add --update-cache go git
WORKDIR /src
RUN <<END
set -e
mkdir with without
printf 'module example.org/app\ngo 1.24\nrequire (\n example.org/with v1.0.0\n example.org/without v1.0.0\n)\nreplace example.org/with => ./with\nreplace example.org/without => ./without\n' > go.mod
for name in with without; do
  printf "module example.org/$name\ngo 1.24\n" > $name/go.mod
  printf "package lib\n" > $name/lib.go
done
printf 'package main\nimport ("net"; "os")\nfunc main() { _, _ = net.LookupHost("localhost"); name, _ := os.Executable(); println("ran", name) }\n' > main.go
printf '//go:build cgo\npackage main\nimport _ "example.org/with"\n' > with.go
printf '//go:build !cgo\npackage main\nimport _ "example.org/without"\n' > without.go
mkdir generator
printf 'package main\nimport _ "embed"\n//go:embed input\nvar input string\nfunc main() { print(input) }\n' > generator/main.go
echo before > generator/input
git init -q
git add .
GIT_AUTHOR_DATE=2026-01-01T00:00:00Z GIT_COMMITTER_DATE=2026-01-01T00:00:00Z git -c user.name=a -c user.email=a@example.org commit -qm first
go build net
END
`
	dockerfile := tools + `
FROM tools AS cgo
RUN go build -o /cgo .
FROM tools AS static
RUN CGO_ENABLED=0 go build -o /static .
FROM tools AS pie
RUN go build -buildmode=pie -trimpath -o /pie .
FROM tools AS chmod
RUN go build -o /chmod .
RUN chmod 700 /chmod
FROM tools AS read
RUN go build -o app . && ldd app | tee /ldd
FROM tools AS script
COPY <<"SCRIPT" list.sh
go build -o app .
strip app
cp app copy
ldd copy | tee /ldd-script
SCRIPT
RUN sh list.sh
FROM tools AS embed
RUN go build -o generate ./generator && echo after > generator/input && ./generate 2> /embed
FROM tools AS checkout
RUN go build -o app .
RUN rm -r .git && ./app 2> /checkout
FROM tools AS parallel
RUN go build -o app . && mv app /usr/bin/moved
RUN <<SCRIPT
for i in 1 2 3; do moved 2> /parallel$i & done
wait
cat /parallel1 /parallel2 /parallel3 > /parallel
SCRIPT
FROM tools AS arguments
RUN CGO_ENABLED=0 go build -o app .
RUN echo -d /usr/bin/readelf > args && readelf @args > /arguments
FROM scratch
COPY --from=cgo /cgo /
COPY --from=static /static /
COPY --from=pie /pie /
COPY --from=chmod /chmod /
COPY --from=read /ldd /
COPY --from=script /ldd-script /src/copy /
COPY --from=embed /embed /
COPY --from=checkout /checkout /
COPY --from=parallel /parallel /
COPY --from=arguments /arguments /
`
	stubs := w.build(t, nil, dockerfile)
	stubs.succeeded(t, kernel.MapHelpers, kernel.NetworkHost)
	compiled := w.build(t, nil, dockerfile, "--no-shims")
	compiled.succeeded(t, kernel.MapHelpers, kernel.NetworkHost)
	if !slices.Equal(stubs.purls, compiled.purls) || len(stubs.purls) == 0 {
		t.Errorf("packages differ:\nstubs    %v\ncompiled %v", stubs.purls, compiled.purls)
	}
	setting := func(info *debug.BuildInfo, key string) string {
		index := slices.IndexFunc(info.Settings, func(s debug.BuildSetting) bool { return s.Key == key })
		if index < 0 {
			return ""
		}
		return info.Settings[index].Value
	}
	for _, name := range []string{"cgo", "static", "pie", "chmod"} {
		stub, program := w.file(t, stubs, name), w.file(t, compiled, name)
		if info, err := os.Stat(stub); err != nil || info.Size() > 1<<16 {
			t.Errorf("%s was compiled: %v, %v", name, info, err)
		}
		got, err := buildinfo.ReadFile(stub)
		if err != nil {
			t.Fatal(err)
		}
		want, err := buildinfo.ReadFile(program)
		if err != nil {
			t.Fatal(err)
		}
		if got.GoVersion != want.GoVersion || got.Path != want.Path || got.Main != want.Main || !reflect.DeepEqual(got.Deps, want.Deps) {
			t.Errorf("%s: stub differs from the program:\n%s\nwant:\n%s", name, got, want)
		}
		if !strings.HasPrefix(want.Main.Version, "v0.0.0-") || len(want.Deps) != 1 {
			t.Errorf("%s: the fixture has main version %s and modules %v", name, want.Main.Version, want.Deps)
		}
		for _, key := range []string{"CGO_ENABLED", "-buildmode", "vcs.revision", "vcs.modified"} {
			if setting(got, key) != setting(want, key) {
				t.Errorf("%s: %s is %q, want %q", name, key, setting(got, key), setting(want, key))
			}
		}
	}
	for name, want := range map[string]string{
		"ldd": "libc.musl-", "ldd-script": "libc.musl-", "copy": "\x7fELF", "embed": "before\n", "checkout": "ran /src/app\n",
		"parallel": strings.Repeat("ran /usr/bin/moved\n", 3), "arguments": "NEEDED",
	} {
		got, err := os.ReadFile(w.file(t, stubs, name))
		if err != nil {
			t.Fatal(err)
		}
		program, err := os.ReadFile(w.file(t, compiled, name))
		if err != nil {
			t.Fatal(err)
		}
		// ldd prints random addresses.
		if !strings.HasPrefix(name, "ldd") && string(got) != string(program) || !strings.Contains(string(got), want) {
			t.Errorf("%s: %.200q, want %.200q", name, got, program)
		}
	}
}
