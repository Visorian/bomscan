package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// In the images of rebuildFixture, the test binary has these names.
var fixtureTools = []string{"sh", "go", "cargo", "ldd", "scanelf", "make"}

// runFixtureTool is a shell for lists such as `a > file && b || true`, or a compiler that
// takes its answers and the program from files. So the images need no download, and what
// the compiler writes is always the same.
func runFixtureTool(tool string, args []string) error {
	copyFile := func(from, to string) error {
		data, err := os.ReadFile(from)
		if err != nil {
			return err
		}
		return errors.Join(os.MkdirAll(filepath.Dir(to), 0o755), os.RemoveAll(to), os.WriteFile(to, data, 0o755))
	}
	compile := func(output string) error {
		fmt.Fprintln(os.Stderr, "compiled", os.Getenv("NAME"))
		if _, err := os.Stat("slow"); err == nil {
			time.Sleep(time.Minute)
		}
		return copyFile("/answers/program", output)
	}
	answer := func(name string) error {
		data, err := os.ReadFile(filepath.Join("/answers", name))
		fmt.Printf("%s\n", data)
		return err
	}
	switch tool {
	case "go":
		if args[0] != "build" {
			return answer("go-" + args[0])
		}
		return compile(args[slices.Index(args, "-o")+1])
	case "cargo":
		if slices.Contains(args, "config") {
			return fmt.Errorf("error: config value `%s` is not set", args[len(args)-1])
		}
		if slices.Contains(args, "metadata") {
			return answer("cargo-metadata")
		}
		if slices.Contains(args, "locate-project") {
			return errors.New("error: could not find `Cargo.toml`")
		}
		wrapper := os.Getenv("RUSTC_WRAPPER")
		if wrapper == "" {
			if _, err := os.Stat("needs-optimization"); err == nil && os.Getenv("CARGO_PROFILE_RELEASE_OPT_LEVEL") == "0" {
				return errors.New("this program needs optimization")
			}
			return compile("target/release/app")
		}
		if err := os.MkdirAll("target/release/deps", 0o755); err != nil {
			return err
		}
		rustc := func(name, outDir string, env ...string) error {
			cmd := exec.Command(wrapper, "rustc", "--crate-name", name, "--crate-type", "bin", "--emit=link", "--out-dir", outDir, "main.rs")
			cmd.Env = append(append(os.Environ(), "CARGO_PKG_NAME=app", "CARGO_PKG_VERSION=1.0.0", "CARGO_MANIFEST_DIR=/src"), env...)
			cmd.Stderr = os.Stderr
			return cmd.Run()
		}
		err := rustc("app", "target/release/deps", "CARGO_BIN_NAME=app")
		if _, statErr := os.Stat("build.rs"); err == nil && statErr == nil {
			outDir := "/src/target/release/build/app-1"
			err = errors.Join(os.MkdirAll(outDir, 0o755), rustc("build_script_build", outDir))
		}
		if err != nil {
			return err
		}
		return copyFile("target/release/deps/app", "target/release/app")
	case "make":
		script, err := os.ReadFile("Makefile")
		return errors.Join(err, runFixtureTool("sh", []string{"-c", string(script)}))
	case "ldd":
		// The size stands for the list of libraries.
		info, err := os.Stat(args[0])
		if err == nil {
			fmt.Println(info.Size())
		}
		return err
	case "scanelf":
		// Only for -p, which lists the programs in PATH.
		info, err := os.Stat("/usr/bin/app")
		if err == nil {
			fmt.Println(info.Size())
		}
		return err
	}

	run := func(words []string) error {
		var output *os.File
		if i := slices.Index(words, ">"); i >= 0 {
			var err error
			if output, err = os.Create(words[i+1]); err != nil {
				return err
			}
			defer output.Close()
			words = words[:i]
		}
		switch words[0] {
		case "sleep":
			time.Sleep(time.Second)
			return nil
		case "echo":
			fmt.Fprintln(os.Stderr, "echo", words[1])
			return nil
		case "cp":
			if words[1] == "-R" {
				return os.CopyFS(words[3], os.DirFS(words[2]))
			}
			return copyFile(words[1], words[2])
		case "chmod":
			return os.Chmod(words[2], 0o755)
		case "stubs":
			stubs, err := filepath.Glob("/.bomscan-shim-state/stub*")
			fmt.Fprintln(os.Stderr, "stubs", len(stubs))
			return err
		case "ln":
			return os.Symlink(words[1], words[2])
		case "bounded":
			var root, state unix.Stat_t
			entries, err := os.ReadDir("/proc")
			err = errors.Join(err, unix.Stat("/", &root), unix.Stat("/.bomscan-shim-state", &state))
			if errors.Is(err, os.ErrNotExist) {
				return nil // This RUN sees no stubs.
			}
			if err == nil && (root.Dev != state.Dev || len(entries) > 0) {
				err = errors.New("the RUN has more than files of the cache")
			}
			return err
		}
		command := exec.Command(words[0], words[1:]...)
		command.Stdout, command.Stderr = os.Stderr, os.Stderr
		if output != nil {
			command.Stdout = output
		}
		return command.Run()
	}
	for list := range strings.SplitSeq(args[1], "&&") {
		command, ignore := strings.CutSuffix(strings.TrimSpace(list), "|| true")
		words := strings.Fields(command)
		var err error
		switch words[0] {
		case "until":
			for run(words[1:]) != nil {
				time.Sleep(time.Millisecond)
			}
		case "missing":
			if _, statErr := os.Stat(words[1]); statErr != nil {
				err = run(words[2:])
			}
		case "newer":
			input, inputErr := os.Stat(words[1])
			if output, statErr := os.Stat(words[2]); statErr != nil || inputErr == nil && input.ModTime().After(output.ModTime()) {
				err = run(words[3:])
			}
		default:
			err = run(words)
		}
		if err != nil && !ignore {
			return fmt.Errorf("%s: %w", words[0], err)
		}
	}
	return nil
}

type rebuildFixture struct {
	*restrictedWorkers
	files map[string][]byte
}

func newRebuildFixture(t *testing.T) *rebuildFixture {
	t.Helper()
	f := &rebuildFixture{restrictedWorkers: newRestrictedWorkers(t), files: make(map[string][]byte)}
	project := t.TempDir()
	for name, data := range map[string]string{
		"go.mod":     "module example.org/app\ngo 1.24\nrequire example.org/dep v1.2.3\nreplace example.org/dep => ./dep\n",
		"dep/go.mod": "module example.org/dep\ngo 1.24\n",
		"dep/dep.go": "package dep\n",
		// The program fails if it is told to, and prints or writes the rest.
		"main.go": `package main
import ("os"; _ "example.org/dep")
func main() {
	if os.Args[1] == "fail" { println("boom"); os.Exit(7) }
	if os.Args[1] == "-" { println("ran"); os.Stdout.WriteString("ran\n"); return }
	if err := os.WriteFile(os.Args[1], []byte("ran\n"), 0o644); err != nil { panic(err) }
}
`,
	} {
		if err := errors.Join(os.MkdirAll(filepath.Dir(filepath.Join(project, name)), 0o755), os.WriteFile(filepath.Join(project, name), []byte(data), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	host := func(args ...string) []byte {
		command := exec.CommandContext(t.Context(), "go", args...)
		command.Dir = project
		command.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=", "GOWORK=off")
		data, err := command.Output()
		if err != nil {
			t.Fatalf("go %v: %v", args, err)
		}
		return data
	}
	host("build", "-trimpath", "-buildvcs=false", "-o", "program", ".")
	program, err := os.ReadFile(filepath.Join(project, "program"))
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	shell, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	f.files["shell/bin/sh"] = shell
	f.files["tools/answers/program"] = program
	f.files["tools/answers/go-env"] = host("env", "-json", "GOVERSION", "GOOS", "GOARCH", "CGO_ENABLED", "GOFLAGS", "GOEXPERIMENT")
	f.files["tools/answers/go-list"] = host("list", "-deps", "-json=ImportPath,Name,Module,Error,EmbedFiles", ".")
	f.files["tools/answers/cargo-metadata"] = []byte(`{"packages":[],"target_directory":"/src/target"}`)
	return f
}

const (
	fixtureStages = `FROM scratch AS shell
COPY shell /
FROM shell AS tools
COPY tools /
ENV CGO_ENABLED=0
WORKDIR /src
COPY source /src/
`
	restarted = "so the build starts again with the compiler"
)

// context writes a build context with these stages after fixtureStages.
func (f *rebuildFixture) context(t *testing.T, dockerfile string, source map[string]string) string {
	t.Helper()
	dir, err := os.MkdirTemp(f.workspace, "context-")
	if err != nil {
		t.Fatal(err)
	}
	files := maps.Clone(f.files)
	files["Dockerfile"] = []byte(fixtureStages + dockerfile)
	files["source/main"] = []byte(dockerfile) // So no two tests share a snapshot.
	for name, data := range source {
		files["source/"+name] = []byte(data)
	}
	for name, data := range files {
		if err := errors.Join(os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755), os.WriteFile(filepath.Join(dir, name), data, 0o755)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "tools/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tool := range fixtureTools[1:] {
		if err := os.Symlink("sh", filepath.Join(dir, "tools/bin", tool)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// buildContext is like the embedded one, but for more than one build of a context.
func (f *rebuildFixture) buildContext(t *testing.T, worker []string, dir string, options ...string) isolatedBuild {
	t.Helper()
	if err := os.RemoveAll(filepath.Join(dir, "out")); err != nil {
		t.Fatal(err)
	}
	return f.restrictedWorkers.buildContext(t, worker, dir, options...)
}

// matches builds with and without stubs, and compares the results and their file /ran.
func (f *rebuildFixture) matches(t *testing.T, worker []string, dockerfile, ran string, restarts int, options ...string) (stubs, compiled isolatedBuild) {
	t.Helper()
	// The compiled build has cache mounts of its own, so it leaves no results there.
	compiled = f.buildContext(t, worker, f.context(t, strings.ReplaceAll(dockerfile, ",id=", ",id=compiled-"), nil), append(slices.Clone(options), "--no-shims")...)
	stubs = f.buildContext(t, worker, f.context(t, dockerfile, nil), options...)
	for _, b := range []isolatedBuild{compiled, stubs} {
		if b.err != nil {
			t.Fatalf("build: %v\n%s", b.err, b.logs)
		}
	}
	if stubs.receipt.FilesystemDigest != compiled.receipt.FilesystemDigest || !slices.Equal(stubs.purls, compiled.purls) || len(stubs.purls) == 0 {
		t.Errorf("%s %v, but %s %v with --no-shims\n%s", stubs.receipt.FilesystemDigest, stubs.purls, compiled.receipt.FilesystemDigest, compiled.purls, stubs.logs)
	}
	if data, err := os.ReadFile(f.file(t, stubs, "ran")); err != nil || ran != "" && string(data) != ran {
		t.Errorf("/ran is %q, %v", data, err)
	}
	if got := strings.Count(stubs.logs, restarted); got != restarts {
		t.Errorf("%d restarts, want %d\n%s", got, restarts, stubs.logs)
	}
	return stubs, compiled
}

// batch builds targets of one context at the same time, each to a directory with its name.
func (f *rebuildFixture) batch(t *testing.T, dir string, targets ...string) (logs string, err error) {
	t.Helper()
	manifest := batchManifest{SchemaVersion: batchManifestSchema}
	for _, target := range targets {
		manifest.Targets = append(manifest.Targets, batchTarget{ID: target, Context: dir, Target: target, Output: filepath.Join(dir, target)})
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "batch.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, logs, err = f.run(t, nil, "build-batch", "--syft=", "--cache", f.cache, "--manifest", path)
	return logs, err
}

func (f *rebuildFixture) decisions(t *testing.T) int {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(f.cache, "compilers", "*"))
	if err != nil {
		t.Fatal(err)
	}
	return len(files)
}

const shipped = "FROM scratch\nCOPY --from=use /ran /ran\nCOPY --from=build "

func TestRebuildWithCompilers(t *testing.T) {
	f := newRebuildFixture(t)
	producers := map[string]struct{ run, output string }{
		"go":    {"go build -o /out/app .", "/out/app"},
		"cargo": {"cargo build --release", "/src/target/release/app"},
	}

	t.Run("places", func(t *testing.T) {
		for tool, p := range producers {
			for place, use := range map[string]string{
				"same RUN":     "FROM tools AS build\nRUN " + p.run + " && %s\nFROM build AS use\n",
				"later RUN":    "FROM tools AS build\nRUN " + p.run + "\nRUN %s\nFROM build AS use\n",
				"child stage":  "FROM tools AS build\nRUN " + p.run + "\nFROM build AS use\nRUN %s\n",
				"copied":       "FROM tools AS build\nRUN " + p.run + "\nFROM shell AS use\nCOPY --from=build " + p.output + " /app\nRUN %s\n",
				"mounted":      "FROM tools AS build\nRUN " + p.run + "\nFROM shell AS use\nRUN --mount=from=build,source=" + p.output + ",target=/app %s\n",
				"copied twice": "FROM tools AS build\nRUN " + p.run + "\nRUN cp " + p.output + " /moved\nFROM shell AS mid\nCOPY --from=build /moved /app\nFROM shell AS use\nCOPY --from=mid /app /app\nRUN %s\n",
			} {
				program := p.output
				if strings.Contains(use, "FROM shell AS use") {
					program = "/app"
				}
				for _, ignore := range []string{"", " || true"} {
					t.Run(tool+"/"+place+ignore, func(t *testing.T) {
						t.Parallel()
						f.matches(t, nil, fmt.Sprintf(use, program+" /ran"+ignore)+shipped+p.output+" /app\n", "ran\n", 1)
					})
				}
			}
		}
	})

	t.Run("reader", func(t *testing.T) {
		size := fmt.Sprintln(len(f.files["tools/answers/program"]))
		build := "FROM tools AS build\nRUN cargo build --release\n"
		for name, use := range map[string]string{
			"same RUN":     "FROM tools AS build\nRUN cargo build --release && ldd target/release/app > /ran || true\nFROM build AS use\n",
			"later RUN":    build + "FROM build AS use\nRUN ldd target/release/app > /ran || true\n",
			"other user":   build + "FROM build AS use\nCOPY --chown=1000:1000 source/main /ran\nUSER 1000:1000\nRUN ldd target/release/app > /ran || true\n",
			"path of tool": build + "FROM build AS use\nRUN /bin/ldd target/release/app > /ran || true\n",
		} {
			t.Run(name, func(t *testing.T) {
				f.matches(t, nil, use+shipped+"/src/target/release/app /app\n", size, 1)
			})
		}
		t.Run("PATH", func(t *testing.T) {
			f.matches(t, nil, "FROM tools AS build\nRUN go build -o /usr/bin/app .\nFROM build AS use\nENV PATH=/bin:/usr/bin\nRUN scanelf -p > /ran || true\n"+
				shipped+"/usr/bin/app /app\n", size, 1)
		})
		t.Run("list of files", func(t *testing.T) {
			// The shim cannot tell what the list has, which must not fail a build.
			dockerfile := "FROM tools AS build\nRUN cp main list && cp main @list && ldd @list > /ran\nFROM build AS use\n"
			f.matches(t, nil, dockerfile+shipped+"/answers/program /app\n", "", 0)
		})
	})

	t.Run("cached producer", func(t *testing.T) {
		build := "FROM tools AS build\nENV NAME=cached\nRUN go build -o /out/app .\n"
		source := map[string]string{"main": "cached"}
		if b := f.buildContext(t, nil, f.context(t, build, source)); b.err != nil || strings.Contains(b.logs, "compiled") {
			t.Fatalf("build: %v\n%s", b.err, b.logs)
		}
		b := f.buildContext(t, nil, f.context(t, build+"RUN /out/app /ran || true\n", source))
		if b.err != nil || !strings.Contains(b.logs, "cached RUN") || strings.Count(b.logs, "compiled cached") != 1 {
			t.Fatalf("build: %v\n%s", b.err, b.logs)
		}
		if data, err := os.ReadFile(f.file(t, b, "ran")); err != nil || string(data) != "ran\n" {
			t.Fatalf("/ran is %q, %v", data, err)
		}
	})

	t.Run("uses of Cargo", func(t *testing.T) {
		const build = "FROM tools AS build\nRUN echo cargo\nRUN cargo build --release\n"
		const app = "FROM scratch AS app\nCOPY --from=build /src/target/release/app /app\n"
		const all = "FROM scratch AS all\nCOPY --from=build /src/target /target\n"
		source := func(t *testing.T) map[string]string { return map[string]string{"main": t.Name(), "build.rs": ""} }
		check := func(t *testing.T, b isolatedBuild, name string, fetched, compiled bool) {
			t.Helper()
			if b.err != nil || strings.Contains(b.logs, "echo cargo") != fetched || strings.Contains(b.logs, "compiled") != compiled {
				t.Fatalf("build: %v\n%s", b.err, b.logs)
			}
			if info, err := os.Stat(f.file(t, b, name)); err != nil || (info.Size() > 1<<16) != (name != "app") {
				t.Errorf("%s is the wrong program: %v, %v", name, info, err)
			}
		}
		t.Run("optimization", func(t *testing.T) {
			files := source(t)
			files["needs-optimization"] = ""
			check(t, f.buildContext(t, nil, f.context(t, build+all, files)), "target/release/app", true, true)
		})
		// The shim is then in a RUN that compiles, but only for the cache.
		t.Run("crates.io cache", func(t *testing.T) {
			files := source(t)
			files["needs-optimization"] = ""
			scope := []string{"--dep-cache-crates-scope", "repo:org/alpha"}
			check(t, f.buildContext(t, nil, f.context(t, build+all, files), scope...), "target/release/app", true, true)

			delete(files, "build.rs")
			b := f.buildContext(t, nil, f.context(t, "FROM tools AS build\nENV CARGO_PROFILE_RELEASE_OPT_LEVEL=0\nRUN go build -o /out/app .\n"+
				"RUN cargo build --release || true && stubs\nRUN target/release/app /ran || true\n", files), scope...)
			first, second, _ := strings.Cut(b.logs, restarted)
			if b.err != nil || !strings.Contains(first, "stubs 1") || !strings.Contains(second, "stubs 0") {
				t.Errorf("a build that failed with the compiler counts as a stub: %v\n%s", b.err, b.logs)
			}
		})
		t.Run("changed", func(t *testing.T) {
			check(t, f.buildContext(t, nil, f.context(t, build+app, source(t))), "app", true, false)
			check(t, f.buildContext(t, nil, f.context(t, build+"RUN echo target/release/app\n"+app, source(t))), "app", false, false)
			check(t, f.buildContext(t, nil, f.context(t, build+all, source(t))), "target/release/app", false, true)
		})
		t.Run("compiled before", func(t *testing.T) {
			check(t, f.buildContext(t, nil, f.context(t, build+all, source(t))), "target/release/app", true, true)
			check(t, f.buildContext(t, nil, f.context(t, build+app, source(t))), "app", false, false)
		})
		t.Run("batch", func(t *testing.T) {
			dir := f.context(t, strings.Replace(build, "RUN cargo", "RUN sleep 1 && cargo", 1)+app+all, source(t))
			if logs, err := f.batch(t, dir, "app", "all"); err != nil || strings.Count(logs, "echo cargo") != 1 {
				t.Fatalf("batch: %v\n%s", err, logs)
			}
			for target, name := range map[string]string{"app": "app", "all": "target/release/app"} {
				check(t, f.buildContext(t, nil, dir, "--target", target), name, false, false)
			}
		})
	})

	t.Run("only what is needed", func(t *testing.T) {
		// Both producers write the same path at the same time.
		b := f.buildContext(t, nil, f.context(t, "FROM tools AS other\nENV NAME=other\nRUN go build -o /out/app .\n"+
			"FROM tools AS build\nENV NAME=one\nRUN go build -o /out/app .\nENV NAME=two\nRUN go build -o /two .\n"+
			"FROM shell AS use\nCOPY --from=other /out /other\nCOPY --from=build /out /build\nCOPY --from=build /two /two\n"+
			"RUN /build/app /first || true && /two /ran || true\n", nil))
		if b.err != nil || !strings.Contains(b.logs, restarted) || strings.Contains(b.logs, "compiled other") ||
			strings.Count(b.logs, "compiled one") != 1 || strings.Count(b.logs, "compiled two") != 1 {
			t.Fatalf("build: %v\n%s", b.err, b.logs)
		}
		if data, err := os.ReadFile(f.file(t, b, "ran")); err != nil || string(data) != "ran\n" {
			t.Fatalf("/ran is %q, %v", data, err)
		}
	})

	t.Run("same producer in another Dockerfile", func(t *testing.T) {
		// The stub names the position of its RUN in the first Dockerfile.
		build := "FROM tools AS build\nENV NAME=moved\nRUN go build -o /out/app .\n"
		source := map[string]string{"main": "moved"}
		if b := f.buildContext(t, nil, f.context(t, build, source)); b.err != nil {
			t.Fatalf("build: %v\n%s", b.err, b.logs)
		}
		b := f.buildContext(t, nil, f.context(t, "FROM tools AS first\nRUN echo first\n"+build+"COPY --from=first /src/main /first\nRUN /out/app /ran || true\n", source))
		if b.err != nil || strings.Count(b.logs, restarted) != 1 || strings.Count(b.logs, "compiled moved") != 1 {
			t.Fatalf("build: %v\n%s", b.err, b.logs)
		}
	})

	t.Run("other producer at the position of a cached one", func(t *testing.T) {
		build := "FROM tools AS build\nENV NAME=shared\nRUN go build -o /out/app .\n"
		source := map[string]string{"main": "position"}
		if b := f.buildContext(t, nil, f.context(t, build, source)); b.err != nil {
			t.Fatalf("build: %v\n%s", b.err, b.logs)
		}
		b := f.buildContext(t, nil, f.context(t, "FROM tools AS other\nENV NAME=unneeded\nRUN go build -o /out/app .\n"+build+
			"FROM shell AS use\nCOPY --from=other /out /other\nCOPY --from=build /out /build\nRUN /build/app /ran || true\n", source))
		if b.err != nil || strings.Count(b.logs, "compiled shared") != 1 || strings.Contains(b.logs, "compiled unneeded") {
			t.Fatalf("build: %v\n%s", b.err, b.logs)
		}
	})

	t.Run("endless loop", func(t *testing.T) {
		f.matches(t, nil, "FROM tools AS build\nRUN go build -o /out/app .\nFROM build AS use\nRUN until /out/app /ran\n"+shipped+"/out/app /app\n", "ran\n", 1)
	})
	t.Run("hidden engine", func(t *testing.T) {
		f.matches(t, nil, "FROM tools AS build\nRUN go build -o /out/app .\nFROM build AS use\nRUN --mount=type=tmpfs,target=/.bomscan-engine /out/app /ran || true\n"+
			shipped+"/out/app /app\n", "ran\n", 1)
	})
	t.Run("cache mounts", func(t *testing.T) {
		// Without care, the second attempt finds the empty file of the first one.
		t.Run("partial result", func(t *testing.T) {
			f.matches(t, nil, "FROM tools AS build\nRUN go build -o /out/app .\nFROM build AS use\n"+
				"RUN --mount=type=cache,id=partial,target=/cache echo kept && missing /cache/ran /out/app - > /cache/ran || true && cp /cache/ran /ran\n"+
				shipped+"/out/app /app\n", "ran\n", 1)
		})
		// Without care, the compiling RUN copies the stub that the first attempt left.
		t.Run("stub", func(t *testing.T) {
			f.matches(t, nil, "FROM tools AS build\nRUN --mount=type=cache,id=stub,target=/cache missing /cache/app go build -o /cache/app . && cp /cache/app /out/app\n"+
				"FROM build AS use\nRUN /out/app /ran\n"+shipped+"/out/app /app\n", "ran\n", 1)
		})
		// The first attempt empties a file of an earlier build, which is then newer than its input.
		t.Run("changed file", func(t *testing.T) {
			b := f.buildContext(t, nil, f.context(t, "FROM tools\nRUN --mount=type=cache,id=index,target=/cache cp main /cache/index\n", nil))
			if b.err != nil {
				t.Fatalf("build: %v\n%s", b.err, b.logs)
			}
			f.matches(t, nil, "FROM tools AS build\nRUN go build -o /out/app .\nFROM build AS use\n"+
				"RUN --mount=type=cache,id=index,target=/cache newer /src/main /cache/index /out/app - > /cache/index || true && cp /cache/index /ran\n"+
				shipped+"/out/app /app\n", "ran\n", 1)
		})
		// The key of the RUN that copies does not depend on the RUN that builds, so the second
		// attempt still finds the snapshot with the stub.
		t.Run("copied to a layer", func(t *testing.T) {
			cache := "RUN --mount=type=cache,id=copied,target=/cache "
			f.matches(t, nil, "FROM tools AS build\n"+cache+"go build -o /cache/app .\nFROM shell AS copy\nCOPY --from=build /src/main /main\n"+cache+"cp /cache/app /app\n"+
				"FROM copy AS use\nRUN /app /ran || true\nFROM scratch\nCOPY --from=use /ran /app /\n", "ran\n", 2)
		})
		// A stub in another cache does not matter to a RUN that never sees it.
		t.Run("other cache", func(t *testing.T) {
			ours, other := "RUN --mount=type=cache,id=ours,target=/cache ", "RUN --mount=type=cache,id=other,target=/cache "
			b := f.buildContext(t, nil, f.context(t, "FROM tools AS other\nENV NAME=other\n"+other+"go build -o /cache/app .\n"+other+"go build -o /app .\n"+
				"FROM tools AS build\n"+ours+"go build -o /cache/app .\nFROM shell AS copy\nCOPY --from=build /src/main /main\n"+ours+"cp /cache/app /app\n"+
				"FROM copy AS use\nRUN sleep 1 && /app /ran || true\nFROM scratch\nCOPY --from=use /ran /ran\nCOPY --from=other /app /app\n", nil))
			if b.err != nil || strings.Count(b.logs, restarted) != 2 || strings.Contains(b.logs, "compiled other") {
				t.Fatalf("build: %v\n%s", b.err, b.logs)
			}
			if data, err := os.ReadFile(f.file(t, b, "ran")); err != nil || string(data) != "ran\n" {
				t.Fatalf("/ran is %q, %v", data, err)
			}
		})
		// The other build has the lock of the cache, but no stub in it yet.
		t.Run("stub of a running build", func(t *testing.T) {
			cache := "RUN --mount=type=cache,id=running,target=/cache "
			dir := f.context(t, "FROM tools\n"+cache+"echo locked && sleep 1 && go build -o /cache/app .\n", nil)
			other := exec.CommandContext(t.Context(), f.binary, "build", "--syft=", "--cache", f.cache, "--output", filepath.Join(dir, "out"), dir)
			logs := &watchedLog{wait: "echo locked", found: make(chan struct{})}
			other.Stderr = logs
			if err := other.Start(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-logs.found:
			case <-time.After(time.Minute):
				t.Error("the other build did not start")
			}
			b := f.buildContext(t, nil, f.context(t, "FROM tools\nRUN echo first\n"+cache+"missing /cache/app cp /answers/program /cache/app && /cache/app /ran || true\n", nil))
			if err := other.Wait(); err != nil {
				t.Fatalf("other build: %v\n%s", err, logs)
			}
			if b.err != nil || strings.Count(b.logs, restarted) != 1 {
				t.Fatalf("build: %v\n%s", b.err, b.logs)
			}
			if data, err := os.ReadFile(f.file(t, b, "ran")); err != nil || string(data) != "ran\n" {
				t.Fatalf("/ran is %q, %v\n%s", data, err, b.logs)
			}
		})
		// The stub can come from another build, whose RUN this one does not have.
		t.Run("stub of another build", func(t *testing.T) {
			cache := "RUN --mount=type=cache,id=foreign,target=/cache "
			if b := f.buildContext(t, nil, f.context(t, "FROM tools\n"+cache+"go build -o /cache/app .\n", nil)); b.err != nil {
				t.Fatalf("build: %v\n%s", b.err, b.logs)
			}
			b := f.buildContext(t, nil, f.context(t, "FROM tools\nRUN echo first\n"+cache+"missing /cache/app cp /answers/program /cache/app && /cache/app /ran || true\n", nil))
			if b.err != nil || strings.Count(b.logs, restarted) != 1 {
				t.Fatalf("build: %v\n%s", b.err, b.logs)
			}
			if data, err := os.ReadFile(f.file(t, b, "ran")); err != nil || string(data) != "ran\n" {
				t.Fatalf("/ran is %q, %v\n%s", data, err, b.logs)
			}
		})
		// The caches partial, index and other, whose last RUN did not compile.
		if left, err := filepath.Glob(filepath.Join(f.cache, "mounts", "*.stubs")); err != nil || len(left) > 3 {
			t.Errorf("caches that can have stubs: %v, %v", left, err)
		}
	})

	t.Run("bounded", func(t *testing.T) {
		worker := limited(f.restricted, "mount-api,init-kill,rename,devpts,procfs")
		for _, p := range producers {
			dockerfile := "FROM tools AS build\nRUN " + p.run + "\nFROM shell AS use\nCOPY --from=build " + p.output + " /app\n" +
				"RUN bounded && /app /ran || true\n" + shipped + p.output + " /app\n"
			options := []string{"--id-map", "single", "--layers", "copy", "--run-network", "none", "--bounded"}
			stubs, compiled := f.matches(t, worker, dockerfile, "ran\n", 1, options...)
			if !reflect.DeepEqual(stubs.receipt.Build.RemappedOwners, compiled.receipt.Build.RemappedOwners) {
				t.Errorf("remapped owners %v, want %v", stubs.receipt.Build.RemappedOwners, compiled.receipt.Build.RemappedOwners)
			}
		}
	})

	// The reports of all these builds stay out of the images.
	if err := filepath.WalkDir(filepath.Join(f.cache, "snapshots"), func(name string, _ fs.DirEntry, err error) error {
		if strings.HasPrefix(filepath.Base(name), ".bomscan") {
			t.Errorf("a layer contains %s", name)
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
}

func TestRebuildWithOmittedCopies(t *testing.T) {
	f := newRebuildFixture(t)
	const (
		// Only this stage has the file page, as if it were the source of the UI.
		ui     = "FROM tools AS ui\nCOPY page /src/\nRUN echo ui-built && cp page /dist/index.html\n"
		build  = "FROM tools AS build\nCOPY --from=ui /dist web/dist\n"
		goRun  = "RUN go build -o /out/app .\n"
		final  = "FROM scratch\nCOPY --from=build /out/app /app\n"
		script = "RUN make\n"
		copies = "go build -o /out/app . && cp -R web/dist "
		web    = "COPY --from=build /src/web /web\n"
	)
	context := func(t *testing.T, dockerfile, page string, source map[string]string) string {
		files := map[string]string{"../page": page}
		maps.Copy(files, source)
		return f.context(t, dockerfile, files)
	}
	built := func(b isolatedBuild) bool { return strings.Contains(b.logs, "echo ui-built") }
	// The compiled build comes last, so that this one finds none of its files.
	run := func(t *testing.T, dockerfile string, source map[string]string, restarts int) isolatedBuild {
		t.Helper()
		dir := context(t, dockerfile+"# "+t.Name()+"\n", t.Name(), source) // The engine remembers decisions by the Dockerfile.
		b := f.buildContext(t, nil, dir)
		if b.err != nil || strings.Count(b.logs, restarted) != restarts || built(b) != (restarts > 0) {
			t.Fatalf("build: %v, want %d restarts\n%s", b.err, restarts, b.logs)
		}
		compiled := f.buildContext(t, nil, dir, "--no-shims")
		if compiled.err != nil || !slices.Equal(b.purls, compiled.purls) || len(b.purls) == 0 {
			t.Errorf("packages %v, but %v with --no-shims: %v\n%s", b.purls, compiled.purls, compiled.err, compiled.logs)
		}
		return b
	}

	t.Run("not needed", func(t *testing.T) {
		b := run(t, ui+build+goRun+final, nil, 0)
		if stages := b.receipt.Build.Stages; !slices.Equal(stages, []string{"shell", "tools", "build", "4"}) {
			t.Errorf("stages %v", stages)
		}
	})
	t.Run("only stubs and other files", func(t *testing.T) {
		// Like Gitea, with a mount next to the directory and a chmod of files from the context.
		run(t, ui+"FROM tools AS build\nCOPY source /files/\nCOPY --from=ui /dist web/dist\nRUN --mount=type=bind,source=source,target=.git make\n"+
			"COPY source /tmp/local/\nRUN chmod 755 /tmp/local/main\n"+final+"COPY --from=build /out/ap* /out/\nCOPY --from=build /tmp/local /files/ /local/\n",
			map[string]string{"Makefile": "go build -o /out/app ."}, 0)
	})
	for name, tc := range map[string]struct {
		dockerfile string
		source     map[string]string
	}{
		"Go file that comes later": {ui + "FROM tools AS build\nCOPY --from=ui /dist cmd/server/\nCOPY later/ .\n" + goRun + final, map[string]string{"../later/cmd/server/main.go": "package main\n"}},
		"Go file that make writes": {ui + build + script + final, map[string]string{"Makefile": "cp main web/dist/web.go && go build -o /out/app ."}},
		"output directory":         {ui + build + goRun + final + "COPY --from=build /out/ /out/\n", nil},
		"copy next to a stub":      {ui + build + script + final + "COPY --from=build /out/* /out/\n", map[string]string{"Makefile": copies + "/out"}},
		"copy with a similar name": {ui + build + script + final + "COPY --from=build /out/ap* /out/\n", map[string]string{"Makefile": copies + "/out"}},
		"copy into a directory that exists": {ui + "FROM tools AS build\nWORKDIR /www\nWORKDIR /src\nCOPY --from=ui /dist web/dist\n" + script + final + "COPY --from=build /www/ /www/\n",
			map[string]string{"Makefile": copies + "/www"}},
		"mounted Go file": {ui + "FROM tools AS build\nCOPY --from=ui /dist cmd/server\nRUN --mount=type=bind,source=source/main,target=/src/cmd/server/main.go go build -o /out/app .\n" + final, nil},
		"link that COPY --link replaces": {ui + "FROM tools AS build\nWORKDIR /src/release\nWORKDIR /src\nRUN ln /elsewhere release/public\nCOPY --link --from=ui /dist release/public/\n" + goRun + final +
			"COPY --from=build /src/release/ /release/\n", nil},
		"link in the directory": {"FROM tools AS ui\nCOPY page /src/\nRUN echo ui-built && cp page /dist/index.html && ln /www /dist/public\n" +
			"FROM tools AS build\nWORKDIR /www\nWORKDIR /src\nCOPY --from=ui /dist web\nCOPY source/main web/public/\n" + goRun + final + "COPY --from=build /www/ /www/\n", nil},
		"two copies into the directory": {ui + build + "COPY --from=ui /dist web/dist\n" + goRun + final + web, nil},
		"link that comes later": {ui + "FROM tools AS links\nRUN cp main /links/main && ln /src/web/dist /links/public\n" + build + "COPY --from=links /links/ /\n" + goRun + final +
			"COPY --from=build /public/ /public/\n", nil},
		"link behind a wildcard":       {ui + "FROM tools AS build\nRUN cp main /srv/main/index.html && ln /src/web/dist /srv/public\nCOPY --from=ui /dist web/dist\n" + goRun + final + "COPY --from=build /srv/*/index.html /\n", nil},
		"any depth":                    {ui + build + goRun + final + "COPY --parents --from=build /src/./**/index.html /\n", nil},
		"file, not a directory":        {ui + "FROM tools AS build\nCOPY --from=ui /dist/index.html VERSION\n" + goRun + final, map[string]string{"VERSION": "1"}},
		"Go file in the directory":     {ui + build + goRun + final, map[string]string{"web/dist/dist.go": "package dist\n"}},
		"module in the directory":      {ui + build + goRun + final, map[string]string{"web/dist/sub/go.mod": "module example.org/sub\n"}},
		"directory is copied":          {ui + build + goRun + final + web, nil},
		"file of the directory":        {ui + build + goRun + final + "COPY --from=build /src/web/dist/*.html /\n", nil},
		"directory is mounted":         {ui + build + goRun + "FROM shell AS use\nRUN --mount=from=build,source=/src/web,target=/web cp /web/dist/index.html /ran\n" + final + "COPY --from=use /ran /ran\n", nil},
		"link to the directory":        {ui + "FROM tools AS build\nRUN ln /src/web/dist /www\nCOPY --from=ui /dist web/dist\n" + goRun + final + "COPY --from=build /www /www\n", nil},
		"pattern for several packages": {ui + build + "RUN go build -o /out/app ./...\n" + final, nil},
		"missing file":                 {ui + build + script + goRun + final, map[string]string{"Makefile": "cp web/dist/index.html /index.html"}},
		"program that is used":         {ui + build + goRun + "FROM shell AS use\nCOPY --from=build /out/app /app\nRUN /app /ran\n" + final + "COPY --from=use /ran /ran\n", nil},
	} {
		t.Run(name, func(t *testing.T) { run(t, tc.dockerfile, tc.source, 1) })
	}
	t.Run("stub stays", func(t *testing.T) {
		b := run(t, ui+build+"ENV NAME=stub\n"+goRun+final+web, nil, 1)
		if strings.Contains(b.logs, "compiled stub") {
			t.Errorf("the build needs no compiler:\n%s", b.logs)
		}
	})
	t.Run("remembered", func(t *testing.T) {
		dockerfile := ui + build + goRun + final + web + "# remembered\n"
		if b := f.buildContext(t, nil, context(t, dockerfile, "one", nil)); b.err != nil || strings.Count(b.logs, restarted) != 1 {
			t.Fatalf("first build: %v\n%s", b.err, b.logs)
		}
		b := f.buildContext(t, nil, context(t, dockerfile, "two", nil))
		if b.err != nil || strings.Contains(b.logs, restarted) || !built(b) {
			t.Errorf("build after an edit: %v\n%s", b.err, b.logs)
		}
		if data, err := os.ReadFile(f.file(t, b, "web/dist/index.html")); err != nil || string(data) != "two" {
			t.Errorf("the file has %q, %v", data, err)
		}
	})
	t.Run("bounded", func(t *testing.T) {
		// The check of the inputs covers a stage that does not run.
		worker := limited(f.restricted, "mount-api,init-kill,rename,devpts,procfs")
		options := []string{"--id-map", "single", "--layers", "copy", "--run-network", "none", "--bounded"}
		for download, want := range map[string]bool{"": false, "ADD https://example.org/file /file\n": true} {
			b := f.buildContext(t, worker, context(t, ui+download+build+goRun+final+"# bounded\n", "", nil), options...)
			if (b.err != nil) != want || built(b) {
				t.Errorf("build with %q: %v\n%s", download, b.err, b.logs)
			}
		}
	})
	t.Run("edit of the UI", func(t *testing.T) {
		// The stage of the Go build does not see the edit, so its results are all cached.
		source := map[string]string{"main": "edit"}
		dockerfile := ui + build + goRun + final
		first := f.buildContext(t, nil, context(t, dockerfile, "one", source))
		edited := f.buildContext(t, nil, context(t, dockerfile, "two", source))
		if first.err != nil || edited.err != nil || built(first) || built(edited) || !edited.receipt.SBOM.Cached {
			t.Fatalf("builds: %v, %v\n%s\n%s", first.err, edited.err, first.logs, edited.logs)
		}
		// These builds share every step before the last one with those above.
		for _, options := range [][]string{nil, {"--no-shims"}, {"--strict"}} {
			full := f.buildContext(t, nil, context(t, dockerfile+web, "two", source), options...)
			if full.err != nil || !slices.Contains(full.receipt.Build.Stages, "ui") || !slices.Equal(full.purls, edited.purls) {
				t.Errorf("packages %v, but %v with %v: %v\n%s", edited.purls, full.purls, options, full.err, full.logs)
			}
			if data, err := os.ReadFile(f.file(t, full, "web/dist/index.html")); err != nil || string(data) != "two" {
				t.Errorf("with %v the file has %q, %v", options, data, err)
			}
		}
	})
}

func TestRebuildDecision(t *testing.T) {
	f := newRebuildFixture(t)
	const run = "FROM tools AS build\nRUN go build -o /out/app .\nFROM build AS use\n"

	t.Run("fails like without stubs", func(t *testing.T) {
		for _, dockerfile := range []string{
			run + "RUN /out/app fail\n",
			run + "RUN go build -o /out/app . && /out/app fail\n",
			run + "COPY --from=build /missing /\n",
			"FROM tools AS build\nRUN cargo build --release && /missing\n",
		} {
			dir := f.context(t, dockerfile, nil)
			last := func(options ...string) string {
				b := f.buildContext(t, nil, dir, options...)
				if b.err == nil {
					t.Fatalf("build succeeded:\n%s", b.logs)
				}
				var messages []string // The error, and the exit status from the outer process.
				for line := range strings.Lines(b.logs) {
					if message, ok := strings.CutPrefix(line, "bomscan-engine: "); ok && !strings.Contains(line, "not compiled yet") {
						messages = append(messages, message)
					}
				}
				if len(messages) != 2 || !strings.HasPrefix(messages[0], "stage ") || strings.Contains(b.logs, restarted) != (len(options) == 0) {
					t.Errorf("errors %q in\n%s", messages, b.logs)
				}
				return strings.Join(messages, "")
			}
			if want, got := last("--no-shims"), last(); got != want {
				t.Errorf("error %q, want %q", got, want)
			}
		}
		if f.decisions(t) != 0 {
			t.Error("a failed build left a decision")
		}
	})

	t.Run("cancelled", func(t *testing.T) {
		dir := f.context(t, run+"RUN /out/app /ran\n", map[string]string{"slow": ""})
		command := exec.CommandContext(t.Context(), f.binary, "build", "--syft=", "--cache", f.cache, "--output", filepath.Join(dir, "out"), dir)
		logs := &watchedLog{wait: "compiled", found: make(chan struct{})}
		command.Stderr = logs
		if err := command.Start(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-logs.found:
		case <-time.After(time.Minute):
			t.Error("the second attempt did not start")
		}
		if err := command.Process.Signal(syscall.SIGINT); err != nil {
			t.Fatal(err)
		}
		if err := command.Wait(); err == nil || f.decisions(t) != 0 {
			t.Errorf("%v with %d decisions\n%s", err, f.decisions(t), logs)
		}
	})

	t.Run("remembered", func(t *testing.T) {
		dockerfile := "FROM shell AS other\nRUN sleep 1 && echo independent\n" + run + "COPY --from=other /bin/sh /other\nRUN echo consumer && /out/app /ran || true\n"
		build := func(source string, options ...string) isolatedBuild {
			t.Helper()
			b := f.buildContext(t, nil, f.context(t, dockerfile, map[string]string{"main": source}), options...)
			if b.err != nil {
				t.Fatalf("build: %v\n%s", b.err, b.logs)
			}
			return b
		}
		first := build("one")
		if strings.Count(first.logs, restarted) != 1 || strings.Count(first.logs, "echo independent") != 1 || f.decisions(t) != 1 {
			t.Fatalf("first build with %d decisions:\n%s", f.decisions(t), first.logs)
		}
		edited := build("two")
		if strings.Contains(edited.logs, restarted) || strings.Count(edited.logs, "compiled") != 1 || strings.Count(edited.logs, "echo consumer") != 1 {
			t.Errorf("build after an edit:\n%s", edited.logs)
		}
		same := build("two")
		if !same.receipt.SBOM.Cached || same.receipt.FilesystemDigest != edited.receipt.FilesystemDigest || strings.Contains(same.logs, "\n  RUN") {
			t.Errorf("unchanged build:\n%s", same.logs)
		}
		if _, present := same.receipt.Build.PhaseSeconds["provenance"]; present {
			t.Errorf("the host did not use the decision:\n%s", same.logs)
		}
		if strict := build("two", "--strict"); strings.Contains(strict.logs, restarted) || strict.receipt.FilesystemDigest != edited.receipt.FilesystemDigest {
			t.Errorf("strict build:\n%s", strict.logs)
		}
	})

	t.Run("batch", func(t *testing.T) {
		dir := f.context(t, "FROM tools AS build\nENV NAME=batch\nRUN sleep 1 && go build -o /out/app .\nFROM scratch AS ship\nCOPY --from=build /out/app /app\n"+
			"FROM build AS use\nRUN /out/app /ran || true\n", nil)
		if logs, err := f.batch(t, dir, "ship", "use"); err != nil || strings.Count(logs, "compiled batch") != 1 {
			t.Fatalf("batch: %v\n%s", err, logs)
		}
		for target, compiled := range map[string]bool{"ship": false, "use": true} {
			b := f.buildContext(t, nil, dir, "--target", target)
			if b.err != nil || !b.receipt.SBOM.Cached || strings.Contains(b.logs, "\n  RUN") {
				t.Fatalf("%s after the batch: %v\n%s", target, b.err, b.logs)
			}
			name := map[bool]string{false: "app", true: "out/app"}[compiled]
			if info, err := os.Stat(f.file(t, b, name)); err != nil || (info.Size() > 1<<16) != compiled {
				t.Errorf("%s has the wrong program: %v, %v", target, info, err)
			}
			data, err := os.ReadFile(filepath.Join(dir, target, "sbom.cdx.json"))
			if err != nil || !strings.Contains(string(data), "example.org/dep") {
				t.Errorf("%s has no module: %v", target, err)
			}
		}
	})
}

// watchedLog closes found once a line contains wait.
type watchedLog struct {
	mu    sync.Mutex
	data  strings.Builder
	wait  string
	found chan struct{}
	done  bool
}

func (w *watchedLog) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.data.Write(p)
	if !w.done && strings.Contains(w.data.String(), w.wait) {
		w.done = true
		close(w.found)
	}
	return len(p), nil
}

func (w *watchedLog) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.data.String()
}
