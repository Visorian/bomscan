//go:build linux

package shim

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func headOf(t *testing.T, repository string) string {
	t.Helper()
	out, err := exec.Command("git", "-C", repository, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// serveGit serves the repositories below dir. A server that is not shallow fails
// when Cargo asks for a part of the history.
func serveGit(t *testing.T, dir string, shallow bool) string {
	t.Helper()
	out, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Fatal(err)
	}
	backend := &cgi.Handler{
		Path: filepath.Join(strings.TrimSpace(string(out)), "git-http-backend"),
		Env:  []string{"GIT_PROJECT_ROOT=" + dir, "GIT_HTTP_EXPORT_ALL=1"},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || !shallow && bytes.Contains(body, []byte("deepen")) {
			http.Error(w, "no shallow clones", http.StatusForbidden)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		backend.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// gitFixture is a project with a dependency on the first of two commits of a
// repository. It returns the project and that commit. The repository is at the
// URL that serve returns for its parent directory.
func gitFixture(t *testing.T, changes map[string]string, serve func(dir string) string) (dir, locked string) {
	t.Helper()
	files := map[string]string{
		"Cargo.toml":            "[package]\nname = \"app\"\nversion = \"1.2.3\"\n[dependencies]\nfork = { git = \"@URL@/repo\", branch = \"old\" }\n",
		"src/lib.rs":            "",
		"src/main.rs":           "extern crate fork;\nfn main() { println!(\"{}\", fork::value()) }\n",
		".test/repo/Cargo.toml": "[package]\nname = \"fork\"\nversion = \"0.3.0\"\n",
		".test/repo/src/lib.rs": "pub fn value() -> i32 { 42 }\n",
		".test/wrapper/rustc":   "#!/bin/sh\n[ \"$*\" = -vV ] || env | grep -E '^(BOMSCAN_SHIM_|RUSTC_BOOTSTRAP|CARGO_UNSTABLE_|CARGO_CACHE_|CARGO_PROFILE_|__CARGO|RUSTC_WRAPPER=.*bomscan)' >> \"$TEST_LOG\"\necho \"$*\" >> \"$TEST_LOG\"\nexec rustc \"$@\"\n",
	}
	for name, content := range changes {
		files[name] = content
	}
	dir = writeCargoFixture(t, files)
	repository := filepath.Join(dir, ".test/repo")
	git := exec.Command("sh", "-c", `set -e
export GIT_CONFIG_GLOBAL=/dev/null
commit() { git add . && git -c user.name=t -c user.email=t@example.org commit -qm t; }
git init -q && commit && git branch old
echo 'pub fn value() -> i32 { 0 }' > src/lib.rs && commit
git config uploadpack.allowAnySHA1InWant true # As on GitHub.`)
	git.Dir = repository
	if out, err := git.CombinedOutput(); err != nil {
		t.Fatalf("git: %v\n%s", err, out)
	}
	manifest := filepath.Join(dir, "Cargo.toml")
	if err := os.WriteFile(manifest, []byte(strings.Replace(files["Cargo.toml"], "@URL@", serve(filepath.Dir(repository)), 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	cargoMinor(t)
	lock := exec.Command("cargo", "generate-lockfile")
	lock.Dir, lock.Env = dir, append(os.Environ(), "CARGO_HOME="+t.TempDir())
	if out, err := lock.CombinedOutput(); err != nil {
		t.Fatalf("cargo generate-lockfile: %v\n%s", err, out)
	}
	out, err := exec.Command("git", "-C", repository, "rev-parse", "old").Output()
	if err != nil {
		t.Fatal(err)
	}
	return dir, strings.TrimSpace(string(out))
}

func clones(t *testing.T, dir string) (full, shallow int) {
	t.Helper()
	t.Setenv("CARGO_HOME", filepath.Join(dir, ".test/home"))
	return gitClones()
}

// leaked matches the variables that the rustc of gitFixture logs. Older versions of Cargo
// ask it for its version without any wrapper, so the shim cannot remove them there.
var leaked = regexp.MustCompile(`(?m)^\w+=`)

// noProxy undoes the proxy that cargoShimCommand sets.
const noProxy = "CARGO_HTTP_PROXY="

func TestCargoGetsOnlyLockedCommits(t *testing.T) {
	if cargoMinor(t) < 80 {
		t.Skip("needs a Cargo with shallow Git dependencies")
	}
	for name, calls := range map[string][][]string{
		"build":         {{"build", "--locked"}},
		"fetch":         {{"fetch", "--locked"}, {"build", "--locked"}},
		"offline build": {{"fetch", "--locked"}, {"build", "--locked", "--offline"}},
	} {
		t.Run(name, func(t *testing.T) {
			dir, locked := gitFixture(t, nil, func(dir string) string { return serveGit(t, dir, true) })
			program := filepath.Join(dir, "target/debug/app")
			for _, args := range calls {
				log := runCargoShim(t, dir, args, []string{program}, noProxy)
				if compiled(log) || leaked.MatchString(log) {
					t.Errorf("%v compiled, or rustc saw the settings of the engine:\n%s", args, log)
				}
			}
			if full, shallow := clones(t, dir); full != 0 || shallow != 1 {
				t.Errorf("Cargo made %d full and %d shallow clones", full, shallow)
			}
			checkouts, err := filepath.Glob(filepath.Join(dir, ".test/home/git/checkouts/*/*"))
			if err != nil || len(checkouts) != 1 || headOf(t, checkouts[0]) != locked {
				t.Errorf("checkouts = %v, %v, want commit %s", checkouts, err, locked)
			}
			wantCommit(t, program, locked)
		})
	}
}

func wantCommit(t *testing.T, program, commit string) {
	t.Helper()
	if got := readAuditPackages(t, program); !slices.Contains(got, auditPackage{Name: "fork", Version: "0.3.0", Source: "git", Revision: commit}) {
		t.Errorf("the stub does not list commit %s: %+v", commit, got)
	}
}

func TestCargoGetsFullClones(t *testing.T) {
	github := func(t *testing.T, dir string) string { return serveGit(t, dir, true) }
	for _, tc := range []struct {
		name     string
		files    map[string]string
		compiler bool // The first call runs in a RUN that compiles.
		env      []string
		serve    func(t *testing.T, dir string) string
	}{
		{name: "earlier full clone", compiler: true, serve: github},
		{name: "settings of the project", files: map[string]string{".cargo/config.toml": "[unstable]\nmtime-on-use = true\n"}, serve: github},
		{name: "own RUSTC_BOOTSTRAP", env: []string{"RUSTC_BOOTSTRAP=1"}, serve: github},
		{name: "local repository", serve: func(_ *testing.T, dir string) string { return "file://" + dir }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, locked := gitFixture(t, tc.files, func(dir string) string { return tc.serve(t, dir) })
			program := filepath.Join(dir, "target/debug/app")
			env := append(tc.env, noProxy)
			uses := []string{program}
			fetchUses := uses
			if tc.compiler {
				fetchUses = nil
			}
			runCargoShim(t, dir, []string{"fetch"}, fetchUses, env...)
			runCargoShim(t, dir, []string{"build", "--offline"}, uses, env...)
			if full, shallow := clones(t, dir); full != 1 || shallow != 0 {
				t.Errorf("Cargo made %d full and %d shallow clones", full, shallow)
			}
			wantCommit(t, program, locked)
		})
	}
}

func TestCargoStubNeedsNoShallowClones(t *testing.T) {
	dir, locked := gitFixture(t, nil, func(dir string) string { return serveGit(t, dir, false) })
	program := filepath.Join(dir, "target/debug/app")
	if log := runCargoShim(t, dir, []string{"build"}, []string{program}, noProxy, "CARGO_NET_RETRY=0"); compiled(log) {
		t.Errorf("the shim compiled:\n%s", log)
	}
	wantCommit(t, program, locked)
}

// Only the questions of Cargo reach rustc. They go through the wrapper of the project.
func TestCargoFetchKeepsProjectWrapper(t *testing.T) {
	const wrapper = "#!/bin/sh\nenv | grep -E '^(BOMSCAN_SHIM_|RUSTC_BOOTSTRAP|CARGO_UNSTABLE_|CARGO_CACHE_)' >> \"$TEST_LOG\"\necho \"own $*\" >> \"$TEST_LOG\"\nexec \"$@\"\n"
	for _, args := range [][]string{{"fetch"}, {"fetch", "--target", "x86_64-unknown-linux-gnu"}, {"build", "--release"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			dir, _ := gitFixture(t, map[string]string{".test/own": wrapper, ".cargo/config.toml": "[build]\nrustc-wrapper = \".test/own\"\n"},
				func(dir string) string { return serveGit(t, dir, true) })
			log := runCargoShim(t, dir, args, []string{filepath.Join(dir, "target/release/app")}, noProxy)
			rustc, own := 0, 0
			for line := range strings.Lines(log) {
				if strings.HasSuffix(line, "-vV\n") {
					continue
				} else if strings.HasPrefix(line, "own ") {
					own++
				} else {
					rustc++
				}
			}
			if rustc != own || compiled(log) || leaked.MatchString(log) {
				t.Errorf("%d calls of rustc, %d of the wrapper:\n%s", rustc, own, log)
			}
			if _, shallow := clones(t, dir); cargoMinor(t) >= 80 && shallow != 1 {
				t.Errorf("Cargo made %d shallow clones", shallow)
			}
		})
	}
}

// A build with older stubs in its cache must not take them for new ones.
func TestCargoStubFormatHasItsOwnID(t *testing.T) {
	t.Chdir(t.TempDir())
	const commit = "1111111111111111111111111111111111111111"
	if err := os.WriteFile("Cargo.lock", []byte("source = \"git+https://example.org/fork#"+commit+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fork := crate{Name: "fork", Version: "0.3.0", Dir: "/home/git/checkouts/fork-0123/1111111"}
	program, err := programStub([]listedCrate{{crate: fork}}, fork)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("app", program, 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(readAuditPackages(t, "app"))
	want := map[string]string{
		"bomscan-stub-1": `[{"name":"fork","version":"0.3.0","source":"git","root":true}]`,
		"bomscan-stub-2": `[{"name":"fork","version":"0.3.0","source":"git","revision":"` + commit + `","root":true}]`,
	}[CargoStubID]
	if err != nil || string(got) != want {
		t.Errorf("%s lists %s, %v, want %s. Another format needs another ID", CargoStubID, got, err, want)
	}
}

func TestCratesEnv(t *testing.T) {
	cargoMinor(t)
	cargo, err := exec.LookPath("cargo")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, config string
		env          map[string]string
		cached       bool
	}{
		{name: "no configuration", cached: true},
		{name: "other setting", config: "[http]\ntimeout = 60\n[source.crates-io]\nreplace-with = \"mirror\"\n[source.mirror]\nregistry = \"sparse+https://example.org/\"\n", cached: true},
		{name: "no_proxy", env: map[string]string{"NO_PROXY": "localhost"}, cached: true},
		{name: "configured proxy", config: "[http]\nproxy = \"example.org:1\"\n"},
		{name: "configured CA", config: "[http]\ncainfo = \"ca.pem\"\n"},
		{name: "proxy of curl", env: map[string]string{"https_proxy": "http://example.org:1"}},
		{name: "proxy of Cargo", env: map[string]string{"CARGO_HTTP_PROXY": "http://example.org:1"}},
		{name: "directory of certificates", env: map[string]string{"SSL_CERT_DIR": "/certs"}},
		{name: "broken configuration", config: "[http\n"},
		{name: "no certificates", env: map[string]string{"SSL_CERT_FILE": ""}},
		{name: "cache is off", env: map[string]string{EnvCratesProxy: ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			project, state := t.TempDir(), t.TempDir()
			t.Chdir(project)
			if err := errors.Join(os.Mkdir(".cargo", 0o755), os.WriteFile(".cargo/config.toml", []byte(tc.config), 0o644), os.WriteFile("image.pem", []byte("of the image"), 0o644)); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "SSL_CERT_DIR"} {
				t.Setenv(name, "")
			}
			t.Setenv("CARGO_HOME", t.TempDir())
			t.Setenv("SSL_CERT_FILE", "image.pem")
			t.Setenv(EnvCratesProxy, "http://bomscan:token@127.0.0.1:1")
			t.Setenv(EnvCratesCert, "of the engine")
			for name, value := range tc.env {
				t.Setenv(name, value)
			}
			files := caFiles
			caFiles = nil
			defer func() { caFiles = files }()
			env := cratesEnv(cargo, []string{"fetch"}, state)
			if (env != nil) != tc.cached {
				t.Fatalf("variables = %v", env)
			}
			if !tc.cached {
				return
			}
			bundle, ok := strings.CutPrefix(env[1], "CARGO_HTTP_CAINFO="+state)
			data, err := os.ReadFile(state + bundle)
			if !ok || err != nil || string(data) != "of the image\nof the engine" || env[0] != "CARGO_HTTP_PROXY=http://bomscan:token@127.0.0.1:1" {
				t.Errorf("variables = %v with the certificates %q, %v", env, data, err)
			}
		})
	}
}

// An install can ignore Cargo.lock, and a vendored crate does not say its commit.
func TestProgramStubNamesOnlyTheCommitOfTheCrate(t *testing.T) {
	const first, second = "1111111111111111111111111111111111111111", "2222222222222222222222222222222222222222"
	entry := func(commit string) string {
		return "\n[[package]]\nname = \"fork\"\nversion = \"0.3.0\"\nsource = \"git+https://example.org/fork?rev=" + commit[:3] + "#" + commit + "\"\n"
	}
	for _, tc := range []struct{ name, lock, dir, want string }{
		{"checkout", entry(first), "/home/git/checkouts/fork-0123/1111111/crates/fork", first},
		{"shallow checkout", entry(first), "/home/git/checkouts/fork-0123-shallow/1111111", first},
		{"other commit", entry(first), "/home/git/checkouts/fork-0123/3333333", ""},
		{"two commits", entry(first) + entry(second), "/home/git/checkouts/fork-0123/2222222", second},
		{"vendored", entry(first), "/src/vendor/fork", ""},
		{"registry", entry(first), "/home/registry/src/index.crates.io-1949cf8c6b5b557f/fork-0.3.0", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(envCargoUnlocked, "1")
			t.Chdir(t.TempDir())
			if err := os.WriteFile("Cargo.lock", []byte("version = 4\n"+tc.lock), 0o644); err != nil {
				t.Fatal(err)
			}
			fork := crate{Name: "fork", Version: "0.3.0", Dir: tc.dir}
			data, err := programStub([]listedCrate{{crate: fork}}, fork)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile("app", data, 0o755); err != nil {
				t.Fatal(err)
			}
			if got := readAuditPackages(t, "app"); len(got) != 1 || got[0].Revision != tc.want {
				t.Errorf("packages = %+v, want commit %q", got, tc.want)
			}
		})
	}
}
