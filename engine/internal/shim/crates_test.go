//go:build linux

package shim

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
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
