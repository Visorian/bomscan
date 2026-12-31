//go:build linux

package shim

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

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
