//go:build linux

package shim

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	// EnvCratesProxy is the URL of the engine's crates.io cache, if there is one.
	EnvCratesProxy = "BOMSCAN_SHIM_CRATES_PROXY"
	// EnvCratesCert is the PEM certificate that Cargo has to trust for it.
	EnvCratesCert = "BOMSCAN_SHIM_CRATES_CERT"
	// EnvCompile is set if the Cargo shim is only there for that cache.
	EnvCompile = "BOMSCAN_SHIM_COMPILE"
)

var (
	ownSettings    = []string{"cargo_http_proxy", "cargo_http_cainfo", "http_proxy", "https_proxy", "all_proxy", "ssl_cert_dir"}
	configuredHTTP = regexp.MustCompile(`(?m)^http\.(proxy|cainfo) = `)
	// caFiles are the places where Cargo and curl look for certificates.
	caFiles = []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem"}
)

// cratesEnv returns the variables that send the downloads of Cargo and its children
// through the crates.io cache, unless the user has an own proxy or CA. It writes the
// certificates to dir, which must not be part of the image.
func cratesEnv(realCargo string, args []string, dir string) []string {
	proxy := os.Getenv(EnvCratesProxy)
	if proxy == "" || len(args) == 0 || slices.ContainsFunc(os.Environ(), func(entry string) bool {
		name, value, _ := strings.Cut(entry, "=")
		return value != "" && slices.Contains(ownSettings, strings.ToLower(name))
	}) {
		return nil
	}
	config, err := cargoQuery(realCargo, args, "config", "get", "http").CombinedOutput()
	if err != nil && !bytes.Contains(config, []byte("`http` is not set")) || configuredHTTP.Match(config) {
		return nil
	}
	for _, name := range append([]string{os.Getenv("SSL_CERT_FILE")}, caFiles...) {
		// The option replaces the certificates of the image.
		certificates, err := os.ReadFile(name)
		if err != nil || len(certificates) == 0 {
			continue
		}
		file, err := os.CreateTemp(dir, "ca-")
		if err != nil {
			return nil
		}
		_, err = file.Write(append(certificates, "\n"+os.Getenv(EnvCratesCert)...))
		if file.Close() != nil || err != nil {
			return nil
		}
		return []string{"CARGO_HTTP_PROXY=" + proxy, "CARGO_HTTP_CAINFO=" + file.Name()}
	}
	return nil
}

// shallowGitEnv makes Cargo download only the locked commit of a Git repository.
// Stable versions take unstable settings only with RUSTC_BOOTSTRAP.
var shallowGitEnv = []string{"CARGO_UNSTABLE_GIT_SHALLOW_DEPS=true", "RUSTC_BOOTSTRAP=1"}

// allowsShallowGit reports whether a call that compiles nothing can use shallowGitEnv.
// Cargo keeps shallow clones apart, and an offline build finds only one of the two kinds.
func allowsShallowGit(realCargo string, args []string) bool {
	if slices.ContainsFunc(os.Environ(), func(entry string) bool {
		return strings.HasPrefix(entry, "RUSTC_BOOTSTRAP=") || strings.HasPrefix(entry, "CARGO_UNSTABLE_")
	}) {
		return false
	}
	question := []string{"locate-project", "--workspace", "--message-format", "plain"}
	if manifest := flagValue(args, "--manifest-path"); manifest != "" {
		question = append(question, "--manifest-path", manifest)
	}
	manifest, err := cargoQuery(realCargo, args, question...).Output()
	if err != nil {
		return false
	}
	lock, err := os.ReadFile(filepath.Join(filepath.Dir(string(manifest)), "Cargo.lock"))
	// Cargo cannot make a shallow clone of a local repository.
	if err != nil || !bytes.Contains(lock, []byte("\nsource = \"git+")) || bytes.Contains(lock, []byte("\nsource = \"git+file:")) {
		return false
	}
	full, shallow := gitClones()
	return full == 0 && (shallow > 0 || cargoQuery(realCargo, args, "config", "get", "unstable").Run() != nil)
}

// gitClones counts the repositories in CARGO_HOME.
func gitClones() (full, shallow int) {
	clones, _ := os.ReadDir(filepath.Join(cargoHome(), "git/db"))
	for _, clone := range clones {
		if strings.HasSuffix(clone.Name(), "-shallow") {
			shallow++
		} else {
			full++
		}
	}
	return full, shallow
}
