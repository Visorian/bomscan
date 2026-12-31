//go:build linux

package shim

import (
	"bytes"
	"os"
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
