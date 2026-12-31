package depcache

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCratesConfig(t *testing.T) {
	if (CratesConfig{}).Enabled() || (CratesConfig{}).SnapshotKey() != "" {
		t.Fatal("zero config must be disabled")
	}
	if _, err := (CratesConfig{Upstream: DefaultCratesUpstream}).Normalize(); err == nil || !strings.Contains(err.Error(), "dep-cache crates upstream") {
		t.Fatalf("upstream without scope: %v", err)
	}
	keys := make(map[string]bool)
	for _, c := range []CratesConfig{
		{CacheRoot: "/tmp/c", Scope: "repo:org/a"},
		{CacheRoot: "/tmp/c", Scope: "repo:org/b"},
		{CacheRoot: "/tmp/c", Scope: "repo:org/a", Upstream: "https://index.example.test"},
	} {
		norm, err := c.Normalize()
		if err != nil {
			t.Fatal(err)
		}
		keys[norm.SnapshotKey()] = true
	}
	norm, err := (CratesConfig{CacheRoot: "/other", Scope: " repo:org/a ", Upstream: DefaultCratesUpstream + "/"}).Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 3 || !keys[norm.SnapshotKey()] {
		t.Fatalf("snapshot keys %v must differ by scope and upstream only, got %q", keys, norm.SnapshotKey())
	}
	if goKey := GoProxyConfig(norm).SnapshotKey(); keys[goKey] {
		t.Fatalf("snapshot key %q is shared with the Go module cache", goKey)
	}
}

func TestCrateURL(t *testing.T) {
	sum := strings.Repeat("0", 64)
	for _, test := range []struct{ dl, name, want string }{
		{"https://static.example.test/crates", "itoa", "https://static.example.test/crates/itoa/1.0.0/download"},
		{"https://e.test/{prefix}/{crate}-{version}.crate", "Itoa", "https://e.test/It/oa/Itoa-1.0.0.crate"},
		{"https://e.test/{lowerprefix}/{sha256-checksum}", "Itoa", "https://e.test/it/oa/" + sum},
		{"https://e.test/{prefix}/{crate}", "a", "https://e.test/1/a"},
		{"https://e.test/{prefix}/{crate}", "cc", "https://e.test/2/cc"},
		{"https://e.test/{prefix}/{crate}", "syn", "https://e.test/3/s/syn"},
	} {
		if got := crateURL(test.dl, test.name, "1.0.0", sum); got != test.want {
			t.Errorf("crateURL(%q, %q) = %q, want %q", test.dl, test.name, got, test.want)
		}
	}
}

// testRegistry is a sparse registry with the crate lib 1.0.0.
type testRegistry struct {
	*httptest.Server
	crate     []byte
	checksum  string
	broken    atomic.Bool
	downloads atomic.Int64
	index     atomic.Int64
}

func newTestRegistry(t *testing.T) *testRegistry {
	return startTestRegistry(t, httptest.NewServer)
}

func startTestRegistry(t *testing.T, start func(http.Handler) *httptest.Server) *testRegistry {
	t.Helper()
	var crate bytes.Buffer
	gz := gzip.NewWriter(&crate)
	tw := tar.NewWriter(gz)
	for name, content := range map[string]string{
		"lib-1.0.0/Cargo.toml": "[package]\nname = \"lib\"\nversion = \"1.0.0\"\nedition = \"2021\"\n",
		"lib-1.0.0/src/lib.rs": "pub const GREETING: &str = \"cached\";\n",
	} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(crate.Bytes())
	r := &testRegistry{crate: crate.Bytes(), checksum: hex.EncodeToString(sum[:])}
	r.Server = start(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/config.json":
			fmt.Fprintf(w, `{"dl": %q, "api": "https://api.example.test"}`, r.URL+"/dl")
		case "/3/l/lib":
			r.index.Add(1)
			w.Header().Set("ETag", `"index-1"`)
			if req.Header.Get("If-None-Match") == `"index-1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			fmt.Fprintf(w, `{"name":"lib","vers":"1.0.0","deps":[],"cksum":%q,"features":{},"yanked":false}`+"\n", r.checksum)
		case "/dl/lib/1.0.0/download":
			r.downloads.Add(1)
			if r.broken.Load() {
				_, _ = w.Write([]byte("other bytes"))
				return
			}
			_, _ = w.Write(r.crate)
		default:
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *testRegistry) proxy(t *testing.T, cacheRoot, scope string) *CratesProxy {
	t.Helper()
	proxy, err := StartCratesProxy(t.Context(), CratesConfig{CacheRoot: cacheRoot, Scope: scope, Upstream: r.URL})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close() })
	return proxy
}

func storedObjects(t *testing.T, cacheRoot, scope string) []string {
	t.Helper()
	objects, err := filepath.Glob(filepath.Join((CratesConfig{CacheRoot: cacheRoot, Scope: scope}).ScopeDir(), "objects", "*"))
	if err != nil {
		t.Fatal(err)
	}
	return objects
}

func (p *CratesProxy) client(token string) *http.Client {
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(p.Certificate()))
	proxyURL := &url.URL{Scheme: "http", Host: p.addr}
	if token != "" {
		proxyURL.User = url.UserPassword(cratesUser, token)
	}
	return &http.Client{Transport: &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		TLSClientConfig:   &tls.Config{RootCAs: roots},
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
	}}
}

func TestCratesProxyCachingAndIsolation(t *testing.T) {
	registry := newTestRegistry(t)
	cacheRoot := t.TempDir()
	proxy := registry.proxy(t, cacheRoot, "repo:org/alpha")
	get := func(p *CratesProxy, url string, header ...string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(header) == 2 {
			req.Header.Set(header[0], header[1])
		}
		resp, err := p.client(p.token).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.ProtoMajor != 2 {
			t.Errorf("%s has the protocol %s", url, resp.Proto)
		}
		return resp.StatusCode, string(body)
	}
	const crate = "https://static.crates.io/crates/lib/1.0.0/download"
	download := func(p *CratesProxy, wantDownloads int64) {
		t.Helper()
		if code, body := get(p, crate); code != http.StatusOK || body != string(registry.crate) {
			t.Fatalf("crate = (%d, %d bytes)", code, len(body))
		}
		if got := registry.downloads.Load(); got != wantDownloads {
			t.Fatalf("upstream downloads = %d, want %d", got, wantDownloads)
		}
	}

	download(proxy, 1)
	download(proxy, 1)
	registry.index.Store(0)
	if code, body := get(proxy, "https://index.crates.io/config.json"); code != http.StatusOK || !strings.Contains(body, `"dl":"https://static.crates.io/crates"`) || !strings.Contains(body, "https://api.example.test") {
		t.Fatalf("config.json = (%d, %s)", code, body)
	}

	// The index passes through with its validators and never reaches the disk.
	for range 2 {
		if code, body := get(proxy, "https://index.crates.io/3/l/lib"); code != http.StatusOK || !strings.Contains(body, registry.checksum) {
			t.Fatalf("index = (%d, %s)", code, body)
		}
	}
	if code, _ := get(proxy, "https://index.crates.io/3/l/lib", "If-None-Match", `"index-1"`); code != http.StatusNotModified {
		t.Fatalf("index with a current ETag = %d, want 304", code)
	}
	if got := registry.index.Load(); got != 3 {
		t.Fatalf("index requests upstream = %d, want 3", got)
	}
	objects := storedObjects(t, cacheRoot, "repo:org/alpha")
	if len(objects) != 2 || !strings.HasSuffix(objects[0], ".body") || !strings.HasSuffix(objects[1], ".sha256") {
		t.Fatalf("stored objects = %v, want only the crate and its checksum", objects)
	}

	if err := os.WriteFile(objects[0], []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	download(proxy, 2)
	download(proxy, 2)

	// Another scope shares nothing.
	download(registry.proxy(t, cacheRoot, "repo:org/beta"), 3)

	// The client gets a crate that does not match the index, but nobody else does.
	registry.broken.Store(true)
	gamma := registry.proxy(t, cacheRoot, "repo:org/gamma")
	for _, checksum := range []string{registry.checksum, ""} {
		registry.checksum = checksum
		if code, body := get(gamma, crate); code != http.StatusOK || body != "other bytes" {
			t.Fatalf("mismatching crate = (%d, %q)", code, body)
		}
		if objects := storedObjects(t, cacheRoot, "repo:org/gamma"); len(objects) != 0 {
			t.Fatalf("crate was stored for the checksum %q: %v", checksum, objects)
		}
	}
}

// Whoever gets the certificate of a build cannot use it for other hosts.
func TestCratesCertificate(t *testing.T) {
	proxy := newTestRegistry(t).proxy(t, t.TempDir(), "repo:org/app")
	block, _ := pem.Decode([]byte(proxy.Certificate()))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.IsCA || cert.KeyUsage != x509.KeyUsageDigitalSignature || !slices.Equal(cert.DNSNames, []string{"index.crates.io", "static.crates.io"}) {
		t.Errorf("the certificate is for %v, usage %v, CA %t", cert.DNSNames, cert.KeyUsage, cert.IsCA)
	}
	if other := newTestRegistry(t).proxy(t, t.TempDir(), "repo:org/app"); other.Certificate() == proxy.Certificate() {
		t.Error("two builds have the same certificate")
	}
}

func TestCratesProxyPassesOtherTrafficThrough(t *testing.T) {
	var requests atomic.Int64
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Reply", "kept")
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, "%s %s auth=%q proxy=%q via=%q body=%s", r.Method, r.RequestURI, r.Header.Get("Authorization"),
			r.Header.Get("Proxy-Authorization"), r.Header.Get("X-Forwarded-For"), body)
	})
	plain, secure := httptest.NewServer(echo), httptest.NewTLSServer(echo)
	defer plain.Close()
	defer secure.Close()
	cacheRoot := t.TempDir()
	registry := newTestRegistry(t)
	proxy := registry.proxy(t, cacheRoot, "repo:org/app")

	for _, token := range []string{"", "wrong", proxy.token[1:]} {
		client := proxy.client(token)
		resp, err := client.Get(plain.URL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("GET with token %q = %d, want 403", token, resp.StatusCode)
		}
		for _, target := range []string{"https://index.crates.io/3/l/lib", secure.URL} {
			if resp, err := client.Get(target); err == nil || !strings.Contains(err.Error(), "Forbidden") {
				t.Errorf("CONNECT to %s with token %q = (%v, %v), want 403", target, token, resp, err)
			}
		}
	}
	if got := requests.Load() + registry.index.Load(); got != 0 {
		t.Fatalf("%d requests without the token reached a server", got)
	}

	client := proxy.client(proxy.token)
	client.Transport.(*http.Transport).TLSClientConfig.RootCAs.AddCert(secure.Certificate())
	client.Transport.(*http.Transport).ForceAttemptHTTP2 = false
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, server := range []*httptest.Server{plain, secure} {
		req, err := http.NewRequest(http.MethodPost, server.URL+"/git%2Fpack?a=1;b", strings.NewReader("payload"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "private")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		want := `POST /git%2Fpack?a=1;b auth="private" proxy="" via="" body=payload`
		if err != nil || resp.StatusCode != http.StatusAccepted || resp.Header.Get("X-Reply") != "kept" || string(body) != want {
			t.Fatalf("POST %s = (%d, %q, %v), want %q", server.URL, resp.StatusCode, body, err, want)
		}
		if resp, err = client.Get(server.URL + "/redirect"); err != nil || resp.StatusCode != http.StatusFound {
			t.Fatalf("redirect from %s = (%v, %v), want 302", server.URL, resp, err)
		}
		resp.Body.Close()
	}
	if objects := storedObjects(t, cacheRoot, "repo:org/app"); len(objects) != 0 {
		t.Fatalf("other traffic was stored: %v", objects)
	}

	// An open tunnel does not outlive the proxy.
	conn, err := net.Dial("tcp", proxy.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	credentials := base64.StdEncoding.EncodeToString([]byte(cratesUser + ":" + proxy.token))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Basic %s\r\n\r\n", secure.Listener.Addr(), credentials)
	reply := make([]byte, len("HTTP/1.1 200"))
	if _, err := io.ReadFull(conn, reply); err != nil || string(reply) != "HTTP/1.1 200" {
		t.Fatalf("CONNECT = (%q, %v)", reply, err)
	}
	if err := proxy.Close(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, conn); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("tunnel stayed open after Close")
	}
}

func TestCargoThroughCratesProxy(t *testing.T) {
	cargo, err := exec.LookPath("cargo")
	if err != nil {
		t.Skip("cargo binary not on PATH")
	}
	if _, err := exec.LookPath("rustc"); err != nil {
		t.Skip("rustc binary not on PATH")
	}
	registry, private := newTestRegistry(t), startTestRegistry(t, httptest.NewTLSServer)
	cacheRoot := t.TempDir()
	const id = "registry+https://github.com/rust-lang/crates.io-index"
	lock := `version = 3

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "lib",
]

[[package]]
name = "lib"
version = "1.0.0"
source = "` + id + `"
checksum = "` + registry.checksum + `"
`
	const manifest = "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib = \"1\"\n"
	project := t.TempDir()
	writeFiles(t, project, map[string]string{
		"Cargo.toml":  manifest,
		"Cargo.lock":  lock,
		"src/main.rs": "fn main() {}\n",
	})
	// Each call has its own proxy, like a RUN of a later build.
	run := func(home, scope string, args ...string) (string, error) {
		t.Helper()
		proxy := registry.proxy(t, cacheRoot, scope)
		defer proxy.Close()
		bundle := filepath.Join(t.TempDir(), "ca.pem")
		certificates := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: private.Certificate().Raw})
		if err := os.WriteFile(bundle, append(certificates, proxy.Certificate()...), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), cargo, args...)
		cmd.Dir = project
		cmd.Env = append(os.Environ(), "CARGO_HOME="+home, "CARGO_NET_RETRY=0", "CARGO_HTTP_PROXY="+proxy.URL(), "CARGO_HTTP_CAINFO="+bundle,
			"GIT_SSL_CAINFO="+bundle) // Since 1.101, Cargo starts git, which does not use the proxy.
		out, err := cmd.CombinedOutput()
		for _, root := range []string{home, project} {
			if walkErr := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
				if err != nil || entry.IsDir() {
					return err
				}
				data, err := os.ReadFile(path)
				if bytes.Contains(data, []byte(proxy.token)) || bytes.Contains(data, []byte(proxy.addr)) {
					t.Errorf("%s holds the address or token", path)
				}
				return err
			}); walkErr != nil {
				t.Fatal(walkErr)
			}
		}
		return string(out), err
	}

	for range 2 {
		home := t.TempDir()
		if out, err := run(home, "repo:org/app", "fetch", "--locked"); err != nil {
			t.Fatalf("cargo fetch: %v\n%s", err, out)
		}
		if index, err := filepath.Glob(filepath.Join(home, "registry/index/*")); err != nil || len(index) != 1 || !strings.HasPrefix(filepath.Base(index[0]), "index.crates.io-") {
			t.Fatalf("registries = %v, %v, want that of crates.io", index, err)
		}
		out, err := run(home, "repo:org/app", "metadata", "--format-version", "1", "--offline", "--locked")
		if err != nil || !strings.Contains(out, `"id":"`+id+`#lib@1.0.0"`) && !strings.Contains(out, `"id":"lib 1.0.0 (`+id+`)"`) {
			t.Fatalf("cargo metadata --offline: %v\n%s", err, out)
		}
		if got := registry.downloads.Load(); got != 1 {
			t.Fatalf("upstream downloads = %d, want 1", got)
		}
	}
	if got, err := os.ReadFile(filepath.Join(project, "Cargo.lock")); err != nil || string(got) != lock {
		t.Fatalf("Cargo.lock changed: %v\n%s", err, got)
	}

	// A private registry and a Git host keep their own certificate.
	repository := filepath.Join(t.TempDir(), "dep")
	writeFiles(t, repository, map[string]string{"Cargo.toml": "[package]\nname = \"dep\"\nversion = \"0.1.0\"\n", "src/lib.rs": ""})
	for _, args := range [][]string{{"init", "-q"}, {"add", "."}, {"-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false", "commit", "-qm", "t"}} {
		if out, err := exec.Command("git", append([]string{"-C", repository}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	gitPath, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Fatal(err)
	}
	gitHost := httptest.NewTLSServer(&cgi.Handler{
		Path: filepath.Join(strings.TrimSpace(string(gitPath)), "git-http-backend"),
		Env:  []string{"GIT_PROJECT_ROOT=" + filepath.Dir(repository), "GIT_HTTP_EXPORT_ALL=1"},
	})
	defer gitHost.Close()
	writeFiles(t, project, map[string]string{
		".cargo/config.toml": fmt.Sprintf("[registries.private]\nindex = %q\n", "sparse+"+private.URL+"/"),
		"Cargo.toml": "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib = { version = \"1\", registry = \"private\" }\n" +
			fmt.Sprintf("dep = { git = %q }\n", gitHost.URL+"/dep"),
	})
	if out, err := run(t.TempDir(), "repo:org/app", "fetch"); err != nil {
		t.Fatalf("cargo fetch from a private registry and a Git host: %v\n%s", err, out)
	}
	if got := private.downloads.Load(); got != 1 {
		t.Fatalf("downloads from the private registry = %d, want 1", got)
	}
	writeFiles(t, project, map[string]string{"Cargo.toml": manifest, "Cargo.lock": lock})

	registry.broken.Store(true)
	if out, err := run(t.TempDir(), "repo:org/other", "fetch", "--locked"); err == nil || !strings.Contains(out, "failed to verify the checksum of `lib v1.0.0") {
		t.Fatalf("cargo accepted a crate that does not match the index: %v\n%s", err, out)
	}
	if objects := storedObjects(t, cacheRoot, "repo:org/other"); len(objects) != 0 {
		t.Fatalf("mismatching crate was stored: %v", objects)
	}
}

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		file := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
