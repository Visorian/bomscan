package depcache

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGoProxyConfigNormalize(t *testing.T) {
	if (GoProxyConfig{}).Enabled() {
		t.Fatal("zero config must be disabled")
	}
	if _, err := (GoProxyConfig{Upstream: "https://proxy.golang.org"}).Normalize(); err == nil {
		t.Fatal("upstream without scope should fail")
	}
	for _, bad := range []GoProxyConfig{
		{Scope: "a", Upstream: "ftp://example.com"},
		{Scope: "a", Upstream: "https://user:s3cr3t-pass@example.com"},
		{Scope: "a", Upstream: "https://example.com?token=s3cr3t-tok"},
		{Scope: "a", Upstream: "https://example.com#frag"},
		{Scope: "a", Upstream: "://bad-url-s3cr3t"},
		{Scope: "a\x00b", Upstream: "https://example.com"},
	} {
		_, err := bad.Normalize()
		if err == nil {
			t.Fatalf("expected invalid config %+v to fail", bad)
		}
		if strings.Contains(err.Error(), "s3cr3t") {
			t.Fatalf("error echoed secret upstream value: %v", err)
		}
	}
	a, err := (GoProxyConfig{CacheRoot: "/tmp/c", Scope: "repo:org/a", Upstream: "https://proxy.golang.org/"}).Normalize()
	if err != nil {
		t.Fatal(err)
	}
	b, err := (GoProxyConfig{CacheRoot: "/tmp/c", Scope: "repo:org/b"}).Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if a.Upstream != DefaultGoProxyUpstream {
		t.Fatalf("normalized upstream = %q, want %q", a.Upstream, DefaultGoProxyUpstream)
	}
	if a.ScopeHash() == b.ScopeHash() || a.SnapshotKey() == b.SnapshotKey() {
		t.Fatalf("distinct scopes collided: a=%s b=%s", a.SnapshotKey(), b.SnapshotKey())
	}
}

func TestGoProxyCachingIsolationAuthAndCleanup(t *testing.T) {
	var upstreamHits atomic.Int64
	var listHits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/example.com/mod/@v/v1.0.0.info":
			upstreamHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Version":"v1.0.0","Time":"2026-01-01T00:00:00Z"}`))
		case "/example.com/mod/@v/v1.0.0.mod":
			upstreamHits.Add(1)
			_, _ = w.Write([]byte("module example.com/mod\n\ngo 1.24\n"))
		case "/example.com/mod/@v/v1.0.0.zip":
			upstreamHits.Add(1)
			_, _ = w.Write([]byte("fake-zip-bytes-v1"))
		case "/example.com/mod/@v/list":
			listHits.Add(1)
			_, _ = w.Write([]byte("v1.0.0\n"))
		case "/example.com/missing/@v/v0.0.1.info":
			upstreamHits.Add(1)
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	cacheRoot := t.TempDir()
	proxyA, err := StartGoProxy(t.Context(), GoProxyConfig{
		CacheRoot: cacheRoot,
		Scope:     "repo:org/alpha",
		Upstream:  upstream.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proxyA.Close()

	httpGet := func(url string) (int, string) {
		t.Helper()
		resp, err := http.Get(url)
		if err != nil {
			t.Fatalf("GET %s: %v", url, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	// Wrong or missing token is rejected with 403 even on loopback host network.
	if code, _ := httpGet("http://" + proxyA.Addr() + "/example.com/mod/@v/v1.0.0.info"); code != http.StatusForbidden {
		t.Fatalf("unauthenticated status = %d, want 403", code)
	}
	if code, _ := httpGet("http://" + proxyA.Addr() + "/wrongtoken/example.com/mod/@v/v1.0.0.info"); code != http.StatusForbidden {
		t.Fatalf("wrong token status = %d, want 403", code)
	}
	// /sumdb/ returns 404 so Go always verifies checksums directly against GOSUMDB.
	if code, _ := httpGet(proxyA.URL() + "/sumdb/sum.golang.org/supported"); code != http.StatusNotFound {
		t.Fatalf("/sumdb status = %d, want 404", code)
	}
	// Traversal, encoded slash, and query-string proxy paths are rejected.
	if code, _ := httpGet(proxyA.URL() + "/../etc/passwd"); code != http.StatusBadRequest && code != http.StatusNotFound {
		t.Fatalf("traversal status = %d, want 400 or 404", code)
	}
	if code, _ := httpGet(proxyA.URL() + "/example.com/mod/@v/v1%2f0.zip"); code != http.StatusBadRequest {
		t.Fatalf("encoded slash status = %d, want 400", code)
	}
	if code, _ := httpGet(proxyA.URL() + "/example.com/mod/@v/v1.0.0.zip?x=1"); code != http.StatusBadRequest {
		t.Fatalf("query string status = %d, want 400", code)
	}

	// First fetch of .zip hits upstream; second fetch hits Scope A disk cache.
	if code, body := httpGet(proxyA.URL() + "/example.com/mod/@v/v1.0.0.zip"); code != http.StatusOK || body != "fake-zip-bytes-v1" {
		t.Fatalf("first zip = (%d, %q)", code, body)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("upstream hits after first zip = %d, want 1", upstreamHits.Load())
	}
	if code, body := httpGet(proxyA.URL() + "/example.com/mod/@v/v1.0.0.zip"); code != http.StatusOK || body != "fake-zip-bytes-v1" {
		t.Fatalf("second zip = (%d, %q)", code, body)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("cached zip hit upstream: hits=%d, want 1", upstreamHits.Load())
	}

	// Mutable /@v/list always passes through and is not cached persistently.
	if code, _ := httpGet(proxyA.URL() + "/example.com/mod/@v/list"); code != http.StatusOK {
		t.Fatalf("list 1 status = %d", code)
	}
	if code, _ := httpGet(proxyA.URL() + "/example.com/mod/@v/list"); code != http.StatusOK {
		t.Fatalf("list 2 status = %d", code)
	}
	if listHits.Load() != 2 {
		t.Fatalf("list upstream hits = %d, want 2", listHits.Load())
	}

	// Non-200 responses are not cached.
	if code, _ := httpGet(proxyA.URL() + "/example.com/missing/@v/v0.0.1.info"); code != http.StatusNotFound {
		t.Fatalf("missing 1 status = %d", code)
	}
	if code, _ := httpGet(proxyA.URL() + "/example.com/missing/@v/v0.0.1.info"); code != http.StatusNotFound {
		t.Fatalf("missing 2 status = %d", code)
	}
	if upstreamHits.Load() != 3 {
		t.Fatalf("404 was unexpectedly cached: upstreamHits=%d, want 3", upstreamHits.Load())
	}

	// Corrupting the cached body on disk triggers self-healing re-fetch from upstream.
	objectsDir := filepath.Join((GoProxyConfig{CacheRoot: cacheRoot, Scope: "repo:org/alpha"}).ScopeDir(), "objects")
	entries, err := os.ReadDir(objectsDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".body") {
			if err := os.WriteFile(filepath.Join(objectsDir, e.Name()), []byte("tampered"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if code, body := httpGet(proxyA.URL() + "/example.com/mod/@v/v1.0.0.zip"); code != http.StatusOK || body != "fake-zip-bytes-v1" {
		t.Fatalf("re-fetched zip after corruption = (%d, %q)", code, body)
	}
	if upstreamHits.Load() != 4 {
		t.Fatalf("corrupted cache object did not re-fetch from upstream: hits=%d, want 4", upstreamHits.Load())
	}

	// Second trust scope is completely isolated on disk and must miss upstream.
	proxyB, err := StartGoProxy(t.Context(), GoProxyConfig{
		CacheRoot: cacheRoot,
		Scope:     "repo:org/beta",
		Upstream:  upstream.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proxyB.Close()
	if code, body := httpGet(proxyB.URL() + "/example.com/mod/@v/v1.0.0.zip"); code != http.StatusOK || body != "fake-zip-bytes-v1" {
		t.Fatalf("scope B zip = (%d, %q)", code, body)
	}
	if upstreamHits.Load() != 5 {
		t.Fatalf("scope B unexpectedly read scope A cache: hits=%d, want 5", upstreamHits.Load())
	}
}

func TestGoProxyCancellationStopsInFlightDownloadAndCleansUp(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("partial-"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		select {
		case <-started:
		default:
			close(started)
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer close(release)
	defer upstream.Close()

	cacheRoot := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	proxy, err := StartGoProxy(ctx, GoProxyConfig{
		CacheRoot: cacheRoot,
		Scope:     "repo:org/cancel",
		Upstream:  upstream.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := proxy.Addr()

	reqDone := make(chan error, 1)
	go func() {
		resp, err := http.Get(proxy.URL() + "/example.com/slow/@v/v1.0.0.zip")
		if err != nil {
			reqDone <- err
			return
		}
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		reqDone <- err
	}()

	<-started
	cancel()
	if err := proxy.Close(); err != nil {
		t.Fatalf("proxy.Close(): %v", err)
	}
	select {
	case <-reqDone:
	case <-time.After(5 * time.Second):
		t.Fatal("client request did not abort after proxy cancellation")
	}

	// Listener must be closed.
	if conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
		conn.Close()
		t.Fatal("proxy listener remained open after Close")
	}

	// No partial temporary files or published object may exist in objects/.
	objectsDir := filepath.Join((GoProxyConfig{CacheRoot: cacheRoot, Scope: "repo:org/cancel"}).ScopeDir(), "objects")
	entries, err := os.ReadDir(objectsDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("cancelled download left files in objects/: %v", entries)
	}
}

func makeTestModuleZip(t *testing.T, modPath, version string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	prefix := modPath + "@" + version + "/"
	files := map[string]string{
		prefix + "go.mod": "module " + modPath + "\n\ngo 1.24\n",
		prefix + "lib.go": "package lib\n\nconst Greeting = \"cached\"\n",
	}
	for name, content := range files {
		fw, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestGoToolchainCachingAndChecksumVerification(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go binary not on PATH")
	}
	const modPath = "example.com/lib"
	const modVer = "v1.0.0"
	modFile := "module " + modPath + "\n\ngo 1.24\n"
	infoFile := `{"Version":"v1.0.0","Time":"2026-01-01T00:00:00Z"}`
	zipBytes := makeTestModuleZip(t, modPath, modVer)

	var upstreamGets atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamGets.Add(1)
		switch r.URL.Path {
		case "/" + modPath + "/@v/" + modVer + ".info":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(infoFile))
		case "/" + modPath + "/@v/" + modVer + ".mod":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte(modFile))
		case "/" + modPath + "/@v/" + modVer + ".zip":
			w.Header().Set("Content-Type", "application/zip")
			_, _ = w.Write(zipBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	cacheRoot := t.TempDir()
	runGoMod := func(t *testing.T, proxyEnv, projectDir string, args ...string) (string, error) {
		t.Helper()
		gomodcache := t.TempDir()
		gocache := t.TempDir()
		cmd := exec.CommandContext(t.Context(), "go", args...)
		cmd.Dir = projectDir
		cmd.Env = append(os.Environ(),
			"GOPROXY="+proxyEnv,
			"GOSUMDB=off",
			"GOFLAGS=-modcacherw",
			"GOMODCACHE="+gomodcache,
			"GOCACHE="+gocache,
		)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// Build a minimal Go project referencing example.com/lib v1.0.0 and generate a valid go.sum.
	projDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(projDir, "go.mod"), []byte("module example.com/app\n\ngo 1.24\n\nrequire example.com/lib v1.0.0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(projDir, "main.go"), []byte("package main\n\nimport \"example.com/lib\"\n\nfunc main() { _ = lib.Greeting }\n"), 0o644)

	// 1. Prime Scope A via proxyA1 (tidy + download primes .info, .mod, and .zip).
	proxyA1, err := StartGoProxy(t.Context(), GoProxyConfig{CacheRoot: cacheRoot, Scope: "repo:org/app", Upstream: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := runGoMod(t, proxyA1.EnvValue(), projDir, "mod", "tidy"); err != nil {
		proxyA1.Close()
		t.Fatalf("prime go mod tidy failed: %v\n%s", err, out)
	}
	if out, err := runGoMod(t, proxyA1.EnvValue(), projDir, "mod", "download"); err != nil {
		proxyA1.Close()
		t.Fatalf("prime go mod download failed: %v\n%s", err, out)
	}
	_ = proxyA1.Close()
	afterPrime := upstreamGets.Load()
	if afterPrime == 0 {
		t.Fatal("expected prime build to fetch from upstream")
	}

	// 2. Second build in Scope A with a fresh GOMODCACHE hits local disk cache (0 new upstream gets!).
	proxyA2, err := StartGoProxy(t.Context(), GoProxyConfig{CacheRoot: cacheRoot, Scope: "repo:org/app", Upstream: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := runGoMod(t, proxyA2.EnvValue(), projDir, "mod", "download"); err != nil {
		proxyA2.Close()
		t.Fatalf("warm cached go mod download failed: %v\n%s", err, out)
	}
	if stats := proxyA2.Stats(); stats.Hits == 0 {
		proxyA2.Close()
		t.Fatalf("expected cache hits on repeat download, got %+v", stats)
	}
	_ = proxyA2.Close()
	if got := upstreamGets.Load(); got != afterPrime {
		t.Fatalf("repeat download hit upstream: got=%d, want=%d", got, afterPrime)
	}

	// 3. Tamper go.sum checksum with caching enabled: Go MUST reject the cached module zip with
	//    a checksum mismatch (preserving package-manager lockfile & checksum verification).
	badProjDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(badProjDir, "go.mod"), []byte("module example.com/app\n\ngo 1.24\n\nrequire example.com/lib v1.0.0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(badProjDir, "go.sum"), []byte("example.com/lib v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nexample.com/lib v1.0.0/go.mod h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"), 0o644)
	_ = os.WriteFile(filepath.Join(badProjDir, "main.go"), []byte("package main\n\nimport \"example.com/lib\"\n\nfunc main() { _ = lib.Greeting }\n"), 0o644)

	proxyA3, err := StartGoProxy(t.Context(), GoProxyConfig{CacheRoot: cacheRoot, Scope: "repo:org/app", Upstream: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer proxyA3.Close()
	out, err := runGoMod(t, proxyA3.EnvValue(), badProjDir, "mod", "download")
	if err == nil {
		t.Fatalf("expected go.sum checksum mismatch to fail with caching enabled; output:\n%s", out)
	}
	if !strings.Contains(out, "SECURITY ERROR") && !strings.Contains(out, "checksum mismatch") {
		t.Fatalf("unexpected error for tampered go.sum: %v\n%s", err, out)
	}
}

func TestGoProxyMutableQueriesNotCached(t *testing.T) {
	var mainCalls atomic.Int64
	var pinnedCalls atomic.Int64
	var rcCalls atomic.Int64
	var incompatCalls atomic.Int64

	var rcEscapedPath atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/example.com/mod/@v/main.info":
			n := mainCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_, _ = w.Write([]byte(`{"Version":"v0.0.0-20260101000000-aaaaaaaaaaaa","Time":"2026-01-01T00:00:00Z"}`))
			} else {
				_, _ = w.Write([]byte(`{"Version":"v0.0.0-20260202000000-bbbbbbbbbbbb","Time":"2026-02-02T00:00:00Z"}`))
			}
		case "/example.com/mod/@v/v1.info":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Version":"v1.2.3","Time":"2026-01-01T00:00:00Z"}`))
		case "/example.com/mod/@v/v1.2.3.info":
			pinnedCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Version":"v1.2.3","Time":"2026-01-01T00:00:00Z"}`))
		case "/example.com/mod/@v/v1.2.3-!r!c.1.info":
			rcCalls.Add(1)
			rcEscapedPath.Store(r.URL.EscapedPath())
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Version":"v1.2.3-RC.1","Time":"2026-01-01T00:00:00Z"}`))
		case "/example.com/mod/@v/v2.0.0+incompatible.info":
			incompatCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Version":"v2.0.0+incompatible","Time":"2026-01-01T00:00:00Z"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	proxy, err := StartGoProxy(t.Context(), GoProxyConfig{
		CacheRoot: t.TempDir(),
		Scope:     "repo:org/branch-test",
		Upstream:  upstream.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	get := func(p string) string {
		t.Helper()
		resp, err := http.Get(proxy.URL() + p)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d body=%s", p, resp.StatusCode, b)
		}
		return string(b)
	}

	// Mutable branch resolution (@v/main.info) must NEVER be cached across calls.
	first := get("/example.com/mod/@v/main.info")
	second := get("/example.com/mod/@v/main.info")
	if !strings.Contains(first, "aaaaaaaaaaaa") || !strings.Contains(second, "bbbbbbbbbbbb") {
		t.Fatalf("branch resolution cached stale commit: first=%s second=%s", first, second)
	}
	if mainCalls.Load() != 2 {
		t.Fatalf("main.info upstream calls = %d, want 2", mainCalls.Load())
	}

	// Non-canonical major-only query (@v/v1.info) must pass through without caching.
	_ = get("/example.com/mod/@v/v1.info")
	_ = get("/example.com/mod/@v/v1.info")

	// Canonical versions (standard, !-escaped uppercase prerelease, +incompatible) MUST hit cache.
	_ = get("/example.com/mod/@v/v1.2.3.info")
	_ = get("/example.com/mod/@v/v1.2.3.info")
	if pinnedCalls.Load() != 1 {
		t.Fatalf("canonical v1.2.3.info upstream calls = %d, want 1", pinnedCalls.Load())
	}
	// Real Go client wire spelling percent-encodes '!' as '%21'; classify the
	// URL-decoded version segment while forwarding the escaped path verbatim.
	_ = get("/example.com/mod/@v/v1.2.3-%21r%21c.1.info")
	_ = get("/example.com/mod/@v/v1.2.3-%21r%21c.1.info")
	_ = get("/example.com/mod/@v/v1.2.3-!r!c.1.info")
	if rcCalls.Load() != 1 {
		t.Fatalf("escaped prerelease upstream calls = %d, want 1", rcCalls.Load())
	}
	if got, _ := rcEscapedPath.Load().(string); got != "/example.com/mod/@v/v1.2.3-%21r%21c.1.info" {
		t.Fatalf("upstream escaped path = %q, want %%21 wire spelling", got)
	}
	_ = get("/example.com/mod/@v/v2.0.0+incompatible.info")
	_ = get("/example.com/mod/@v/v2.0.0+incompatible.info")
	if incompatCalls.Load() != 1 {
		t.Fatalf("+incompatible upstream calls = %d, want 1", incompatCalls.Load())
	}
}

func TestGoProxyRedirectPolicy(t *testing.T) {
	// Secondary HTTPS storage host (allowed redirect from HTTPS upstream).
	var httpsStorageHits atomic.Int64
	httpsStorage := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpsStorageHits.Add(1)
		_, _ = w.Write([]byte("https-storage-zip"))
	}))
	defer httpsStorage.Close()

	// Plaintext HTTP target (forbidden downgrade from HTTPS upstream).
	var httpTargetHits atomic.Int64
	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpTargetHits.Add(1)
		_, _ = w.Write([]byte("plaintext-downgrade-zip"))
	}))
	defer httpTarget.Close()

	const signedQueryMarker = "signed-url-secret-token-xyz"
	httpsUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/example.com/ok/@v/v1.0.0.zip":
			http.Redirect(w, r, httpsStorage.URL+"/blob.zip", http.StatusFound)
		case "/example.com/downgrade/@v/v1.0.0.zip":
			http.Redirect(w, r, httpTarget.URL+"/blob.zip?sig="+signedQueryMarker, http.StatusFound)
		case "/example.com/downgrade/@v/main.info":
			http.Redirect(w, r, httpTarget.URL+"/main.info?sig="+signedQueryMarker, http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer httpsUpstream.Close()

	// Trust both test TLS servers' certificates on the proxy transport.
	pool := x509.NewCertPool()
	pool.AddCert(httpsUpstream.Certificate())
	pool.AddCert(httpsStorage.Certificate())
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool},
	}

	proxy, err := startGoProxyWithTransport(t.Context(), GoProxyConfig{
		CacheRoot: t.TempDir(),
		Scope:     "repo:org/redirect-test",
		Upstream:  httpsUpstream.URL,
	}, tr)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	// 1. HTTPS -> HTTPS redirect to storage host succeeds and caches.
	resp, err := http.Get(proxy.URL() + "/example.com/ok/@v/v1.0.0.zip")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "https-storage-zip" {
		t.Fatalf("https->https redirect = (%d, %q), want (200, https-storage-zip)", resp.StatusCode, body)
	}
	// Repeat hits local cache without hitting storage again.
	resp2, err := http.Get(proxy.URL() + "/example.com/ok/@v/v1.0.0.zip")
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if httpsStorageHits.Load() != 1 {
		t.Fatalf("https storage hits = %d, want 1", httpsStorageHits.Load())
	}

	// 2. HTTPS -> HTTP downgrade redirect is rejected on both cached and passthrough
	//    paths, never contacts plaintext target, and never echoes signed redirect URLs.
	for _, p := range []string{
		"/example.com/downgrade/@v/v1.0.0.zip",
		"/example.com/downgrade/@v/main.info",
	} {
		badResp, err := http.Get(proxy.URL() + p)
		if err != nil {
			t.Fatal(err)
		}
		badBody, _ := io.ReadAll(badResp.Body)
		badResp.Body.Close()
		if badResp.StatusCode != http.StatusBadGateway {
			t.Fatalf("GET %s https->http downgrade status = %d, want 502", p, badResp.StatusCode)
		}
		if strings.Contains(string(badBody), signedQueryMarker) || strings.Contains(string(badBody), httpTarget.URL) {
			t.Fatalf("GET %s 502 body leaked rejected redirect URL: %q", p, string(badBody))
		}
	}
	if httpTargetHits.Load() != 0 {
		t.Fatalf("plaintext downgrade target was contacted %d times, want 0", httpTargetHits.Load())
	}
}
