// Package depcache provides opt-in, trust-scope-isolated local read-through
// dependency caches for cold container builds without BuildKit cache mounts.
package depcache

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Visorian/bomscan/engine/internal/cachefs"
)

const (
	// DefaultGoProxyUpstream is the standard Go module proxy used when no custom
	// upstream URL is configured.
	DefaultGoProxyUpstream = "https://proxy.golang.org"

	// maxCachedArtifactBytes bounds any single cached response (512 MiB).
	maxCachedArtifactBytes = 512 << 20
)

// GoProxyConfig configures an opt-in per-build local read-through Go module proxy.
// A zero or empty Scope disables caching completely.
type GoProxyConfig struct {
	CacheRoot string
	Scope     string
	Upstream  string
}

// Enabled reports whether read-through Go module caching is active.
func (c GoProxyConfig) Enabled() bool {
	return strings.TrimSpace(c.Scope) != ""
}

// Normalize validates and canonicalizes c. When Scope is empty (disabled),
// setting Upstream returns an error so misconfiguration fails fast.
func (c GoProxyConfig) Normalize() (GoProxyConfig, error) {
	return c.normalize("goproxy", DefaultGoProxyUpstream)
}

func (c GoProxyConfig) normalize(kind, defaultUpstream string) (GoProxyConfig, error) {
	scope := strings.TrimSpace(c.Scope)
	upstream := strings.TrimSpace(c.Upstream)
	if scope == "" {
		if upstream != "" {
			return GoProxyConfig{}, fmt.Errorf("dep-cache %s upstream requires a non-empty trust scope", kind)
		}
		return GoProxyConfig{}, nil
	}
	if strings.ContainsRune(scope, 0) {
		return GoProxyConfig{}, fmt.Errorf("dep-cache %s scope must not contain NUL bytes", kind)
	}
	if upstream == "" {
		upstream = defaultUpstream
	}
	parsed, err := url.Parse(upstream)
	if err != nil {
		return GoProxyConfig{}, fmt.Errorf("dep-cache %s upstream must be a valid http or https URL", kind)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return GoProxyConfig{}, fmt.Errorf("dep-cache %s upstream must be an http or https URL with a host", kind)
	}
	if parsed.User != nil {
		return GoProxyConfig{}, fmt.Errorf("dep-cache %s upstream must not embed credentials", kind)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return GoProxyConfig{}, fmt.Errorf("dep-cache %s upstream must not include query or fragment", kind)
	}
	normalizedUpstream := strings.TrimRight(parsed.String(), "/")
	return GoProxyConfig{
		CacheRoot: c.CacheRoot,
		Scope:     scope,
		Upstream:  normalizedUpstream,
	}, nil
}

// ScopeHash returns the hex SHA-256 identifying the trust scope on disk.
func (c GoProxyConfig) ScopeHash() string {
	h := sha256.Sum256([]byte(c.Scope))
	return hex.EncodeToString(h[:])
}

// SnapshotKey returns the stable logical cache identifier included in affected
// RUN snapshot keys. It intentionally excludes ephemeral per-build ports/tokens.
func (c GoProxyConfig) SnapshotKey() string {
	if !c.Enabled() {
		return ""
	}
	upstream := c.Upstream
	if upstream == "" {
		upstream = DefaultGoProxyUpstream
	}
	return "dep-cache:goproxy:v1:" + c.ScopeHash() + ":" + upstream
}

// ScopeDir returns the isolated persistent cache directory for c's trust scope.
func (c GoProxyConfig) ScopeDir() string {
	return filepath.Join(c.CacheRoot, "dep-cache", "goproxy", c.ScopeHash())
}

// Stats reports request counts observed by one per-build proxy instance.
type Stats struct {
	Hits         int64
	Misses       int64
	Passthroughs int64
	AuthFailures int64
}

// GoProxy is a per-build loopback read-through HTTP cache implementing the Go
// module proxy protocol with a per-build 256-bit secret path token.
type GoProxy struct {
	*proxy
}

// proxy is the loopback server and object store of one scope. handle has to
// authenticate each request.
type proxy struct {
	upstream string
	scopeDir string
	handle   http.HandlerFunc
	token    string
	addr     string
	ctx      context.Context
	cancel   context.CancelFunc
	client   *http.Client
	server   *http.Server
	ln       net.Listener
	mu       sync.RWMutex
	closed   bool
	wg       sync.WaitGroup
	serveEnd chan struct{}

	hits         atomic.Int64
	misses       atomic.Int64
	passthroughs atomic.Int64
	authFailures atomic.Int64

	closeOnce sync.Once
	closeErr  error
}

// StartGoProxy creates an isolated scope cache directory and starts an ephemeral
// 127.0.0.1 HTTP read-through Go module proxy bound to ctx's lifetime.
func StartGoProxy(ctx context.Context, cfg GoProxyConfig) (*GoProxy, error) {
	return startGoProxyWithTransport(ctx, cfg, newTransport())
}

func newTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}
}

func startGoProxyWithTransport(ctx context.Context, cfg GoProxyConfig, transport http.RoundTripper) (*GoProxy, error) {
	norm, err := cfg.Normalize()
	if err != nil {
		return nil, err
	}
	if !norm.Enabled() {
		return nil, fmt.Errorf("cannot start disabled GoProxy")
	}
	if norm.CacheRoot == "" {
		return nil, fmt.Errorf("dep-cache goproxy requires a cache root")
	}
	p, err := newProxy(ctx, norm.ScopeDir(), norm.Upstream, transport)
	if err != nil {
		return nil, err
	}
	p.handle = p.serveGoProxy
	p.start()
	return &GoProxy{p}, nil
}

func newProxy(ctx context.Context, scopeDir, upstream string, transport http.RoundTripper) (*proxy, error) {
	for _, sub := range []string{"objects", "locks"} {
		if err := os.MkdirAll(filepath.Join(scopeDir, sub), 0700); err != nil {
			return nil, fmt.Errorf("create dep-cache directory: %w", err)
		}
	}
	if err := os.Chmod(scopeDir, 0700); err != nil {
		return nil, fmt.Errorf("chmod dep-cache scope directory: %w", err)
	}
	var tokenBytes [32]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		return nil, fmt.Errorf("generate dep-cache token: %w", err)
	}
	token := hex.EncodeToString(tokenBytes[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen for dep-cache proxy: %w", err)
	}

	proxyCtx, cancel := context.WithCancel(ctx)
	p := &proxy{
		upstream: upstream,
		scopeDir: scopeDir,
		token:    token,
		addr:     ln.Addr().String(),
		ctx:      proxyCtx,
		cancel:   cancel,
		client: &http.Client{
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return errors.New("stopped after 10 redirects")
				}
				if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
					return fmt.Errorf("unsupported redirect scheme %q", req.URL.Scheme)
				}
				if len(via) > 0 && via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
					return fmt.Errorf("refusing redirect from https to %s", req.URL.Scheme)
				}
				return nil
			},
		},
		ln:       ln,
		serveEnd: make(chan struct{}),
	}
	p.server = &http.Server{
		Handler:           http.HandlerFunc(p.serveHTTP),
		ReadHeaderTimeout: 15 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return proxyCtx },
	}
	return p, nil
}

func (p *proxy) start() {
	go func() {
		defer close(p.serveEnd)
		_ = p.server.Serve(p.ln)
	}()
}

// EnvValue returns the GOPROXY environment value for RUN commands in this build.
func (p *GoProxy) EnvValue() string {
	return fmt.Sprintf("http://%s/%s,direct", p.addr, p.token)
}

// URL returns the base authenticated URL for this per-build proxy instance.
func (p *GoProxy) URL() string {
	return fmt.Sprintf("http://%s/%s", p.addr, p.token)
}

// Addr returns the host:port of the loopback listener.
func (p *proxy) Addr() string {
	return p.addr
}

// Stats returns observed request counters.
func (p *proxy) Stats() Stats {
	return Stats{
		Hits:         p.hits.Load(),
		Misses:       p.misses.Load(),
		Passthroughs: p.passthroughs.Load(),
		AuthFailures: p.authFailures.Load(),
	}
}

// Close cancels in-flight upstream requests, shuts down the listener and active
// connections, and waits for all handler goroutines to exit and clean up.
func (p *proxy) Close() error {
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		p.mu.Unlock()
		p.cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		err := p.server.Shutdown(shutCtx)
		if err != nil {
			_ = p.server.Close()
		}
		<-p.serveEnd
		p.wg.Wait()
		if tr, ok := p.client.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.DeadlineExceeded) {
			p.closeErr = err
		}
	})
	return p.closeErr
}

func (p *proxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.RLock()
	if p.closed {
		p.mu.RUnlock()
		http.Error(w, "proxy shutting down", http.StatusServiceUnavailable)
		return
	}
	p.wg.Add(1)
	p.mu.RUnlock()
	defer p.wg.Done()
	p.handle(w, r)
}

func (p *proxy) serveGoProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rawPath := r.URL.EscapedPath()
	trimmed, ok := strings.CutPrefix(rawPath, "/")
	if !ok {
		p.authFailures.Add(1)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	reqToken, rest, hasSlash := strings.Cut(trimmed, "/")
	if !hasSlash || subtle.ConstantTimeCompare([]byte(reqToken), []byte(p.token)) != 1 {
		p.authFailures.Add(1)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	relPath := "/" + rest
	decodedPath, ok := decodeRequestPath(w, r, relPath)
	if !ok {
		return
	}
	// Do not proxy sumdb requests so Go always verifies checksums against go.sum
	// and GOSUMDB directly.
	if strings.HasPrefix(decodedPath, "/sumdb/") {
		http.NotFound(w, r)
		return
	}

	contentType, cacheable, allowed := classifyGoProxyPath(decodedPath)
	if !allowed {
		http.NotFound(w, r)
		return
	}

	if !cacheable {
		p.passthroughs.Add(1)
		p.forwardDirect(w, r, p.upstream+relPath)
		return
	}

	p.serveCached(w, r, p.cacheKey(decodedPath), contentType, func() (artifact, bool) {
		return artifact{url: p.upstream + relPath}, true
	})
}

// decodeRequestPath decodes relPath, the escaped path of r. When r is not a
// plain request for a file, it answers the client and returns false.
func decodeRequestPath(w http.ResponseWriter, r *http.Request, relPath string) (string, bool) {
	if r.URL.RawQuery != "" {
		http.Error(w, "query parameters not supported", http.StatusBadRequest)
		return "", false
	}
	decodedPath, ok := parseProxyRelPath(relPath)
	if !ok {
		http.Error(w, "invalid proxy path", http.StatusBadRequest)
	}
	return decodedPath, ok
}

func parseProxyRelPath(relPath string) (string, bool) {
	if !strings.HasPrefix(relPath, "/") || len(relPath) < 2 {
		return "", false
	}
	if strings.ContainsAny(relPath, "\\\x00\r\n") {
		return "", false
	}
	decoded, err := url.PathUnescape(relPath)
	if err != nil || strings.ContainsAny(decoded, "\\\x00\r\n") {
		return "", false
	}
	if strings.Count(decoded, "/") != strings.Count(relPath, "/") {
		return "", false
	}
	for seg := range strings.SplitSeq(decoded, "/") {
		if seg == ".." || seg == "." {
			return "", false
		}
	}
	return decoded, true
}

// classifyGoProxyPath validates Go module proxy protocol endpoints per
// https://go.dev/ref/mod#goproxy-protocol and distinguishes immutable
// canonical version artifacts from mutable branch/revision queries and listings.
func classifyGoProxyPath(relPath string) (contentType string, cacheable bool, allowed bool) {
	if strings.HasSuffix(relPath, "/@latest") {
		mod := strings.TrimSuffix(relPath, "/@latest")
		if len(mod) > 1 {
			return "", false, true
		}
		return "", false, false
	}
	mod, afterV, ok := strings.Cut(relPath, "/@v/")
	if !ok || len(mod) <= 1 || afterV == "" || strings.Contains(afterV, "/") {
		return "", false, false
	}
	if afterV == "list" {
		return "", false, true
	}
	switch {
	case strings.HasSuffix(afterV, ".info") && len(afterV) > len(".info"):
		ver := strings.TrimSuffix(afterV, ".info")
		return "application/json", isCanonicalEncodedVersion(ver), true
	case strings.HasSuffix(afterV, ".mod") && len(afterV) > len(".mod"):
		ver := strings.TrimSuffix(afterV, ".mod")
		return "text/plain; charset=utf-8", isCanonicalEncodedVersion(ver), true
	case strings.HasSuffix(afterV, ".zip") && len(afterV) > len(".zip"):
		ver := strings.TrimSuffix(afterV, ".zip")
		return "application/zip", isCanonicalEncodedVersion(ver), true
	default:
		return "", false, false
	}
}

// isCanonicalEncodedVersion reports whether enc is the Go proxy !-escaped form
// of a canonical Go module version (vMAJOR.MINOR.PATCH[-PRERELEASE][+incompatible]).
// Moving branch, tag-prefix, or commit-hash queries such as "main" or "v1" return false.
func isCanonicalEncodedVersion(enc string) bool {
	v, ok := unescapeGoProxyVersion(enc)
	if !ok || len(v) < 2 || v[0] != 'v' {
		return false
	}
	rest := v[1:]
	var numOK bool
	_, rest, numOK = parseSemverUint(rest)
	if !numOK || !strings.HasPrefix(rest, ".") {
		return false
	}
	_, rest, numOK = parseSemverUint(rest[1:])
	if !numOK || !strings.HasPrefix(rest, ".") {
		return false
	}
	_, rest, numOK = parseSemverUint(rest[1:])
	if !numOK {
		return false
	}
	if strings.HasPrefix(rest, "-") {
		rest, ok = consumeSemverPrerelease(rest)
		if !ok {
			return false
		}
	}
	return rest == "" || rest == "+incompatible"
}

func unescapeGoProxyVersion(enc string) (string, bool) {
	if enc == "" {
		return "", false
	}
	var b strings.Builder
	b.Grow(len(enc))
	for i := 0; i < len(enc); i++ {
		c := enc[i]
		if c >= 'A' && c <= 'Z' {
			return "", false
		}
		if c == '!' {
			i++
			if i >= len(enc) || enc[i] < 'a' || enc[i] > 'z' {
				return "", false
			}
			b.WriteByte(enc[i] - ('a' - 'A'))
			continue
		}
		b.WriteByte(c)
	}
	return b.String(), true
}

func parseSemverUint(s string) (string, string, bool) {
	if s == "" || s[0] < '0' || s[0] > '9' {
		return "", "", false
	}
	i := 1
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if s[0] == '0' && i > 1 {
		return "", "", false
	}
	return s[:i], s[i:], true
}

func consumeSemverPrerelease(s string) (string, bool) {
	if len(s) < 2 || s[0] != '-' {
		return "", false
	}
	i := 1
	start := 1
	for i < len(s) && s[i] != '+' {
		c := s[i]
		if c == '.' {
			if start == i || isLeadingZeroDigits(s[start:i]) {
				return "", false
			}
			start = i + 1
		} else if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
			return "", false
		}
		i++
	}
	if start == i || isLeadingZeroDigits(s[start:i]) {
		return "", false
	}
	return s[i:], true
}

func isLeadingZeroDigits(seg string) bool {
	if len(seg) <= 1 || seg[0] != '0' {
		return false
	}
	for i := 0; i < len(seg); i++ {
		if seg[i] < '0' || seg[i] > '9' {
			return false
		}
	}
	return true
}

func (p *proxy) cacheKey(relPath string) string {
	h := sha256.Sum256([]byte(p.upstream + "\n" + relPath))
	return hex.EncodeToString(h[:])
}

// artifact is what a cache miss downloads. If sha256 is set, a download with other bytes
// reaches the client, which rejects it as it would without the cache, but is not stored.
type artifact struct{ url, sha256 string }

// serveCached serves the object stored under key, or downloads what find returns. When
// find fails, it has to answer the client.
func (p *proxy) serveCached(w http.ResponseWriter, r *http.Request, key, contentType string, find func() (artifact, bool)) {
	ctx := r.Context()
	unlock, err := cachefs.Lock(ctx, filepath.Join(p.scopeDir, "locks", key+".lock"))
	if err != nil {
		http.Error(w, "cache lock interrupted", http.StatusServiceUnavailable)
		return
	}
	defer unlock()

	bodyPath := filepath.Join(p.scopeDir, "objects", key+".body")
	sumPath := filepath.Join(p.scopeDir, "objects", key+".sha256")
	sum, _ := os.ReadFile(sumPath)
	expected := strings.TrimSpace(string(sum))
	if serveVerifiedObject(w, r.Method, bodyPath, expected, contentType) {
		p.hits.Add(1)
		return
	}
	_ = os.Remove(bodyPath)
	_ = os.Remove(sumPath)

	found, ok := find()
	if !ok {
		return
	}
	// On HEAD miss, forward directly without caching an empty body.
	if r.Method == http.MethodHead {
		p.passthroughs.Add(1)
		p.forwardDirect(w, r, found.url)
		return
	}

	resp, ok := p.fetch(w, r, found.url)
	if !ok {
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		p.passthroughs.Add(1)
		copyUpstreamResponse(w, resp, http.MethodGet)
		return
	}

	// Stream upstream 200 OK body to a private temporary file while hashing so
	// partial or interrupted downloads are never published to the cache.
	objectsDir := filepath.Join(p.scopeDir, "objects")
	tmpBody, err := os.CreateTemp(objectsDir, ".body-*")
	if err != nil {
		http.Error(w, "cache staging failed", http.StatusInternalServerError)
		return
	}
	tmpBodyPath := tmpBody.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpBodyPath)
		}
	}()

	hasher := sha256.New()
	limited := io.LimitReader(resp.Body, maxCachedArtifactBytes+1)
	written, copyErr := io.Copy(io.MultiWriter(tmpBody, hasher), limited)
	closeErr := tmpBody.Close()
	if copyErr != nil || closeErr != nil {
		if ctx.Err() != nil {
			http.Error(w, "cancelled", http.StatusServiceUnavailable)
			return
		}
		http.Error(w, "upstream read failed", http.StatusBadGateway)
		return
	}
	if written > maxCachedArtifactBytes {
		http.Error(w, "artifact exceeds cache limit", http.StatusBadGateway)
		return
	}
	if ctx.Err() != nil {
		http.Error(w, "cancelled", http.StatusServiceUnavailable)
		return
	}
	if err := os.Chmod(tmpBodyPath, 0600); err != nil {
		http.Error(w, "cache chmod failed", http.StatusInternalServerError)
		return
	}
	digestHex := hex.EncodeToString(hasher.Sum(nil))
	if found.sha256 != "" && digestHex != found.sha256 {
		p.passthroughs.Add(1)
		serveFile(w, tmpBodyPath, contentType, written)
		return
	}
	if err := os.Rename(tmpBodyPath, bodyPath); err != nil {
		http.Error(w, "cache commit failed", http.StatusInternalServerError)
		return
	}
	cleanupTmp = false
	if err := cachefs.WriteFile(sumPath, []byte(digestHex+"\n"), 0600); err != nil {
		_ = os.Remove(bodyPath)
		http.Error(w, "cache checksum write failed", http.StatusInternalServerError)
		return
	}
	p.misses.Add(1)
	serveFile(w, bodyPath, contentType, written)
}

func serveFile(w http.ResponseWriter, path, contentType string, size int64) {
	f, err := os.Open(path)
	if err != nil {
		http.Error(w, "cache read failed", http.StatusInternalServerError)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", size))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func (p *proxy) forwardDirect(w http.ResponseWriter, r *http.Request, upstreamURL string) {
	resp, ok := p.fetch(w, r, upstreamURL)
	if !ok {
		return
	}
	defer resp.Body.Close()
	copyUpstreamResponse(w, resp, r.Method)
}

// fetch requests upstreamURL on behalf of r. When that fails, it answers the
// client and returns false.
func (p *proxy) fetch(w http.ResponseWriter, r *http.Request, upstreamURL string) (*http.Response, bool) {
	req, err := http.NewRequestWithContext(r.Context(), r.Method, upstreamURL, nil)
	if err != nil {
		http.Error(w, "invalid upstream request", http.StatusBadGateway)
		return nil, false
	}
	for _, name := range []string{"User-Agent", "If-None-Match", "If-Modified-Since"} {
		if value := r.Header.Get(name); value != "" {
			req.Header.Set(name, value)
		}
	}
	resp, err := p.client.Do(req)
	if err != nil {
		if r.Context().Err() != nil {
			http.Error(w, "cancelled", http.StatusServiceUnavailable)
			return nil, false
		}
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return nil, false
	}
	return resp, true
}

func copyUpstreamResponse(w http.ResponseWriter, resp *http.Response, method string) {
	for _, name := range []string{"Content-Type", "ETag", "Last-Modified"} {
		if value := resp.Header.Get(name); value != "" {
			w.Header().Set(name, value)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if method != http.MethodHead {
		_, _ = io.Copy(w, resp.Body)
	}
}

func serveVerifiedObject(w http.ResponseWriter, method, bodyPath, expected, contentType string) bool {
	if len(expected) != 64 {
		return false
	}
	f, err := os.Open(bodyPath)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	// Read small objects (<= 4 MiB) once into memory to verify SHA-256 and write
	// directly without a second filesystem pass.
	const maxInMemVerify = 4 << 20
	if info.Size() <= maxInMemVerify {
		data, err := io.ReadAll(io.LimitReader(f, maxInMemVerify+1))
		if err != nil || int64(len(data)) != info.Size() {
			return false
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != expected {
			return false
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
		w.WriteHeader(http.StatusOK)
		if method != http.MethodHead {
			_, _ = w.Write(data)
		}
		return true
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	if hex.EncodeToString(h.Sum(nil)) != expected {
		return false
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return false
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", info.Size()))
	w.WriteHeader(http.StatusOK)
	if method != http.MethodHead {
		_, _ = io.Copy(w, f)
	}
	return true
}
