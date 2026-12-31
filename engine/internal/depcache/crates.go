package depcache

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

// DefaultCratesUpstream is the sparse index of crates.io, used when no custom
// upstream URL is configured.
const DefaultCratesUpstream = "https://index.crates.io"

// CratesConfig configures an opt-in per-build local read-through cache for a
// sparse Cargo registry. Upstream is the URL of its index. A zero or empty
// Scope disables caching completely.
type CratesConfig GoProxyConfig

// Enabled reports whether read-through crate caching is active.
func (c CratesConfig) Enabled() bool {
	return GoProxyConfig(c).Enabled()
}

// Normalize validates and canonicalizes c like GoProxyConfig.Normalize.
func (c CratesConfig) Normalize() (CratesConfig, error) {
	norm, err := GoProxyConfig(c).normalize("crates", DefaultCratesUpstream)
	return CratesConfig(norm), err
}

// SnapshotKey returns the stable logical cache identifier for affected RUN
// snapshot keys of a normalized c, without the per-build port and token.
func (c CratesConfig) SnapshotKey() string {
	if !c.Enabled() {
		return ""
	}
	return "dep-cache:crates:v1:" + GoProxyConfig(c).ScopeHash() + ":" + c.Upstream
}

// ScopeDir returns the isolated persistent cache directory for c's trust scope.
func (c CratesConfig) ScopeDir() string {
	return filepath.Join(c.CacheRoot, "dep-cache", "crates", GoProxyConfig(c).ScopeHash())
}

const (
	indexHost    = "index.crates.io"
	downloadHost = "static.crates.io"
	cratesDL     = "https://" + downloadHost + "/crates"
	cratesUser   = "bomscan"
)

// CratesProxy is a per-build loopback HTTP proxy for all traffic of Cargo. It ends the
// TLS connections to crates.io itself, stores the crates and forwards the index.
// Everything else passes through unchanged.
type CratesProxy struct {
	*proxy
	forward *httputil.ReverseProxy
	tls     *http.Server
	conns   chan net.Conn
	// dl is the download URL from the upstream config.json.
	dl atomic.Pointer[string]
}

// StartCratesProxy creates an isolated scope cache directory and starts an
// ephemeral 127.0.0.1 HTTP proxy bound to ctx's lifetime.
func StartCratesProxy(ctx context.Context, cfg CratesConfig) (*CratesProxy, error) {
	norm, err := cfg.Normalize()
	if err != nil {
		return nil, err
	}
	if !norm.Enabled() {
		return nil, fmt.Errorf("cannot start disabled CratesProxy")
	}
	if norm.CacheRoot == "" {
		return nil, fmt.Errorf("dep-cache crates requires a cache root")
	}
	cert, err := cratesCertificate()
	if err != nil {
		return nil, fmt.Errorf("create dep-cache certificate: %w", err)
	}
	p, err := newProxy(ctx, norm.ScopeDir(), norm.Upstream, newTransport())
	if err != nil {
		return nil, err
	}
	quiet := log.New(io.Discard, "", 0)
	crates := &CratesProxy{
		proxy: p,
		forward: &httputil.ReverseProxy{
			Rewrite: func(r *httputil.ProxyRequest) { r.Out.URL.RawQuery = r.In.URL.RawQuery },
			// A RUN has no proxy of the engine's environment, so do not use one for it.
			Transport: &http.Transport{DisableCompression: true, DisableKeepAlives: true},
			ErrorLog:  quiet,
			ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
				w.WriteHeader(http.StatusBadGateway)
			},
		},
		conns: make(chan net.Conn),
	}
	crates.tls = &http.Server{
		Handler:           http.HandlerFunc(crates.serveRegistry),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}},
		ReadHeaderTimeout: p.server.ReadHeaderTimeout,
		BaseContext:       p.server.BaseContext,
		ErrorLog:          quiet,
	}
	p.handle = crates.serve
	p.start()
	go func() { _ = crates.tls.ServeTLS(cratesListener{p.ln, crates}, "", "") }()
	return crates, nil
}

// cratesCertificate returns a self-signed certificate for crates.io. Nothing but this
// process has the key, and the certificate cannot sign others.
func cratesCertificate() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "bomscan crates.io cache"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(7 * 24 * time.Hour),
		DNSNames:              []string{indexHost, downloadHost},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
}

// cratesListener hands the tunnels to crates.io to the TLS server.
type cratesListener struct {
	net.Listener
	p *CratesProxy
}

func (l cratesListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.p.conns:
		return conn, nil
	case <-l.p.ctx.Done():
		return nil, net.ErrClosed
	}
}

func (l cratesListener) Close() error { return nil }

// URL returns the proxy URL with the password of this build.
func (p *CratesProxy) URL() string {
	return "http://" + cratesUser + ":" + p.token + "@" + p.addr
}

// Certificate returns the PEM certificate that a client of the proxy has to trust.
func (p *CratesProxy) Certificate() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.tls.TLSConfig.Certificates[0].Certificate[0]}))
}

// Close stops the proxy and waits for its handlers.
func (p *CratesProxy) Close() error {
	p.cancel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if p.tls.Shutdown(ctx) != nil {
		_ = p.tls.Close()
	}
	return p.proxy.Close()
}

func (p *CratesProxy) serve(w http.ResponseWriter, r *http.Request) {
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(cratesUser+":"+p.token))
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Proxy-Authorization")), []byte(want)) != 1 {
		p.authFailures.Add(1)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	switch {
	case r.Method != http.MethodConnect:
		p.forward.ServeHTTP(w, r)
	case r.Host == indexHost+":443" || r.Host == downloadHost+":443":
		if client, _, ok := accept(w); ok {
			select {
			case p.conns <- client:
			case <-p.ctx.Done():
				_ = client.Close()
			}
		}
	default:
		p.tunnel(w, r)
	}
}

// accept takes over the connection of a CONNECT request.
func accept(w http.ResponseWriter) (client net.Conn, buffered io.Reader, ok bool) {
	client, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "tunnel failed", http.StatusInternalServerError)
		return nil, nil, false
	}
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		_ = client.Close()
		return nil, nil, false
	}
	return client, rw.Reader, true
}

// tunnel connects the client with r.Host until both sides are done.
func (p *CratesProxy) tunnel(w http.ResponseWriter, r *http.Request) {
	var dialer net.Dialer
	upstream, err := dialer.DialContext(r.Context(), "tcp", r.Host)
	if err != nil {
		http.Error(w, "connection failed", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	client, buffered, ok := accept(w)
	if !ok {
		return
	}
	defer client.Close()
	stop := context.AfterFunc(p.ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stop()
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		_, _ = io.Copy(upstream, buffered)
		closeWrite(upstream)
	}()
	_, _ = io.Copy(client, upstream)
	closeWrite(client)
	<-sent
}

func closeWrite(conn net.Conn) {
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
}

// cratePath matches a download URL of crates.io.
var cratePath = regexp.MustCompile(`^/crates/([A-Za-z0-9_-]+)/([A-Za-z0-9.+-]+)/download$`)

func (p *CratesProxy) serveRegistry(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	relPath := r.URL.EscapedPath()
	decodedPath, ok := decodeRequestPath(w, r, relPath)
	if !ok {
		return
	}
	if r.Host == indexHost {
		p.passthroughs.Add(1)
		if decodedPath == "/config.json" && p.upstream != DefaultCratesUpstream {
			p.serveConfig(w, r)
			return
		}
		p.forwardDirect(w, r, p.upstream+relPath)
		return
	}
	crate := cratePath.FindStringSubmatch(decodedPath)
	if crate == nil {
		http.NotFound(w, r)
		return
	}
	name, version := crate[1], crate[2]
	p.serveCached(w, r, p.cacheKey(decodedPath), "application/gzip", func() (artifact, bool) {
		if p.dl.Load() == nil {
			if _, ok := p.config(w, r); !ok {
				return artifact{}, false
			}
		}
		checksum, ok := p.checksum(w, r, name, version)
		return artifact{crateURL(*p.dl.Load(), name, version, checksum), checksum}, ok
	})
}

// serveConfig answers with the config.json of another upstream, but keeps the download
// URL of crates.io, so the client asks this proxy.
func (p *CratesProxy) serveConfig(w http.ResponseWriter, r *http.Request) {
	config, ok := p.config(w, r)
	if !ok {
		return
	}
	config["dl"] = cratesDL
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(config)
}

// config loads the upstream config.json and remembers its download URL. When
// that fails, it answers the client and returns false.
func (p *CratesProxy) config(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	resp, ok := p.fetch(w, r, p.upstream+"/config.json")
	if !ok {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		copyUpstreamResponse(w, resp, r.Method)
		return nil, false
	}
	var config map[string]any
	err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&config)
	dl, _ := config["dl"].(string)
	if err != nil || dl == "" {
		http.Error(w, "invalid upstream registry config", http.StatusBadGateway)
		return nil, false
	}
	p.dl.Store(&dl)
	return config, true
}

// checksum returns what the upstream index has for a crate, or "unknown". When
// the request fails, it answers the client and returns false.
func (p *CratesProxy) checksum(w http.ResponseWriter, r *http.Request, name, version string) (string, bool) {
	resp, ok := p.fetch(w, r, p.upstream+"/"+strings.ToLower(cratePrefix(name)+"/"+name))
	if !ok {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "unknown", true
	}
	for entries := json.NewDecoder(resp.Body); ; {
		var entry struct{ Vers, Cksum string }
		if err := entries.Decode(&entry); err != nil {
			return "unknown", true
		}
		if entry.Vers == version {
			return cmp.Or(entry.Cksum, "unknown"), true
		}
	}
}

// crateURL fills in a registry's dl template as described in
// https://doc.rust-lang.org/cargo/reference/registry-index.html#index-configuration
func crateURL(dl, name, version, checksum string) string {
	if !strings.Contains(dl, "{") {
		return dl + "/" + name + "/" + version + "/download"
	}
	prefix := cratePrefix(name)
	return strings.NewReplacer(
		"{crate}", name,
		"{version}", version,
		"{prefix}", prefix,
		"{lowerprefix}", strings.ToLower(prefix),
		"{sha256-checksum}", checksum,
	).Replace(dl)
}

// cratePrefix returns the directory of a crate in an index.
func cratePrefix(name string) string {
	switch len(name) {
	case 1, 2:
		return fmt.Sprint(len(name))
	case 3:
		return "3/" + name[:1]
	}
	return name[:2] + "/" + name[2:4]
}
