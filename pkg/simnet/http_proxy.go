package simnet

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// HTTPProxyConfig configures a local HTTP forward + CONNECT tunnel simulation proxy.
type HTTPProxyConfig struct {
	ListenAddr           string        // Default "127.0.0.1:0"
	Username             string        // Optional Basic Proxy-Authorization username
	Password             string        // Optional Basic Proxy-Authorization password
	Latency              time.Duration // Artificial per-request/tunnel latency
	RateLimitBytesPerSec int64         // Optional bandwidth cap in bytes/sec (0 = unlimited)
}

// HTTPProxyServer implements an in-process HTTP proxy supporting both plaintext HTTP forwarding
// (preserving Range/206 headers) and HTTPS CONNECT tunneling, with optional Basic auth,
// artificial latency, and throughput rate limiting.
type HTTPProxyServer struct {
	cfg       HTTPProxyConfig
	ln        net.Listener
	srv       *http.Server
	transport *http.Transport
	ctx       context.Context
	cancel    context.CancelFunc
	requests  atomic.Int64
	relayed   atomic.Int64
}

// NewHTTPProxyServer starts a local HTTP/CONNECT proxy server on a loopback port.
func NewHTTPProxyServer(cfg HTTPProxyConfig) (*HTTPProxyServer, error) {
	addr := cfg.ListenAddr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("simnet: listen http proxy on %q: %w", addr, err)
	}
	ctx, cancel := context.WithCancel(context.Background())

	tr := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		DisableCompression: true,
	}

	p := &HTTPProxyServer{
		cfg:       cfg,
		ln:        ln,
		transport: tr,
		ctx:       ctx,
		cancel:    cancel,
	}
	p.srv = &http.Server{
		Handler:           http.HandlerFunc(p.serveHTTP),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		_ = p.srv.Serve(ln)
	}()
	return p, nil
}

// Addr returns the bound "host:port" address of the HTTP proxy listener.
func (p *HTTPProxyServer) Addr() string {
	return p.ln.Addr().String()
}

// ProxyURL returns the full "http://[user:pass@]host:port" URL for client configuration.
func (p *HTTPProxyServer) ProxyURL() string {
	u := &url.URL{
		Scheme: "http",
		Host:   p.Addr(),
	}
	if p.cfg.Username != "" || p.cfg.Password != "" {
		u.User = url.UserPassword(p.cfg.Username, p.cfg.Password)
	}
	return u.String()
}

// Requests returns the total number of HTTP/CONNECT requests received by the proxy.
func (p *HTTPProxyServer) Requests() int64 {
	return p.requests.Load()
}

// BytesRelayed returns the total payload bytes forwarded through the HTTP proxy.
func (p *HTTPProxyServer) BytesRelayed() int64 {
	return p.relayed.Load()
}

// Close shuts down the HTTP proxy server and closes idle connections.
func (p *HTTPProxyServer) Close() error {
	p.cancel()
	p.transport.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := p.srv.Shutdown(ctx)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (p *HTTPProxyServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	p.requests.Add(1)

	if !p.authorized(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="cory-simnet-proxy"`)
		http.Error(w, "Proxy Authentication Required", http.StatusProxyAuthRequired)
		return
	}

	if p.cfg.Latency > 0 {
		if !sleepWithContext(r.Context(), p.cfg.Latency) {
			return
		}
	}

	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleForwardHTTP(w, r)
}

func (p *HTTPProxyServer) authorized(r *http.Request) bool {
	if p.cfg.Username == "" && p.cfg.Password == "" {
		return true
	}
	hdr := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	const prefix = "Basic "
	if len(hdr) < len(prefix) || !strings.EqualFold(hdr[:len(prefix)], prefix) {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(hdr[len(prefix):]))
	if err != nil {
		return false
	}
	gotUser, gotPass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return false
	}
	uOK := subtle.ConstantTimeCompare([]byte(gotUser), []byte(p.cfg.Username)) == 1
	pOK := subtle.ConstantTimeCompare([]byte(gotPass), []byte(p.cfg.Password)) == 1
	return uOK && pOK
}

func (p *HTTPProxyServer) handleConnect(w http.ResponseWriter, r *http.Request) {
	targetAddr := r.Host
	if _, _, err := net.SplitHostPort(targetAddr); err != nil {
		targetAddr = net.JoinHostPort(targetAddr, "443")
	}

	dialer := net.Dialer{Timeout: 5 * time.Second}
	upstream, err := dialer.DialContext(r.Context(), "tcp", targetAddr)
	if err != nil {
		http.Error(w, "Bad Gateway: "+err.Error(), http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	defer func() {
		_ = clientConn.Close()
		_ = upstream.Close()
	}()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	// Flush any buffered client bytes after CONNECT request header.
	if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
		buffered := make([]byte, clientBuf.Reader.Buffered())
		n, _ := clientBuf.Read(buffered)
		if n > 0 {
			nw, wErr := upstream.Write(buffered[:n])
			p.relayed.Add(int64(nw))
			if wErr != nil {
				return
			}
		}
	}

	stopDone := make(chan struct{})
	go func() {
		select {
		case <-p.ctx.Done():
			_ = clientConn.Close()
			_ = upstream.Close()
		case <-stopDone:
		}
	}()
	defer close(stopDone)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		throttledCopy(p.ctx, upstream, clientConn, p.cfg.RateLimitBytesPerSec, &p.relayed)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		throttledCopy(p.ctx, clientConn, upstream, p.cfg.RateLimitBytesPerSec, &p.relayed)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func (p *HTTPProxyServer) handleForwardHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || r.URL.Host == "" {
		http.Error(w, "Bad Request: missing target URL host", http.StatusBadRequest)
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("Proxy-Connection")

	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "Bad Gateway: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if r.Method == http.MethodHead {
		return
	}
	throttledCopy(r.Context(), w, resp.Body, p.cfg.RateLimitBytesPerSec, &p.relayed)
}
