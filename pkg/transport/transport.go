// Package transport constructs secure, route-aware HTTP clients supporting direct connections,
// HTTP/HTTPS/SOCKS5/SOCKS5h proxies, Cloudflare WARP RFC 1928 auto-detection, and public mirrors.
package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/proxy"

	"github.com/reidentify/cory-fast-dl/pkg/config"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

const (
	defaultDialTimeout           = 10 * time.Second
	defaultTLSHandshakeTimeout   = 10 * time.Second
	defaultResponseHeaderTimeout = 30 * time.Second
	defaultKeepAlive             = 30 * time.Second
	defaultWARPProbeTimeout      = 750 * time.Millisecond
	maxRedirects                 = 10
)

var (
	// ErrHTTPSDowngrade is returned when an HTTP redirect attempts to downgrade an https://
	// request chain to plaintext http://.
	ErrHTTPSDowngrade = errors.New("transport: refusing insecure redirect downgrade from https:// to http://")

	// ErrRedirectLimitExceeded is returned when an HTTP redirect chain exceeds maxRedirects.
	ErrRedirectLimitExceeded = fmt.Errorf("transport: stopped after %d redirects", maxRedirects)
)

// ClientFactory builds an *http.Client for a given RouteConfig and request timeout.
type ClientFactory func(route types.RouteConfig, timeout time.Duration) (*http.Client, error)

// IsLoopbackHost reports whether hostPort refers to localhost or a loopback IP (127.0.0.0/8, ::1).
func IsLoopbackHost(hostPort string) bool {
	h := strings.TrimSpace(hostPort)
	if h == "" {
		return false
	}
	if splitHost, _, err := net.SplitHostPort(h); err == nil {
		h = splitHost
	} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	}
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// ResolveRouteURL computes the effective target URL for a route, applying TargetURLOverride
// or MirrorPrefix when configured.
func ResolveRouteURL(route types.RouteConfig, targetURL string) string {
	if override := strings.TrimSpace(route.TargetURLOverride); override != "" {
		return override
	}
	baseTarget := strings.TrimSpace(targetURL)
	if route.Kind == types.RouteMirror {
		if prefix := strings.TrimRight(strings.TrimSpace(route.MirrorPrefix), "/"); prefix != "" && baseTarget != "" {
			return prefix + "/" + baseTarget
		}
	}
	return baseTarget
}

// CheckRedirectPolicy enforces redirect hop limits and prevents HTTPS-to-HTTP downgrade attacks,
// while permitting plaintext http:// redirects when the request originally started as a local
// loopback http:// simulation target (http://127.0.0.1, http://localhost, http://[::1]).
func CheckRedirectPolicy(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return ErrRedirectLimitExceeded
	}
	if req == nil || req.URL == nil {
		return errors.New("transport: nil redirect target URL")
	}

	if strings.EqualFold(req.URL.Scheme, "http") {
		for _, prev := range via {
			if prev != nil && prev.URL != nil && strings.EqualFold(prev.URL.Scheme, "https") {
				return fmt.Errorf("%w (target: %s)", ErrHTTPSDowngrade, types.RedactURL(req.URL.String()))
			}
		}
		// Plaintext http:// redirect chains are only permitted if the original target was loopback http://.
		if len(via) > 0 && via[0] != nil && via[0].URL != nil {
			origURL := via[0].URL
			if !strings.EqualFold(origURL.Scheme, "http") || !IsLoopbackHost(origURL.Host) {
				return fmt.Errorf("transport: refusing plaintext http:// redirect to %s from non-loopback origin", types.RedactURL(req.URL.String()))
			}
			if !IsLoopbackHost(req.URL.Host) {
				return fmt.Errorf("transport: refusing loopback http:// redirect escape to external host %s", types.RedactURL(req.URL.String()))
			}
		}
	}
	return nil
}

// NewHTTPClient constructs a secure *http.Client configured for the specified RouteConfig.
//
// Supported route kinds:
//   - types.RouteDirect: Direct connection with TLS 1.2+ and downgrade-protected redirects.
//   - types.RouteProxy:  HTTP, HTTPS, SOCKS5, and SOCKS5h proxy support (with optional user:pass auth).
//   - types.RouteWARP:   SOCKS5 connection to a local or user-configured Cloudflare WARP daemon.
//   - types.RouteMirror: Direct (or proxy-assisted if ProxyURL is set) transport for mirror fetching.
//
// When timeout > 0, it sets the overall client request timeout and clamps dial/TLS timeouts;
// when timeout == 0, streaming body transfers are unbounded in duration (governed by request context)
// while dial, TLS handshake, and response header phases remain safely bounded.
func NewHTTPClient(route types.RouteConfig, timeout time.Duration) (*http.Client, error) {
	return NewHTTPClientWithTLS(route, timeout, nil)
}

// NewHTTPClientWithTLS behaves identically to NewHTTPClient while allowing custom TLS settings
// (such as custom RootCAs in local TLS unit tests), always enforcing TLS 1.2+ minimum version.
func NewHTTPClientWithTLS(route types.RouteConfig, timeout time.Duration, baseTLS *tls.Config) (*http.Client, error) {
	dialTimeout := defaultDialTimeout
	tlsTimeout := defaultTLSHandshakeTimeout
	respHeaderTimeout := defaultResponseHeaderTimeout
	if timeout > 0 {
		if timeout < dialTimeout {
			dialTimeout = timeout
		}
		if timeout < tlsTimeout {
			tlsTimeout = timeout
		}
		respHeaderTimeout = timeout
	}

	var tlsCfg *tls.Config
	if baseTLS != nil {
		tlsCfg = baseTLS.Clone()
	} else {
		tlsCfg = &tls.Config{}
	}
	if tlsCfg.MinVersion < tls.VersionTLS12 {
		tlsCfg.MinVersion = tls.VersionTLS12
	}

	baseDialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: defaultKeepAlive,
	}

	tr := &http.Transport{
		Proxy:                 nil, // Explicitly nil to prevent ambient env proxy hijacking on Direct/WARP
		DialContext:           baseDialer.DialContext,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   tlsTimeout,
		ResponseHeaderTimeout: respHeaderTimeout,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       60 * time.Second,
	}

	kind := route.Kind
	if kind == "" {
		kind = types.RouteDirect
	}

	switch kind {
	case types.RouteDirect:
		// Explicit direct transport already configured.

	case types.RouteMirror:
		if strings.TrimSpace(route.ProxyURL) != "" {
			if err := configureProxyTransport(tr, route.ProxyURL, baseDialer); err != nil {
				return nil, err
			}
		}

	case types.RouteProxy:
		if strings.TrimSpace(route.ProxyURL) == "" {
			return nil, errors.New("transport: proxy route requires a non-empty proxy_url")
		}
		if err := configureProxyTransport(tr, route.ProxyURL, baseDialer); err != nil {
			return nil, err
		}

	case types.RouteWARP:
		rawWARP := strings.TrimSpace(route.ProxyURL)
		if rawWARP == "" {
			probeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			detected, ok := DetectWARP(probeCtx, config.DefaultWARPCandidateAddrs())
			cancel()
			if !ok {
				return nil, errors.New("transport: warp route requires proxy_url and no local Cloudflare WARP SOCKS5 endpoint was detected")
			}
			rawWARP = config.WARPSocksURL(detected)
		} else if !strings.Contains(rawWARP, "://") {
			rawWARP = config.WARPSocksURL(rawWARP)
		}
		u, err := parseAndValidateProxyURL(rawWARP)
		if err != nil {
			return nil, fmt.Errorf("transport: invalid WARP endpoint: %w", err)
		}
		if u.Scheme != "socks5" && u.Scheme != "socks5h" {
			return nil, fmt.Errorf("transport: WARP route requires socks5:// or socks5h:// scheme, got %q", u.Scheme)
		}
		if err := configureSOCKS5Transport(tr, u, baseDialer); err != nil {
			return nil, err
		}

	default:
		return nil, fmt.Errorf("transport: unsupported route kind %q", route.Kind)
	}

	client := &http.Client{
		Transport:     tr,
		CheckRedirect: CheckRedirectPolicy,
	}
	if timeout > 0 {
		client.Timeout = timeout
	}
	return client, nil
}

func parseAndValidateProxyURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty proxy URL")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("malformed proxy URL %q", types.RedactURL(trimmed))
	}
	u.Scheme = strings.ToLower(strings.TrimSpace(u.Scheme))
	if u.Scheme == "" {
		return nil, fmt.Errorf("missing scheme in proxy URL %q (supported: http, https, socks5, socks5h)", types.RedactURL(trimmed))
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("missing host in proxy URL %q", types.RedactURL(trimmed))
	}
	return u, nil
}

func configureProxyTransport(tr *http.Transport, rawProxyURL string, baseDialer *net.Dialer) error {
	u, err := parseAndValidateProxyURL(rawProxyURL)
	if err != nil {
		return fmt.Errorf("transport: %w", err)
	}

	switch u.Scheme {
	case "http", "https":
		tr.Proxy = http.ProxyURL(u)
		return nil
	case "socks5", "socks5h":
		return configureSOCKS5Transport(tr, u, baseDialer)
	default:
		return fmt.Errorf("transport: unsupported proxy scheme %q (supported: http, https, socks5, socks5h)", u.Scheme)
	}
}

func configureSOCKS5Transport(tr *http.Transport, u *url.URL, baseDialer *net.Dialer) error {
	// For socks5:// (as opposed to socks5h://), resolve non-IP hostnames locally before dialing SOCKS5
	// when possible; for socks5h://, always send domain names directly over SOCKS5 (ATYP=0x03) so DNS
	// leaks are prevented and remote proxy DNS resolution is used.
	resolveLocally := u.Scheme == "socks5"

	dialer, err := proxy.FromURL(u, baseDialer)
	if err != nil {
		// Ensure error messages never leak user credentials.
		return fmt.Errorf("transport: initialize SOCKS5 dialer for %s: %s", types.RedactURL(u.String()), types.RedactURL(err.Error()))
	}

	tr.Proxy = nil
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		targetAddr := addr
		if resolveLocally {
			host, port, splitErr := net.SplitHostPort(addr)
			if splitErr == nil && host != "" && net.ParseIP(host) == nil && !strings.EqualFold(host, "localhost") {
				ips, lookupErr := net.DefaultResolver.LookupIPAddr(ctx, host)
				if lookupErr == nil && len(ips) > 0 {
					targetAddr = net.JoinHostPort(ips[0].IP.String(), port)
				}
			}
		}

		if cd, ok := dialer.(proxy.ContextDialer); ok {
			return cd.DialContext(ctx, network, targetAddr)
		}

		type dialRes struct {
			conn net.Conn
			err  error
		}
		ch := make(chan dialRes, 1)
		go func() {
			c, dErr := dialer.Dial(network, targetAddr)
			ch <- dialRes{conn: c, err: dErr}
		}()
		select {
		case <-ctx.Done():
			go func() {
				res := <-ch
				if res.conn != nil {
					_ = res.conn.Close()
				}
			}()
			return nil, ctx.Err()
		case res := <-ch:
			return res.conn, res.err
		}
	}
	return nil
}

// DetectWARP iterates through candidateAddrs (e.g. "127.0.0.1:40000", "127.0.0.1:40001")
// and performs both a TCP connection check and an RFC 1928 SOCKS5 No-Auth greeting
// (sending [0x05, 0x01, 0x00] and requiring exact [0x05, 0x00] response) so non-SOCKS5
// services or authenticated proxies are never misidentified as Cloudflare WARP.
func DetectWARP(ctx context.Context, candidateAddrs []string) (string, bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	for _, raw := range candidateAddrs {
		if ctx.Err() != nil {
			return "", false
		}
		addr := config.NormalizeWARPAddr(raw)
		if addr == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(addr); err != nil {
			continue
		}
		if probeSOCKS5NoAuth(ctx, addr, defaultWARPProbeTimeout) {
			return addr, true
		}
	}
	return "", false
}

func probeSOCKS5NoAuth(ctx context.Context, addr string, perAddrTimeout time.Duration) bool {
	probeCtx, cancel := context.WithTimeout(ctx, perAddrTimeout)
	defer cancel()

	dialer := net.Dialer{Timeout: perAddrTimeout}
	conn, err := dialer.DialContext(probeCtx, "tcp", addr)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(perAddrTimeout)
	if ctxDeadline, ok := probeCtx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return false
	}

	// RFC 1928 Client Greeting: VER=0x05, NMETHODS=0x01, METHODS=[0x00 (NO AUTHENTICATION REQUIRED)]
	greeting := []byte{0x05, 0x01, 0x00}
	if _, err := conn.Write(greeting); err != nil {
		return false
	}

	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return false
	}
	return resp[0] == 0x05 && resp[1] == 0x00
}
