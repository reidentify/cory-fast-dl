package transport_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/reidentify/cory-fast-dl/pkg/simnet"
	"github.com/reidentify/cory-fast-dl/pkg/transport"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

func TestNewHTTPClient_HTTPSDowngradeBlockedAndLoopbackHTTPAllowed(t *testing.T) {
	t.Parallel()

	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hop" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "plain-payload")
	}))
	defer plainSrv.Close()

	// 1. HTTPS server redirecting to plaintext HTTP MUST be blocked against downgrade attacks.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plainSrv.URL+"/final", http.StatusFound)
	}))
	defer tlsSrv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(tlsSrv.Certificate())
	tlsCfg := &tls.Config{RootCAs: pool}

	client, err := transport.NewHTTPClientWithTLS(types.RouteConfig{
		ID:   "direct",
		Kind: types.RouteDirect,
	}, 5*time.Second, tlsCfg)
	if err != nil {
		t.Fatalf("NewHTTPClientWithTLS failed: %v", err)
	}

	resp, err := client.Get(tlsSrv.URL + "/start")
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("expected HTTPS -> HTTP redirect downgrade to fail, but got nil error")
	}
	if !errors.Is(err, transport.ErrHTTPSDowngrade) {
		t.Fatalf("expected ErrHTTPSDowngrade, got: %v", err)
	}

	// 2. Local loopback HTTP simulation target redirecting to local loopback HTTP MUST succeed.
	resp2, err := client.Get(plainSrv.URL + "/hop")
	if err != nil {
		t.Fatalf("expected local loopback http -> http redirect to succeed, got: %v", err)
	}
	body, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if string(body) != "plain-payload" {
		t.Fatalf("unexpected body %q", string(body))
	}
}

func TestNewHTTPClient_ProxyProtocolsAndAuth(t *testing.T) {
	t.Parallel()

	origin, err := simnet.NewOriginServer([]byte("cory-proxy-test-payload-0123456789"))
	if err != nil {
		t.Fatalf("NewOriginServer: %v", err)
	}
	defer func() { _ = origin.Close() }()

	socksAuth, err := simnet.NewSOCKS5ProxyServer(simnet.SOCKS5Config{
		Username: "alice",
		Password: "secretPassword42",
	})
	if err != nil {
		t.Fatalf("NewSOCKS5ProxyServer: %v", err)
	}
	defer func() { _ = socksAuth.Close() }()

	httpAuth, err := simnet.NewHTTPProxyServer(simnet.HTTPProxyConfig{
		Username: "bob",
		Password: "httpSecret99",
	})
	if err != nil {
		t.Fatalf("NewHTTPProxyServer: %v", err)
	}
	defer func() { _ = httpAuth.Close() }()

	cases := []struct {
		name     string
		proxyURL string
	}{
		{name: "SOCKS5 with RFC1929 auth", proxyURL: socksAuth.ProxyURL()},
		{name: "SOCKS5h with RFC1929 auth", proxyURL: socksAuth.SOCKS5HURL()},
		{name: "HTTP proxy with Basic auth", proxyURL: httpAuth.ProxyURL()},
	}

	targetURL := origin.AssetURL("test.bin")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, cErr := transport.NewHTTPClient(types.RouteConfig{
				ID:       "proxy",
				Kind:     types.RouteProxy,
				ProxyURL: tc.proxyURL,
			}, 5*time.Second)
			if cErr != nil {
				t.Fatalf("NewHTTPClient(%s): %v", tc.name, cErr)
			}
			resp, rErr := c.Get(targetURL)
			if rErr != nil {
				t.Fatalf("GET via %s failed: %v", tc.name, rErr)
			}
			got, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("expected 200 OK via %s, got %d", tc.name, resp.StatusCode)
			}
			if string(got) != string(origin.Payload()) {
				t.Fatalf("payload mismatch via %s", tc.name)
			}
		})
	}

	// HTTPS CONNECT tunnel via HTTPProxyServer
	tlsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "connect-tunnel-ok")
	}))
	defer tlsOrigin.Close()

	pool := x509.NewCertPool()
	pool.AddCert(tlsOrigin.Certificate())
	connectClient, err := transport.NewHTTPClientWithTLS(types.RouteConfig{
		ID:       "http-connect",
		Kind:     types.RouteProxy,
		ProxyURL: httpAuth.ProxyURL(),
	}, 5*time.Second, &tls.Config{RootCAs: pool})
	if err != nil {
		t.Fatalf("NewHTTPClientWithTLS CONNECT: %v", err)
	}
	cResp, err := connectClient.Get(tlsOrigin.URL)
	if err != nil {
		t.Fatalf("HTTPS GET over HTTP CONNECT proxy failed: %v", err)
	}
	cBody, _ := io.ReadAll(cResp.Body)
	_ = cResp.Body.Close()
	if string(cBody) != "connect-tunnel-ok" {
		t.Fatalf("unexpected CONNECT response body %q", string(cBody))
	}

	// Wrong SOCKS5 password must fail.
	badClient, err := transport.NewHTTPClient(types.RouteConfig{
		ID:       "bad-socks",
		Kind:     types.RouteProxy,
		ProxyURL: "socks5://alice:wrongPass@" + socksAuth.Addr(),
	}, 3*time.Second)
	if err != nil {
		t.Fatalf("NewHTTPClient bad-socks: %v", err)
	}
	if badResp, badErr := badClient.Get(targetURL); badErr == nil {
		_ = badResp.Body.Close()
		t.Fatal("expected SOCKS5 request with wrong password to fail")
	}
}

func TestDetectWARP_RFC1928Verification(t *testing.T) {
	t.Parallel()

	// 1. Plain HTTP server (not SOCKS5) — must NOT be misidentified as WARP!
	nonSocksHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "hello")
	}))
	defer nonSocksHTTP.Close()
	nonSocksAddr := strings.TrimPrefix(nonSocksHTTP.URL, "http://")

	// 2. Authenticated SOCKS5 server (requires 0x02 auth, rejects 0x00 No-Auth) — must NOT match WARP!
	authSocks, err := simnet.NewSOCKS5ProxyServer(simnet.SOCKS5Config{
		Username: "u",
		Password: "p",
	})
	if err != nil {
		t.Fatalf("NewSOCKS5ProxyServer auth: %v", err)
	}
	defer func() { _ = authSocks.Close() }()

	// 3. Closed loopback port.
	tmpLn, _ := net.Listen("tcp", "127.0.0.1:0")
	closedAddr := tmpLn.Addr().String()
	_ = tmpLn.Close()

	// 4. Genuine RFC 1928 No-Auth SOCKS5 server (Cloudflare WARP simulation).
	warpSrv, err := simnet.NewSOCKS5ProxyServer(simnet.SOCKS5Config{})
	if err != nil {
		t.Fatalf("NewSOCKS5ProxyServer warp: %v", err)
	}
	defer func() { _ = warpSrv.Close() }()

	candidates := []string{
		closedAddr,
		nonSocksAddr,
		authSocks.Addr(),
		"socks5://" + warpSrv.Addr(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	detected, ok := transport.DetectWARP(ctx, candidates)
	if !ok {
		t.Fatal("expected DetectWARP to succeed on valid RFC 1928 SOCKS5 server")
	}
	if detected != warpSrv.Addr() {
		t.Fatalf("DetectWARP returned %q, want %q", detected, warpSrv.Addr())
	}

	// Negative test when only non-WARP endpoints are supplied.
	if addr, found := transport.DetectWARP(ctx, []string{closedAddr, nonSocksAddr, authSocks.Addr()}); found {
		t.Fatalf("expected DetectWARP to reject non-SOCKS5 / auth-SOCKS5 ports, got %q", addr)
	}

	// RouteWARP HTTP client end-to-end check.
	origin, err := simnet.NewOriginServer([]byte("warp-routed-payload"))
	if err != nil {
		t.Fatalf("NewOriginServer: %v", err)
	}
	defer func() { _ = origin.Close() }()

	warpClient, err := transport.NewHTTPClient(types.RouteConfig{
		ID:       "warp",
		Kind:     types.RouteWARP,
		ProxyURL: detected,
	}, 5*time.Second)
	if err != nil {
		t.Fatalf("NewHTTPClient WARP: %v", err)
	}
	resp, err := warpClient.Get(origin.AssetURL("warp.bin"))
	if err != nil {
		t.Fatalf("GET via WARP failed: %v", err)
	}
	data, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(data) != "warp-routed-payload" {
		t.Fatalf("unexpected WARP payload %q", string(data))
	}
}
