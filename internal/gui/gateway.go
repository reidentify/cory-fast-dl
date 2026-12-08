package gui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/reidentify/cory-fast-dl/pkg/config"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

// GatewayLink describes a local HTTP streaming gateway endpoint (/api/gateway)
// bridging direct, custom proxy, or Cloudflare WARP tunnels to standard HTTP clients.
type GatewayLink struct {
	Route       string `json:"route"`        // "warp" | "proxy" | "direct"
	Name        string `json:"name"`         // Human-readable route label
	Available   bool   `json:"available"`    // Whether the backing transport is configured/online
	Via         string `json:"via,omitempty"`
	GatewayURL  string `json:"gateway_url"`  // Absolute URL based on incoming Host
	RelativeURL string `json:"relative_url"` // Relative path "/api/gateway?..."
	CurlCmd     string `json:"curl_cmd"`     // Ready-to-copy curl command
}

func buildGatewayLinks(baseURL, targetURL, fileName string, cfg *config.Config, warpAddr string, warpOnline bool) []GatewayLink {
	cleanedTarget := strings.TrimSpace(targetURL)
	if cleanedTarget == "" {
		return nil
	}
	u, err := url.Parse(cleanedTarget)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil
	}

	outName := sanitizeDownloadFilename(fileName, u.Path)
	makeLink := func(route, label string, available bool, via string) GatewayLink {
		q := url.Values{}
		q.Set("url", cleanedTarget)
		q.Set("route", route)
		if outName != "" {
			q.Set("filename", outName)
		}
		rel := "/api/gateway?" + q.Encode()
		abs := strings.TrimRight(baseURL, "/") + rel
		curlCmd := fmt.Sprintf("curl -fL %s -o %s", shellSingleQuote(abs), shellSingleQuote(outName))
		return GatewayLink{
			Route:       route,
			Name:        label,
			Available:   available,
			Via:         types.RedactURL(via),
			GatewayURL:  abs,
			RelativeURL: rel,
			CurlCmd:     curlCmd,
		}
	}

	warpVia := ""
	if warpAddr != "" {
		warpVia = config.WARPSocksURL(warpAddr)
	} else if cfg != nil {
		addrs := cfg.EffectiveWARPAddrs()
		if len(addrs) > 0 {
			warpVia = config.WARPSocksURL(addrs[0])
		}
	}
	proxyVia := ""
	hasProxy := false
	if cfg != nil && strings.TrimSpace(cfg.ProxyURL) != "" {
		hasProxy = true
		proxyVia = cfg.RedactedProxyURL()
	}

	return []GatewayLink{
		makeLink(string(types.RouteWARP), "本机网关 · Cloudflare WARP 隧道", warpOnline || (cfg != nil && cfg.UseWARP && warpVia != ""), warpVia),
		makeLink(string(types.RouteProxy), "本机网关 · 自定义代理隧道", hasProxy, proxyVia),
		makeLink(string(types.RouteDirect), "本机网关 · 本机直连透传", true, "direct"),
	}
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sanitizeDownloadFilename(explicit, urlPath string) string {
	candidate := strings.TrimSpace(explicit)
	if candidate == "" {
		base := path.Base(strings.TrimRight(urlPath, "/"))
		if base != "" && base != "." && base != "/" {
			candidate = base
		}
	}
	if candidate == "" {
		candidate = "download.bin"
	}
	var b strings.Builder
	for _, r := range candidate {
		if r < 0x20 || r == '"' || r == '\\' || r == '/' || r == ':' {
			b.WriteByte('_')
			continue
		}
		b.WriteRune(r)
	}
	res := strings.TrimSpace(b.String())
	if res == "" || res == "." || res == ".." {
		return "download.bin"
	}
	return res
}

func (s *Server) handleGateway(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET and HEAD are supported on /api/gateway", types.ExitGeneralErr)
		return
	}

	rawTarget := strings.TrimSpace(r.URL.Query().Get("url"))
	if rawTarget == "" {
		writeJSONError(w, http.StatusBadRequest, "missing_url", "query parameter 'url' is required", types.ExitGeneralErr)
		return
	}

	targetU, err := url.Parse(rawTarget)
	if err != nil || (targetU.Scheme != "http" && targetU.Scheme != "https") || targetU.Host == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid_url", "target url must be a valid http or https URL", types.ExitGeneralErr)
		return
	}

	// Block self-recursive gateway loops and cloud instance metadata SSRF IP literals.
	if strings.EqualFold(targetU.Host, r.Host) && strings.HasPrefix(targetU.Path, "/api/") {
		writeJSONError(w, http.StatusBadRequest, "gateway_loop_blocked", "recursive gateway targeting is prohibited", types.ExitGeneralErr)
		return
	}
	if isBlockedMetadataHost(targetU.Hostname()) {
		writeJSONError(w, http.StatusForbidden, "ssrf_blocked", "access to link-local metadata endpoints is prohibited", types.ExitGeneralErr)
		return
	}

	routeParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("route")))
	if routeParam == "" {
		routeParam = string(types.RouteDirect)
	}

	transport, routeLabel, err := s.buildGatewayTransport(r.Context(), routeParam)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "gateway_route_unavailable", err.Error(), types.ExitGeneralErr)
		return
	}
	defer transport.CloseIdleConnections()

	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetU.String(), nil)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "request_build_failed", err.Error(), types.ExitGeneralErr)
		return
	}

	for _, hdr := range []string{"Range", "If-Range", "If-None-Match", "If-Modified-Since"} {
		if val := strings.TrimSpace(r.Header.Get(hdr)); val != "" {
			upReq.Header.Set(hdr, val)
		}
	}
	ua := strings.TrimSpace(r.Header.Get("User-Agent"))
	if ua == "" {
		ua = "cory-fast-dl-gateway/" + Version
	}
	upReq.Header.Set("User-Agent", ua)

	client := &http.Client{
		Transport: transport,
	}
	resp, err := client.Do(upReq)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "upstream_fetch_failed", types.RedactURL(err.Error()), types.ExitGeneralErr)
		return
	}
	defer resp.Body.Close()

	// Copy safe download-related upstream headers.
	for _, hdr := range []string{
		"Content-Length",
		"Content-Range",
		"Accept-Ranges",
		"ETag",
		"Last-Modified",
	} {
		if val := resp.Header.Get(hdr); val != "" {
			w.Header().Set(hdr, val)
		}
	}

	ct := strings.TrimSpace(resp.Header.Get("Content-Type"))
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Cory-Gateway-Route", routeLabel)

	// Always enforce attachment Content-Disposition so untrusted upstream HTML/SVG payloads
	// can never execute in the GUI origin while giving browsers/phones a clean filename.
	if cd := strings.TrimSpace(resp.Header.Get("Content-Disposition")); cd != "" &&
		strings.HasPrefix(strings.ToLower(cd), "attachment") {
		w.Header().Set("Content-Disposition", cd)
	} else {
		fname := sanitizeDownloadFilename(r.URL.Query().Get("filename"), targetU.Path)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
	}

	w.WriteHeader(resp.StatusCode)
	if r.Method == http.MethodHead {
		return
	}

	flusher, canFlush := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return
			}
			return
		}
	}
}

func isBlockedMetadataHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "metadata.google.internal" || h == "169.254.169.254" {
		return true
	}
	ip := net.ParseIP(h)
	if ip != nil && ip.IsLinkLocalUnicast() {
		return true
	}
	return false
}

func (s *Server) buildGatewayTransport(ctx context.Context, route string) (*http.Transport, string, error) {
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	base := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   12 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
	}

	switch types.RouteKind(route) {
	case types.RouteDirect:
		base.Proxy = nil
		return base, string(types.RouteDirect), nil

	case types.RouteProxy:
		s.mu.RLock()
		rawProxy := strings.TrimSpace(s.cfg.ProxyURL)
		s.mu.RUnlock()
		if rawProxy == "" {
			return nil, "", errors.New("no custom proxy_url is configured")
		}
		proxyU, err := parseFlexibleProxyURL(rawProxy)
		if err != nil {
			return nil, "", err
		}
		base.Proxy = http.ProxyURL(proxyU)
		return base, string(types.RouteProxy), nil

	case types.RouteWARP:
		warpAddr := ""
		if s.eng != nil {
			if detected, ok := s.eng.DetectWARP(ctx); ok && strings.TrimSpace(detected) != "" {
				warpAddr = detected
			}
		}
		if warpAddr == "" {
			s.mu.RLock()
			addrs := s.cfg.EffectiveWARPAddrs()
			s.mu.RUnlock()
			if len(addrs) > 0 {
				warpAddr = addrs[0]
			}
		}
		socksRaw := config.WARPSocksURL(warpAddr)
		if socksRaw == "" {
			return nil, "", errors.New("no Cloudflare WARP endpoint detected or configured")
		}
		warpU, err := url.Parse(socksRaw)
		if err != nil {
			return nil, "", fmt.Errorf("invalid WARP socks5 url: %w", err)
		}
		base.Proxy = http.ProxyURL(warpU)
		return base, string(types.RouteWARP), nil

	default:
		return nil, "", fmt.Errorf("unsupported gateway route %q (expected warp, proxy, or direct)", route)
	}
}

func parseFlexibleProxyURL(raw string) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return nil, errors.New("invalid proxy URL format")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
		return u, nil
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
}
