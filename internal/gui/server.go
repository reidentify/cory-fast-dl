package gui

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/reidentify/cory-fast-dl/pkg/config"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

// Version identifies the embedded Web GUI build version (injectable via -ldflags).
var Version = "0.1.0"

// StrictCSP enforces zero external CDN assets, inline scripts, or cross-origin exfiltration.
const StrictCSP = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'"

const authCookieName = "cory_gui_session"

// Options configures the embedded Web GUI & Local Streaming Gateway server.
type Options struct {
	ListenAddr string
	Headless   bool
	AuthToken  string
	ConfigPath string
}

// Server hosts the Zero-CDN PWA frontend, REST/SSE APIs, and local streaming proxy gateway.
type Server struct {
	mu            sync.RWMutex
	cfg           *config.Config
	eng           types.Engine
	opts          Options
	listenAddr    string
	persistConfig bool

	baseCtx    context.Context
	baseCancel context.CancelFunc

	broker  *sseBroker
	jobs    *jobManager
	webFS   fs.FS
	handler http.Handler
}

// NewServer constructs a configured GUI Server and prebuilds its HTTP middleware stack.
// Callers may mount srv.Handler() directly on httptest.NewServer for zero-port-conflict testing.
func NewServer(cfg *config.Config, eng types.Engine, opts Options) *Server {
	var workingCfg *config.Config
	if cfg == nil {
		workingCfg = config.DefaultConfig()
	} else {
		workingCfg = cfg.Clone()
	}
	workingCfg.Normalize()

	addr := strings.TrimSpace(opts.ListenAddr)
	if addr == "" {
		addr = strings.TrimSpace(workingCfg.GUIListenAddr)
	}
	if addr == "" {
		addr = config.DefaultGUIListenAddr
	}
	opts.ListenAddr = addr

	subFS, err := StaticFS()
	if err != nil {
		panic(fmt.Sprintf("gui: failed to initialize embedded web assets: %v", err))
	}

	baseCtx, baseCancel := context.WithCancel(context.Background())
	broker := newSSEBroker()
	s := &Server{
		cfg:        workingCfg,
		eng:        eng,
		opts:       opts,
		listenAddr: addr,
		baseCtx:    baseCtx,
		baseCancel: baseCancel,
		broker:     broker,
		jobs:       newJobManager(broker),
		webFS:      subFS,
	}
	s.handler = s.buildHandler()
	return s
}

// Handler returns the root http.Handler wrapped with CSP, CSRF, and optional AuthToken middleware.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// ListenAddr returns the resolved TCP listen address (defaulting to 127.0.0.1:18990).
func (s *Server) ListenAddr() string {
	return s.listenAddr
}

// Close cancels any active background download jobs managed by this Server instance.
func (s *Server) Close() {
	s.jobs.cancelAll()
	s.baseCancel()
}

// Run binds the TCP listener, optionally opens a standalone desktop app window (--app=...),
// and serves the GUI until ctx is canceled.
func Run(ctx context.Context, cfg *config.Config, eng types.Engine, opts Options) error {
	srv := NewServer(cfg, eng, opts)
	srv.persistConfig = true
	defer srv.Close()

	ln, err := net.Listen("tcp", srv.ListenAddr())
	if err != nil {
		return fmt.Errorf("listen gui server on %q: %w", srv.ListenAddr(), err)
	}
	defer ln.Close()

	actualURL := resolveLocalAppURL(ln.Addr().String(), opts.AuthToken)

	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if serveErr := httpSrv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	if !opts.Headless {
		go func() {
			_ = OpenAppWindow(actualURL)
		}()
	}

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		return nil
	case serveErr := <-errCh:
		return serveErr
	}
}

func resolveLocalAppURL(boundAddr, authToken string) string {
	host, port, err := net.SplitHostPort(boundAddr)
	if err != nil {
		return "http://" + boundAddr
	}
	switch host {
	case "", "0.0.0.0", "::", "[::]":
		host = "127.0.0.1"
	}
	u := "http://" + net.JoinHostPort(host, port)
	if tok := strings.TrimSpace(authToken); tok != "" {
		// Pass initial token via URL fragment (#token=...) so it never traverses HTTP logs/referrers.
		u += "#token=" + url.QueryEscape(tok)
	}
	return u
}

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()

	// REST, Gateway & SSE routes
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/config", s.handleConfig)
	mux.HandleFunc("/api/resolve", s.handleResolve)
	mux.HandleFunc("/api/gateway", s.handleGateway)
	mux.HandleFunc("/api/bench", s.handleBench)
	mux.HandleFunc("/api/download", s.handleDownload)
	mux.HandleFunc("/api/jobs", s.handleJobs)
	mux.HandleFunc("/api/jobs/", s.handleJobAction)
	mux.HandleFunc("/api/events", s.handleEvents)
	mux.HandleFunc("/api/verify", s.handleVerify)

	// Embedded Zero-CDN PWA static shell
	mux.HandleFunc("/", s.handleStatic)

	return s.withSecurityMiddleware(mux)
}

func (s *Server) withSecurityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", StrictCSP)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")

		isAPI := strings.HasPrefix(r.URL.Path, "/api/")
		if isAPI {
			if err := verifySameOriginCSRF(r); err != nil {
				writeJSONError(w, http.StatusForbidden, "csrf_blocked", err.Error(), types.ExitGeneralErr)
				return
			}
			if !s.verifyRequestAuth(w, r) {
				writeJSONError(w, http.StatusUnauthorized, "unauthorized", "valid Authorization: Bearer <token> or X-Cory-Token header required", types.ExitGeneralErr)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func verifySameOriginCSRF(r *http.Request) error {
	// Reject explicit browser cross-site fetch metadata indicators on API endpoints.
	if secSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); secSite == "cross-site" {
		return errors.New("cross-site browser request blocked by same-origin policy")
	}

	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if origin == "null" {
			return errors.New("opaque/null Origin blocked by same-origin policy")
		}
		u, err := url.Parse(origin)
		if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
			return fmt.Errorf("cross-origin request from %q rejected", origin)
		}
		return nil
	}

	// For state-mutating requests without Origin, validate Referer if supplied by the user agent.
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
		if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
			u, err := url.Parse(ref)
			if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
				return errors.New("cross-origin Referer rejected")
			}
		}
	}
	return nil
}

func (s *Server) verifyRequestAuth(w http.ResponseWriter, r *http.Request) bool {
	expected := strings.TrimSpace(s.opts.AuthToken)
	if expected == "" {
		return true
	}

	candidate := ""
	authenticatedViaHeader := false

	if authHdr := strings.TrimSpace(r.Header.Get("Authorization")); authHdr != "" {
		if len(authHdr) > 7 && strings.EqualFold(authHdr[:7], "Bearer ") {
			candidate = strings.TrimSpace(authHdr[7:])
			authenticatedViaHeader = true
		}
	}
	if candidate == "" {
		if xTok := strings.TrimSpace(r.Header.Get("X-Cory-Token")); xTok != "" {
			candidate = xTok
			authenticatedViaHeader = true
		}
	}
	if candidate == "" {
		if c, err := r.Cookie(authCookieName); err == nil && c != nil {
			candidate = strings.TrimSpace(c.Value)
		}
	}
	if candidate == "" && (r.URL.Path == "/api/events" || r.URL.Path == "/api/gateway") {
		candidate = strings.TrimSpace(r.URL.Query().Get("token"))
	}

	if len(candidate) != len(expected) || subtle.ConstantTimeCompare([]byte(candidate), []byte(expected)) != 1 {
		return false
	}

	// Mint a SameSite=Strict HttpOnly cookie when authenticated via header so EventSource (/api/events)
	// and direct browser gateway clicks authenticate seamlessly without putting tokens in URLs.
	if authenticatedViaHeader {
		http.SetCookie(w, &http.Cookie{
			Name:     authCookieName,
			Value:    expected,
			Path:     "/api",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
	}
	return true
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	cleanPath := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if cleanPath == "" || cleanPath == "." {
		cleanPath = "index.html"
	}

	data, err := fs.ReadFile(s.webFS, cleanPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	switch {
	case strings.HasSuffix(cleanPath, ".html"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
	case strings.HasSuffix(cleanPath, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
	case strings.HasSuffix(cleanPath, ".js"):
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		if cleanPath == "sw.js" {
			w.Header().Set("Service-Worker-Allowed", "/")
		}
	case strings.HasSuffix(cleanPath, ".webmanifest"):
		w.Header().Set("Content-Type", "application/manifest+json; charset=utf-8")
	case strings.HasSuffix(cleanPath, ".svg"):
		w.Header().Set("Content-Type", "image/svg+xml")
	default:
		w.Header().Set("Content-Type", "application/octet-stream")
	}

	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

type healthResponse struct {
	Status       string     `json:"status"`
	Version      string     `json:"version"`
	ListenAddr   string     `json:"listen_addr"`
	AuthRequired bool       `json:"auth_required"`
	WARP         warpStatus `json:"warp"`
	ServerTime   time.Time  `json:"server_time"`
}

type warpStatus struct {
	Online   bool   `json:"online"`
	Addr     string `json:"addr,omitempty"`
	SocksURL string `json:"socks_url,omitempty"`
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required", types.ExitGeneralErr)
		return
	}

	var addr string
	var online bool
	if s.eng != nil {
		addr, online = s.eng.DetectWARP(r.Context())
	}

	resp := healthResponse{
		Status:       "ok",
		Version:      Version,
		ListenAddr:   s.listenAddr,
		AuthRequired: strings.TrimSpace(s.opts.AuthToken) != "",
		WARP: warpStatus{
			Online:   online,
			Addr:     addr,
			SocksURL: config.WARPSocksURL(addr),
		},
		ServerTime: time.Now().UTC(),
	}
	writeJSON(w, http.StatusOK, resp)
}

type configUpdatePatch struct {
	ProxyURL            *string                 `json:"proxy_url"`
	UseWARP             *bool                   `json:"use_warp"`
	WARPAddr            *string                 `json:"warp_addr"`
	WARPCandidateAddrs  *[]string               `json:"warp_candidate_addrs"`
	Concurrency         *int                    `json:"concurrency"`
	ChunkSize           *int64                  `json:"chunk_size"`
	AutoRoute           *bool                   `json:"auto_route"`
	Resume              *bool                   `json:"resume"`
	BenchProbeBytes     *int64                  `json:"bench_probe_bytes"`
	BenchLatencySamples *int                    `json:"bench_latency_samples"`
	BenchTimeoutSeconds *int                    `json:"bench_timeout_seconds"`
	AllowUnverified     *bool                   `json:"allow_unverified"`
	Quarantine          *types.QuarantinePolicy `json:"quarantine"`
	DownloadDir         *string                 `json:"download_dir"`
	Mirrors             *[]config.MirrorRule    `json:"mirrors"`
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		redacted := s.cfg.Redacted()
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, redacted)

	case http.MethodPost:
		var patch configUpdatePatch
		if err := decodeJSONBody(r, &patch); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_json", err.Error(), types.ExitGeneralErr)
			return
		}

		if patch.Concurrency != nil && (*patch.Concurrency < 1 || *patch.Concurrency > 128) {
			writeJSONError(w, http.StatusBadRequest, "invalid_concurrency", "concurrency must be between 1 and 128", types.ExitGeneralErr)
			return
		}

		s.mu.Lock()
		next := s.cfg.Clone()
		prevRedactedProxy := next.RedactedProxyURL()

		if patch.ProxyURL != nil {
			incoming := strings.TrimSpace(*patch.ProxyURL)
			// Preserve raw in-memory credentials when the UI echoes back the unchanged "***" masked value.
			if incoming != prevRedactedProxy {
				next.ProxyURL = incoming
			}
		}
		if patch.UseWARP != nil {
			next.UseWARP = *patch.UseWARP
		}
		if patch.WARPAddr != nil {
			next.WARPAddr = config.NormalizeWARPAddr(*patch.WARPAddr)
		}
		if patch.WARPCandidateAddrs != nil {
			next.WARPCandidateAddrs = append([]string(nil), (*patch.WARPCandidateAddrs)...)
		}
		if patch.Concurrency != nil {
			next.Concurrency = *patch.Concurrency
		}
		if patch.ChunkSize != nil {
			next.ChunkSize = *patch.ChunkSize
		}
		if patch.AutoRoute != nil {
			next.AutoRoute = *patch.AutoRoute
		}
		if patch.Resume != nil {
			next.Resume = *patch.Resume
		}
		if patch.BenchProbeBytes != nil {
			next.BenchProbeBytes = *patch.BenchProbeBytes
		}
		if patch.BenchLatencySamples != nil {
			next.BenchLatencySamples = *patch.BenchLatencySamples
		}
		if patch.BenchTimeoutSeconds != nil {
			next.BenchTimeoutSeconds = *patch.BenchTimeoutSeconds
		}
		if patch.AllowUnverified != nil {
			next.AllowUnverified = *patch.AllowUnverified
		}
		if patch.Quarantine != nil {
			next.Quarantine = *patch.Quarantine
		}
		if patch.DownloadDir != nil {
			next.DownloadDir = strings.TrimSpace(*patch.DownloadDir)
		}
		if patch.Mirrors != nil {
			oldByEndpoint := make(map[string]string, len(next.Mirrors))
			for _, m := range next.Mirrors {
				oldByEndpoint[types.RedactURL(m.Endpoint)] = m.Endpoint
			}
			updatedMirrors := make([]config.MirrorRule, len(*patch.Mirrors))
			for i, m := range *patch.Mirrors {
				m.Name = strings.TrimSpace(m.Name)
				m.MatchHost = strings.TrimSpace(m.MatchHost)
				m.Endpoint = strings.TrimSpace(m.Endpoint)
				if rawEp, ok := oldByEndpoint[m.Endpoint]; ok {
					m.Endpoint = rawEp
				}
				updatedMirrors[i] = m
			}
			next.Mirrors = updatedMirrors
		}

		next.Normalize()
		s.cfg = next
		persist := s.persistConfig
		cfgPath := strings.TrimSpace(s.opts.ConfigPath)
		redacted := s.cfg.Redacted()
		toSave := s.cfg.Clone()
		s.mu.Unlock()

		if persist {
			if cfgPath != "" {
				_ = config.SaveTo(cfgPath, toSave)
			} else {
				_ = config.Save(toSave)
			}
		}
		writeJSON(w, http.StatusOK, redacted)

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET or POST required", types.ExitGeneralErr)
	}
}

type resolveAPIRequest struct {
	Input          string              `json:"input"`
	OS             string              `json:"os,omitempty"`
	Arch           string              `json:"arch,omitempty"`
	AssetFilter    string              `json:"asset_filter,omitempty"`
	PreferredProxy string              `json:"preferred_proxy,omitempty"`
	UseWARP        *bool               `json:"use_warp,omitempty"`
	Mirrors        []config.MirrorRule `json:"mirrors,omitempty"`
}

// ResolveResponse embeds types.ResolveResult and adds local HTTP streaming gateway direct links.
type ResolveResponse struct {
	types.ResolveResult
	GatewayLinks []GatewayLink `json:"gateway_links"`
}

func (s *Server) handleResolve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required", types.ExitGeneralErr)
		return
	}
	if s.eng == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "engine_unavailable", "core engine is not attached", types.ExitGeneralErr)
		return
	}

	var apiReq resolveAPIRequest
	if err := decodeJSONBody(r, &apiReq); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json", err.Error(), types.ExitGeneralErr)
		return
	}
	apiReq.Input = strings.TrimSpace(apiReq.Input)
	if apiReq.Input == "" {
		writeJSONError(w, http.StatusBadRequest, "missing_input", "field 'input' is required", types.ExitGeneralErr)
		return
	}

	s.mu.RLock()
	cfgSnap := s.cfg.Clone()
	s.mu.RUnlock()

	useWARP := cfgSnap.UseWARP
	if apiReq.UseWARP != nil {
		useWARP = *apiReq.UseWARP
	}
	prefProxy := strings.TrimSpace(apiReq.PreferredProxy)
	if prefProxy == "" || prefProxy == cfgSnap.RedactedProxyURL() {
		prefProxy = cfgSnap.ProxyURL
	}
	mirrors := apiReq.Mirrors
	if mirrors == nil {
		mirrors = cfgSnap.ActiveMirrors()
	}

	res, err := s.eng.Resolve(r.Context(), types.ResolveRequest{
		Input:          apiReq.Input,
		OS:             strings.TrimSpace(apiReq.OS),
		Arch:           strings.TrimSpace(apiReq.Arch),
		AssetFilter:    strings.TrimSpace(apiReq.AssetFilter),
		PreferredProxy: prefProxy,
		UseWARP:        useWARP,
		Mirrors:        mirrors,
	})
	if err != nil {
		writeEngineError(w, err)
		return
	}
	if res == nil {
		writeJSONError(w, http.StatusInternalServerError, "empty_resolve_result", "engine returned nil resolve result", types.ExitGeneralErr)
		return
	}

	safeRes := redactResolveResult(*res)
	targetForGateway := safeRes.OriginURL
	if targetForGateway == "" && len(safeRes.Candidates) > 0 {
		targetForGateway = safeRes.Candidates[0].URL
	}

	warpAddr, warpOnline := s.eng.DetectWARP(r.Context())
	baseURL := requestBaseURL(r)
	gwLinks := buildGatewayLinks(baseURL, targetForGateway, safeRes.FileName, cfgSnap, warpAddr, warpOnline)

	writeJSON(w, http.StatusOK, ResolveResponse{
		ResolveResult: safeRes,
		GatewayLinks:  gwLinks,
	})
}

func requestBaseURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		host = config.DefaultGUIListenAddr
	}
	return scheme + "://" + host
}

type benchAPIRequest struct {
	TargetURL      string              `json:"target_url"`
	Proxies        []string            `json:"proxies,omitempty"`
	IncludeDirect  *bool               `json:"include_direct,omitempty"`
	IncludeWARP    *bool               `json:"include_warp,omitempty"`
	IncludeMirrors *bool               `json:"include_mirrors,omitempty"`
	Routes         []types.RouteConfig `json:"routes,omitempty"`
	ProbeBytes     int64               `json:"probe_bytes,omitempty"`
	LatencySamples int                 `json:"latency_samples,omitempty"`
	TimeoutSeconds int                 `json:"timeout_seconds,omitempty"`
}

func (s *Server) handleBench(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required", types.ExitGeneralErr)
		return
	}
	if s.eng == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "engine_unavailable", "core engine is not attached", types.ExitGeneralErr)
		return
	}

	var req benchAPIRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json", err.Error(), types.ExitGeneralErr)
		return
	}
	req.TargetURL = strings.TrimSpace(req.TargetURL)
	if req.TargetURL == "" {
		writeJSONError(w, http.StatusBadRequest, "missing_target_url", "field 'target_url' is required", types.ExitGeneralErr)
		return
	}

	s.mu.RLock()
	cfgSnap := s.cfg.Clone()
	s.mu.RUnlock()

	routes := req.Routes
	if len(routes) == 0 {
		routes = s.assembleBenchRoutes(r.Context(), req, cfgSnap)
	}

	probeBytes := req.ProbeBytes
	if probeBytes <= 0 {
		probeBytes = cfgSnap.BenchProbeBytes
	}
	samples := req.LatencySamples
	if samples <= 0 {
		samples = cfgSnap.BenchLatencySamples
	}
	timeout := cfgSnap.BenchTimeout()
	if req.TimeoutSeconds > 0 {
		timeout = time.Duration(req.TimeoutSeconds) * time.Second
	}

	report, err := s.eng.Bench(r.Context(), types.BenchOptions{
		TargetURL:      req.TargetURL,
		Routes:         routes,
		ProbeBytes:     probeBytes,
		LatencySamples: samples,
		Timeout:        timeout,
	})
	if err != nil {
		writeEngineError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) assembleBenchRoutes(ctx context.Context, req benchAPIRequest, cfg *config.Config) []types.RouteConfig {
	var routes []types.RouteConfig

	includeDirect := true
	if req.IncludeDirect != nil {
		includeDirect = *req.IncludeDirect
	}
	if includeDirect {
		routes = append(routes, types.RouteConfig{
			ID:   "direct",
			Name: "Direct (官方直连)",
			Kind: types.RouteDirect,
		})
	}

	seenProxies := make(map[string]struct{})
	addProxy := func(raw string, idx int) {
		p := strings.TrimSpace(raw)
		if p == "" {
			return
		}
		if p == cfg.RedactedProxyURL() {
			p = cfg.ProxyURL
		}
		if _, exists := seenProxies[p]; exists {
			return
		}
		seenProxies[p] = struct{}{}
		routes = append(routes, types.RouteConfig{
			ID:       fmt.Sprintf("proxy-%d", idx),
			Name:     fmt.Sprintf("Proxy (%s)", types.RedactURL(p)),
			Kind:     types.RouteProxy,
			ProxyURL: p,
		})
	}

	if cfg.ProxyURL != "" {
		addProxy(cfg.ProxyURL, 1)
	}
	for i, p := range req.Proxies {
		addProxy(p, i+2)
	}

	includeWARP := cfg.UseWARP
	if req.IncludeWARP != nil {
		includeWARP = *req.IncludeWARP
	}
	if includeWARP {
		warpAddr := ""
		if s.eng != nil {
			if detected, ok := s.eng.DetectWARP(ctx); ok && detected != "" {
				warpAddr = detected
			}
		}
		if warpAddr == "" {
			addrs := cfg.EffectiveWARPAddrs()
			if len(addrs) > 0 {
				warpAddr = addrs[0]
			}
		}
		if warpSocks := config.WARPSocksURL(warpAddr); warpSocks != "" {
			routes = append(routes, types.RouteConfig{
				ID:       "warp",
				Name:     fmt.Sprintf("Cloudflare WARP (%s)", config.NormalizeWARPAddr(warpAddr)),
				Kind:     types.RouteWARP,
				ProxyURL: warpSocks,
			})
		}
	}

	includeMirrors := true
	if req.IncludeMirrors != nil {
		includeMirrors = *req.IncludeMirrors
	}
	if includeMirrors {
		for i, m := range cfg.ActiveMirrors() {
			if rewritten, ok := m.RewriteURL(req.TargetURL); ok {
				routes = append(routes, types.RouteConfig{
					ID:                fmt.Sprintf("mirror-%d", i+1),
					Name:              m.Name,
					Kind:              types.RouteMirror,
					MirrorPrefix:      m.Endpoint,
					TargetURLOverride: rewritten,
				})
			}
		}
	}

	return routes
}

type downloadAPIRequest struct {
	Input            string                 `json:"input"`
	OutputPath       string                 `json:"output_path,omitempty"`
	OutputDir        string                 `json:"output_dir,omitempty"`
	Concurrency      int                    `json:"concurrency,omitempty"`
	ChunkSize        int64                  `json:"chunk_size,omitempty"`
	Route            *types.RouteConfig     `json:"route,omitempty"`
	AutoRoute        *bool                  `json:"auto_route,omitempty"`
	Checksum         string                 `json:"checksum,omitempty"`
	ExpectedChecksum *types.ChecksumSpec    `json:"expected_checksum,omitempty"`
	AllowUnverified  *bool                  `json:"allow_unverified,omitempty"`
	Quarantine       types.QuarantinePolicy `json:"quarantine,omitempty"`
	Resume           *bool                  `json:"resume,omitempty"`
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required", types.ExitGeneralErr)
		return
	}
	if s.eng == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "engine_unavailable", "core engine is not attached", types.ExitGeneralErr)
		return
	}

	var req downloadAPIRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json", err.Error(), types.ExitGeneralErr)
		return
	}
	req.Input = strings.TrimSpace(req.Input)
	if req.Input == "" {
		writeJSONError(w, http.StatusBadRequest, "missing_input", "field 'input' is required", types.ExitGeneralErr)
		return
	}

	s.mu.RLock()
	cfgSnap := s.cfg.Clone()
	s.mu.RUnlock()

	dlOpts := types.DefaultDownloadOptions(req.Input)
	dlOpts.OutputPath = strings.TrimSpace(req.OutputPath)
	dlOpts.OutputDir = strings.TrimSpace(req.OutputDir)
	if dlOpts.OutputDir == "" {
		dlOpts.OutputDir = cfgSnap.DownloadDir
	}
	dlOpts.Concurrency = cfgSnap.Concurrency
	if req.Concurrency > 0 {
		dlOpts.Concurrency = req.Concurrency
	}
	dlOpts.ChunkSize = cfgSnap.ChunkSize
	if req.ChunkSize > 0 {
		dlOpts.ChunkSize = req.ChunkSize
	}
	dlOpts.AutoRoute = cfgSnap.AutoRoute
	if req.AutoRoute != nil {
		dlOpts.AutoRoute = *req.AutoRoute
	}
	if req.Route != nil {
		rt := *req.Route
		if rt.ProxyURL == cfgSnap.RedactedProxyURL() {
			rt.ProxyURL = cfgSnap.ProxyURL
		}
		dlOpts.Route = &rt
		if req.AutoRoute == nil {
			dlOpts.AutoRoute = false
		}
	}
	dlOpts.AllowUnverified = cfgSnap.AllowUnverified
	if req.AllowUnverified != nil {
		dlOpts.AllowUnverified = *req.AllowUnverified
	}
	dlOpts.Quarantine = cfgSnap.Quarantine
	if req.Quarantine == types.QuarantineIsolate || req.Quarantine == types.QuarantineDelete {
		dlOpts.Quarantine = req.Quarantine
	}
	dlOpts.Resume = cfgSnap.Resume
	if req.Resume != nil {
		dlOpts.Resume = *req.Resume
	}

	if req.ExpectedChecksum != nil {
		spec := *req.ExpectedChecksum
		dlOpts.ExpectedChecksum = &spec
	} else if cs := strings.TrimSpace(req.Checksum); cs != "" {
		parsed, err := types.ParseChecksumFlag(cs)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_checksum", err.Error(), types.ExitGeneralErr)
			return
		}
		dlOpts.ExpectedChecksum = parsed
	}

	snap := s.jobs.startDownload(s.baseCtx, s.eng, dlOpts)
	writeJSON(w, http.StatusAccepted, snap)
}

func (s *Server) handleJobs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required", types.ExitGeneralErr)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"jobs": s.jobs.list(),
	})
}

func (s *Server) handleJobAction(w http.ResponseWriter, r *http.Request) {
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/jobs/")
	parts := strings.Split(strings.Trim(trimmed, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeJSONError(w, http.StatusNotFound, "not_found", "job id required", types.ExitGeneralErr)
		return
	}
	jobID := parts[0]

	if len(parts) == 1 && r.Method == http.MethodGet {
		snap, ok := s.jobs.get(jobID)
		if !ok {
			writeJSONError(w, http.StatusNotFound, "job_not_found", "download job not found", types.ExitGeneralErr)
			return
		}
		writeJSON(w, http.StatusOK, snap)
		return
	}

	if len(parts) == 2 && parts[1] == "cancel" && r.Method == http.MethodPost {
		snap, ok := s.jobs.cancelJob(jobID)
		if !ok {
			writeJSONError(w, http.StatusNotFound, "job_not_found", "download job not found", types.ExitGeneralErr)
			return
		}
		writeJSON(w, http.StatusOK, snap)
		return
	}

	writeJSONError(w, http.StatusMethodNotAllowed, "unsupported_job_route", "use GET /api/jobs/{id} or POST /api/jobs/{id}/cancel", types.ExitGeneralErr)
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required", types.ExitGeneralErr)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "streaming_unsupported", "response writer does not support SSE flushing", types.ExitGeneralErr)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	ch := s.broker.subscribe()
	defer s.broker.unsubscribe(ch)

	// Immediately push current job list snapshot on connection open.
	if initBytes, err := json.Marshal(map[string]any{"jobs": s.jobs.list()}); err == nil {
		_, _ = fmt.Fprintf(w, "event: snapshot\ndata: %s\n\n", initBytes)
		flusher.Flush()
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.baseCtx.Done():
			return
		case msg := <-ch:
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", msg.Event, msg.Data); err != nil {
				return
			}
			flusher.Flush()
		case <-ticker.C:
			if _, err := io.WriteString(w, ": heartbeat\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

type verifyAPIRequest struct {
	FilePath string              `json:"file_path"`
	Checksum string              `json:"checksum,omitempty"`
	Expected *types.ChecksumSpec `json:"expected,omitempty"`
}

// VerifyResponse wraps types.VerifyResult with explicit verdict badge and exit code metadata.
type VerifyResponse struct {
	types.VerifyResult
	FilePath string `json:"file_path"`
	Badge    string `json:"badge"`
	ExitCode int    `json:"exit_code"`
	Error    string `json:"error,omitempty"`
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required", types.ExitGeneralErr)
		return
	}
	if s.eng == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "engine_unavailable", "core engine is not attached", types.ExitGeneralErr)
		return
	}

	var req verifyAPIRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json", err.Error(), types.ExitGeneralErr)
		return
	}
	req.FilePath = strings.TrimSpace(req.FilePath)
	if req.FilePath == "" {
		writeJSONError(w, http.StatusBadRequest, "missing_file_path", "field 'file_path' is required", types.ExitGeneralErr)
		return
	}

	var spec *types.ChecksumSpec
	if req.Expected != nil {
		cp := *req.Expected
		if !cp.TrustedOrigin && !cp.FromFlag {
			cp.FromFlag = true
			cp.TrustedOrigin = true
		}
		spec = &cp
	} else if strings.TrimSpace(req.Checksum) != "" {
		parsed, err := types.ParseChecksumFlag(req.Checksum)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_checksum", err.Error(), types.ExitGeneralErr)
			return
		}
		spec = parsed
	} else {
		writeJSONError(w, http.StatusBadRequest, "missing_checksum", "field 'checksum' (e.g. sha256:...) or 'expected' is required", types.ExitGeneralErr)
		return
	}

	if !spec.IsTrusted() {
		writeJSONError(w, http.StatusBadRequest, "untrusted_checksum", "checksum specification is invalid or untrusted", types.ExitUnverifiedBlocked)
		return
	}

	res, err := s.eng.VerifyFile(r.Context(), req.FilePath, *spec)
	if err != nil && !errors.Is(err, types.ErrHashMismatch) {
		writeEngineError(w, err)
		return
	}

	var vr types.VerifyResult
	if res != nil {
		vr = *res
	} else {
		vr = types.VerifyResult{
			Passed:      err == nil,
			Algo:        spec.Algo,
			ExpectedHex: spec.NormalizedHex(),
		}
	}

	resp := VerifyResponse{
		VerifyResult: vr,
		FilePath:     req.FilePath,
		Badge:        BadgeVerifiedPass,
		ExitCode:     types.ExitOK,
	}
	if !vr.Passed || errors.Is(err, types.ErrHashMismatch) {
		resp.Passed = false
		resp.Badge = "HASH MISMATCH"
		resp.ExitCode = types.ExitHashMismatch
		if err != nil {
			resp.Error = err.Error()
		} else {
			resp.Error = types.ErrHashMismatch.Error()
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

type apiErrorPayload struct {
	Error    string `json:"error"`
	Code     string `json:"code"`
	ExitCode int    `json:"exit_code"`
}

func decodeJSONBody(r *http.Request, dst any) error {
	defer r.Body.Close()
	limited := io.LimitReader(r.Body, 2<<20) // 2 MiB max request body
	dec := json.NewDecoder(limited)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("decode request json: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	_ = enc.Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string, exitCode int) {
	writeJSON(w, status, apiErrorPayload{
		Error:    msg,
		Code:     code,
		ExitCode: exitCode,
	})
}

func writeEngineError(w http.ResponseWriter, err error) {
	exitCode := types.ExitCodeForError(err)
	switch {
	case errors.Is(err, types.ErrHumanVerificationRequired):
		writeJSONError(w, http.StatusForbidden, "human_verification_required", err.Error(), exitCode)
	case errors.Is(err, types.ErrHashMismatch):
		writeJSONError(w, http.StatusUnprocessableEntity, "hash_mismatch", err.Error(), exitCode)
	case errors.Is(err, types.ErrMissingTrustedChecksum):
		writeJSONError(w, http.StatusPreconditionFailed, "missing_trusted_checksum", err.Error(), exitCode)
	default:
		writeJSONError(w, http.StatusBadGateway, "engine_error", types.RedactURL(err.Error()), exitCode)
	}
}
