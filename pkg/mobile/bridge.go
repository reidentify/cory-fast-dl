// Package mobile provides a gomobile-compatible SDK bridge wrapping types.Engine
// and the local Zero-CDN PWA / streaming acceleration gateway for Android (.aar / arm64)
// and iOS (.xcframework) hosts.
//
// All operational method signatures use strictly gomobile-compatible primitive types
// (string, int, bool, []byte, error) and single-method callback interfaces.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/reidentify/cory-fast-dl/internal/gui"
	"github.com/reidentify/cory-fast-dl/pkg/config"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

// ProgressListener receives real-time DownloadProgress JSON snapshots on Android (Kotlin/Java)
// and iOS (Swift/Objective-C) UI threads.
type ProgressListener interface {
	OnProgress(progressJSON string)
}

// Bridge exposes the Single-Core cory-fast-dl Engine and embedded local HTTP/PWA gateway
// through mobile-safe JSON string and primitive signatures.
type Bridge struct {
	mu             sync.RWMutex
	cfg            *config.Config
	eng            types.Engine
	timeoutSeconds int
	listener       ProgressListener

	gwMu      sync.Mutex
	gwServer  *http.Server
	gwGUISrv  *gui.Server
	gwLn      net.Listener
	gwBaseURL string
}

// NewBridge creates a mobile SDK Bridge backed by eng and DefaultConfig().
func NewBridge(eng types.Engine) *Bridge {
	return NewBridgeWithConfig(config.DefaultConfig(), eng)
}

// NewBridgeWithConfig creates a mobile SDK Bridge backed by cfg and eng.
func NewBridgeWithConfig(cfg *config.Config, eng types.Engine) *Bridge {
	var working *config.Config
	if cfg == nil {
		working = config.DefaultConfig()
	} else {
		working = cfg.Clone()
	}
	working.Normalize()
	return &Bridge{
		cfg: working,
		eng: eng,
	}
}

// SetTimeoutSeconds configures an optional per-call execution timeout in seconds (0 = no timeout).
func (b *Bridge) SetTimeoutSeconds(seconds int) {
	b.mu.Lock()
	if seconds < 0 {
		seconds = 0
	}
	b.timeoutSeconds = seconds
	b.mu.Unlock()
}

// SetProgressListener registers a default ProgressListener invoked during DownloadJSON calls.
func (b *Bridge) SetProgressListener(listener ProgressListener) {
	b.mu.Lock()
	b.listener = listener
	b.mu.Unlock()
}

// GetConfigJSON returns the active configuration as redacted JSON (proxy passwords masked as "***").
func (b *Bridge) GetConfigJSON() (string, error) {
	b.mu.RLock()
	redacted := b.cfg.Redacted()
	b.mu.RUnlock()

	raw, err := json.Marshal(redacted)
	if err != nil {
		return "", fmt.Errorf("marshal config: %w", err)
	}
	return string(raw), nil
}

// UpdateConfigJSON applies a JSON configuration payload onto the in-memory Config
// (preserving masked proxy credentials when unchanged) and returns the redacted Config JSON.
func (b *Bridge) UpdateConfigJSON(cfgJSON string) (string, error) {
	trimmed := strings.TrimSpace(cfgJSON)
	if trimmed == "" {
		return "", errors.New("empty config JSON")
	}

	b.mu.Lock()
	prev := b.cfg.Clone()
	prevRedactedProxy := prev.RedactedProxyURL()

	next := prev.Clone()
	if err := json.Unmarshal([]byte(trimmed), next); err != nil {
		b.mu.Unlock()
		return "", fmt.Errorf("decode config JSON: %w", err)
	}
	if next.ProxyURL == prevRedactedProxy {
		next.ProxyURL = prev.ProxyURL
	}
	next.Normalize()
	b.cfg = next
	redacted := b.cfg.Redacted()
	b.mu.Unlock()

	raw, err := json.Marshal(redacted)
	if err != nil {
		return "", fmt.Errorf("marshal updated config: %w", err)
	}
	return string(raw), nil
}

// DetectWARPJSON probes local Cloudflare WARP availability via the Engine and returns JSON status.
func (b *Bridge) DetectWARPJSON() (string, error) {
	if err := b.requireEngine(); err != nil {
		return "", err
	}
	ctx, cancel := b.operationContext()
	defer cancel()

	addr, online := b.eng.DetectWARP(ctx)
	payload := map[string]any{
		"online":    online,
		"addr":      addr,
		"socks_url": config.WARPSocksURL(addr),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// ResolveJSON invokes Engine.Resolve. reqJSON may be either a JSON-serialized types.ResolveRequest
// or a plain target URL / GitHub repo / Android package identifier string.
func (b *Bridge) ResolveJSON(reqJSON string) (string, error) {
	if err := b.requireEngine(); err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(reqJSON)
	if trimmed == "" {
		return "", errors.New("empty resolve request")
	}

	b.mu.RLock()
	cfgSnap := b.cfg.Clone()
	b.mu.RUnlock()

	var req types.ResolveRequest
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal([]byte(trimmed), &req); err != nil {
			return "", fmt.Errorf("decode ResolveRequest JSON: %w", err)
		}
	} else {
		req.Input = trimmed
	}

	req.Input = strings.TrimSpace(req.Input)
	if req.Input == "" {
		return "", errors.New("resolve input is required")
	}
	if req.PreferredProxy == "" || req.PreferredProxy == cfgSnap.RedactedProxyURL() {
		req.PreferredProxy = cfgSnap.ProxyURL
	}
	if req.Mirrors == nil {
		req.Mirrors = cfgSnap.ActiveMirrors()
	}

	ctx, cancel := b.operationContext()
	defer cancel()

	res, err := b.eng.Resolve(ctx, req)
	if err != nil {
		return "", err
	}
	if res == nil {
		return "", errors.New("engine returned nil ResolveResult")
	}

	scrubbed := scrubResolveResult(*res)
	raw, err := json.Marshal(scrubbed)
	if err != nil {
		return "", fmt.Errorf("marshal ResolveResult: %w", err)
	}
	return string(raw), nil
}

type mobileBenchInput struct {
	TargetURL      string              `json:"target_url"`
	Routes         []types.RouteConfig `json:"routes,omitempty"`
	ProbeBytes     int64               `json:"probe_bytes,omitempty"`
	LatencySamples int                 `json:"latency_samples,omitempty"`
	TimeoutSeconds int                 `json:"timeout_seconds,omitempty"`
}

// BenchJSON invokes Engine.Bench. optsJSON may be either a JSON object containing target_url
// (and optional routes/probe_bytes/latency_samples) or a bare target URL string.
func (b *Bridge) BenchJSON(optsJSON string) (string, error) {
	if err := b.requireEngine(); err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(optsJSON)
	if trimmed == "" {
		return "", errors.New("empty bench options")
	}

	b.mu.RLock()
	cfgSnap := b.cfg.Clone()
	b.mu.RUnlock()

	var in mobileBenchInput
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal([]byte(trimmed), &in); err != nil {
			return "", fmt.Errorf("decode BenchOptions JSON: %w", err)
		}
	} else {
		in.TargetURL = trimmed
	}

	in.TargetURL = strings.TrimSpace(in.TargetURL)
	if in.TargetURL == "" {
		return "", errors.New("target_url is required")
	}

	probeBytes := in.ProbeBytes
	if probeBytes <= 0 {
		probeBytes = cfgSnap.BenchProbeBytes
	}
	samples := in.LatencySamples
	if samples <= 0 {
		samples = cfgSnap.BenchLatencySamples
	}
	timeout := cfgSnap.BenchTimeout()
	if in.TimeoutSeconds > 0 {
		timeout = time.Duration(in.TimeoutSeconds) * time.Second
	}

	routes := in.Routes
	if len(routes) == 0 {
		routes = b.defaultRoutesForTarget(in.TargetURL, cfgSnap)
	}

	ctx, cancel := b.operationContext()
	defer cancel()

	report, err := b.eng.Bench(ctx, types.BenchOptions{
		TargetURL:      in.TargetURL,
		Routes:         routes,
		ProbeBytes:     probeBytes,
		LatencySamples: samples,
		Timeout:        timeout,
	})
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(report)
	if err != nil {
		return "", fmt.Errorf("marshal BenchReport: %w", err)
	}
	return string(raw), nil
}

type mobileDownloadInput struct {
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

// DownloadJSON executes Engine.Download using optsJSON (JSON object or bare URL/repo input)
// and streams progress updates to any registered default ProgressListener.
func (b *Bridge) DownloadJSON(optsJSON string) (string, error) {
	b.mu.RLock()
	defaultListener := b.listener
	b.mu.RUnlock()
	return b.DownloadWithProgressJSON(optsJSON, defaultListener)
}

// DownloadWithProgressJSON executes Engine.Download and streams real-time DownloadProgress JSON
// updates to listener (if non-nil). When a hash mismatch triggers quarantine, both the forensic
// DownloadResult JSON string (if returned by Engine) and types.ErrHashMismatch are returned.
func (b *Bridge) DownloadWithProgressJSON(optsJSON string, listener ProgressListener) (string, error) {
	if err := b.requireEngine(); err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(optsJSON)
	if trimmed == "" {
		return "", errors.New("empty download options")
	}

	b.mu.RLock()
	cfgSnap := b.cfg.Clone()
	b.mu.RUnlock()

	var in mobileDownloadInput
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal([]byte(trimmed), &in); err != nil {
			return "", fmt.Errorf("decode DownloadOptions JSON: %w", err)
		}
	} else {
		in.Input = trimmed
	}

	in.Input = strings.TrimSpace(in.Input)
	if in.Input == "" {
		return "", errors.New("download input is required")
	}

	dlOpts := types.DefaultDownloadOptions(in.Input)
	dlOpts.OutputPath = strings.TrimSpace(in.OutputPath)
	dlOpts.OutputDir = strings.TrimSpace(in.OutputDir)
	if dlOpts.OutputDir == "" {
		dlOpts.OutputDir = cfgSnap.DownloadDir
	}
	dlOpts.Concurrency = cfgSnap.Concurrency
	if in.Concurrency > 0 {
		dlOpts.Concurrency = in.Concurrency
	}
	dlOpts.ChunkSize = cfgSnap.ChunkSize
	if in.ChunkSize > 0 {
		dlOpts.ChunkSize = in.ChunkSize
	}
	dlOpts.AutoRoute = cfgSnap.AutoRoute
	if in.AutoRoute != nil {
		dlOpts.AutoRoute = *in.AutoRoute
	}
	if in.Route != nil {
		rt := *in.Route
		if rt.ProxyURL == cfgSnap.RedactedProxyURL() {
			rt.ProxyURL = cfgSnap.ProxyURL
		}
		dlOpts.Route = &rt
		if in.AutoRoute == nil {
			dlOpts.AutoRoute = false
		}
	}
	dlOpts.AllowUnverified = cfgSnap.AllowUnverified
	if in.AllowUnverified != nil {
		dlOpts.AllowUnverified = *in.AllowUnverified
	}
	dlOpts.Quarantine = cfgSnap.Quarantine
	if in.Quarantine == types.QuarantineIsolate || in.Quarantine == types.QuarantineDelete {
		dlOpts.Quarantine = in.Quarantine
	}
	dlOpts.Resume = cfgSnap.Resume
	if in.Resume != nil {
		dlOpts.Resume = *in.Resume
	}

	if in.ExpectedChecksum != nil {
		cs := *in.ExpectedChecksum
		dlOpts.ExpectedChecksum = &cs
	} else if csRaw := strings.TrimSpace(in.Checksum); csRaw != "" {
		parsed, err := types.ParseChecksumFlag(csRaw)
		if err != nil {
			return "", err
		}
		dlOpts.ExpectedChecksum = parsed
	}

	if listener != nil {
		dlOpts.ProgressFn = func(p types.DownloadProgress) {
			p.RouteUsed = types.RedactURL(p.RouteUsed)
			if rawProg, err := json.Marshal(p); err == nil {
				listener.OnProgress(string(rawProg))
			}
		}
	}

	ctx, cancel := b.operationContext()
	defer cancel()

	res, err := b.eng.Download(ctx, dlOpts)
	var outJSON string
	if res != nil {
		cp := *res
		cp.RouteUsed = types.RedactURL(cp.RouteUsed)
		cp.Resolve = scrubResolveResult(cp.Resolve)
		if raw, mErr := json.Marshal(cp); mErr == nil {
			outJSON = string(raw)
		}
	}
	if err != nil {
		return outJSON, err
	}
	return outJSON, nil
}

// VerifyFileJSON verifies filePath against expectedChecksum ("sha256:...", bare hex digest,
// or JSON-encoded types.ChecksumSpec) and returns the JSON-encoded types.VerifyResult.
func (b *Bridge) VerifyFileJSON(filePath string, expectedChecksum string) (string, error) {
	if err := b.requireEngine(); err != nil {
		return "", err
	}
	cleanPath := strings.TrimSpace(filePath)
	if cleanPath == "" {
		return "", errors.New("filePath is required")
	}
	cleanExpected := strings.TrimSpace(expectedChecksum)
	if cleanExpected == "" {
		return "", errors.New("expectedChecksum is required")
	}

	var spec *types.ChecksumSpec
	if strings.HasPrefix(cleanExpected, "{") {
		var parsedSpec types.ChecksumSpec
		if err := json.Unmarshal([]byte(cleanExpected), &parsedSpec); err != nil {
			return "", fmt.Errorf("decode ChecksumSpec JSON: %w", err)
		}
		if !parsedSpec.TrustedOrigin && !parsedSpec.FromFlag {
			parsedSpec.FromFlag = true
			parsedSpec.TrustedOrigin = true
		}
		spec = &parsedSpec
	} else {
		parsed, err := types.ParseChecksumFlag(cleanExpected)
		if err != nil {
			return "", err
		}
		spec = parsed
	}

	if !spec.IsTrusted() {
		return "", types.ErrMissingTrustedChecksum
	}

	ctx, cancel := b.operationContext()
	defer cancel()

	res, err := b.eng.VerifyFile(ctx, cleanPath, *spec)
	var outJSON string
	if res != nil {
		if raw, mErr := json.Marshal(res); mErr == nil {
			outJSON = string(raw)
		}
	}
	if err != nil {
		return outJSON, err
	}
	if res != nil && !res.Passed {
		return outJSON, types.ErrHashMismatch
	}
	return outJSON, nil
}

// StartLocalGateway launches the embedded Zero-CDN Web GUI/PWA and /api/gateway streaming
// server in headless mode on listenAddr (defaulting to "127.0.0.1:0" dynamic loopback port)
// and returns the active base URL (e.g. "http://127.0.0.1:41920").
func (b *Bridge) StartLocalGateway(listenAddr string, authToken string) (string, error) {
	if err := b.requireEngine(); err != nil {
		return "", err
	}

	b.gwMu.Lock()
	defer b.gwMu.Unlock()

	if b.gwLn != nil && b.gwBaseURL != "" {
		return b.gwBaseURL, nil
	}

	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		addr = "127.0.0.1:0"
	}

	b.mu.RLock()
	cfgSnap := b.cfg.Clone()
	b.mu.RUnlock()

	guiSrv := gui.NewServer(cfgSnap, b.eng, gui.Options{
		ListenAddr: addr,
		Headless:   true,
		AuthToken:  strings.TrimSpace(authToken),
	})

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		guiSrv.Close()
		return "", fmt.Errorf("bind mobile local gateway on %q: %w", addr, err)
	}

	host, port, splitErr := net.SplitHostPort(ln.Addr().String())
	if splitErr != nil {
		_ = ln.Close()
		guiSrv.Close()
		return "", splitErr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	baseURL := "http://" + net.JoinHostPort(host, port)

	httpSrv := &http.Server{
		Handler:           guiSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	b.gwGUISrv = guiSrv
	b.gwServer = httpSrv
	b.gwLn = ln
	b.gwBaseURL = baseURL

	go func() {
		_ = httpSrv.Serve(ln)
	}()

	return baseURL, nil
}

// StopLocalGateway gracefully shuts down the running local HTTP/PWA gateway if active.
func (b *Bridge) StopLocalGateway() error {
	b.gwMu.Lock()
	httpSrv := b.gwServer
	guiSrv := b.gwGUISrv
	ln := b.gwLn
	b.gwServer = nil
	b.gwGUISrv = nil
	b.gwLn = nil
	b.gwBaseURL = ""
	b.gwMu.Unlock()

	if guiSrv != nil {
		guiSrv.Close()
	}
	var err error
	if httpSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		err = httpSrv.Shutdown(ctx)
	} else if ln != nil {
		err = ln.Close()
	}
	return err
}

// IsGatewayRunning reports whether the local embedded gateway server is currently listening.
func (b *Bridge) IsGatewayRunning() bool {
	b.gwMu.Lock()
	defer b.gwMu.Unlock()
	return b.gwLn != nil && b.gwBaseURL != ""
}

// GatewayURL returns the active local gateway base URL, or "" if stopped.
func (b *Bridge) GatewayURL() string {
	b.gwMu.Lock()
	defer b.gwMu.Unlock()
	return b.gwBaseURL
}

func (b *Bridge) requireEngine() error {
	if b == nil || b.eng == nil {
		return errors.New("mobile bridge engine is nil")
	}
	return nil
}

func (b *Bridge) operationContext() (context.Context, context.CancelFunc) {
	b.mu.RLock()
	sec := b.timeoutSeconds
	b.mu.RUnlock()
	if sec > 0 {
		return context.WithTimeout(context.Background(), time.Duration(sec)*time.Second)
	}
	return context.WithCancel(context.Background())
}

func (b *Bridge) defaultRoutesForTarget(targetURL string, cfg *config.Config) []types.RouteConfig {
	routes := []types.RouteConfig{
		{
			ID:   "direct",
			Name: "Direct",
			Kind: types.RouteDirect,
		},
	}
	if cfg.ProxyURL != "" {
		routes = append(routes, types.RouteConfig{
			ID:       "proxy",
			Name:     "Configured Proxy",
			Kind:     types.RouteProxy,
			ProxyURL: cfg.ProxyURL,
		})
	}
	if cfg.UseWARP {
		addrs := cfg.EffectiveWARPAddrs()
		if len(addrs) > 0 {
			routes = append(routes, types.RouteConfig{
				ID:       "warp",
				Name:     "Cloudflare WARP",
				Kind:     types.RouteWARP,
				ProxyURL: config.WARPSocksURL(addrs[0]),
			})
		}
	}
	for i, m := range cfg.ActiveMirrors() {
		if rewritten, ok := m.RewriteURL(targetURL); ok {
			routes = append(routes, types.RouteConfig{
				ID:                fmt.Sprintf("mirror-%d", i+1),
				Name:              m.Name,
				Kind:              types.RouteMirror,
				MirrorPrefix:      m.Endpoint,
				TargetURLOverride: rewritten,
			})
		}
	}
	return routes
}

func scrubResolveResult(r types.ResolveResult) types.ResolveResult {
	cp := r
	cp.OriginURL = types.RedactURL(r.OriginURL)
	if r.Candidates != nil {
		cp.Candidates = make([]types.LinkCandidate, len(r.Candidates))
		for i, c := range r.Candidates {
			c.URL = types.RedactURL(c.URL)
			c.ViaProxy = types.RedactURL(c.ViaProxy)
			cp.Candidates[i] = c
		}
	}
	return cp
}
