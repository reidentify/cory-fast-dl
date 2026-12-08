// Package engine implements the unified Single-Core facade (types.Engine) coordinating
// transport, resolver, bench, downloader, and verifier for CLI, Bubble Tea TUI, and Web GUI/PWA.
package engine

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/reidentify/cory-fast-dl/pkg/bench"
	"github.com/reidentify/cory-fast-dl/pkg/config"
	"github.com/reidentify/cory-fast-dl/pkg/downloader"
	"github.com/reidentify/cory-fast-dl/pkg/resolver"
	"github.com/reidentify/cory-fast-dl/pkg/transport"
	"github.com/reidentify/cory-fast-dl/pkg/types"
	"github.com/reidentify/cory-fast-dl/pkg/verifier"
)

// Compile-time assertion that *CoreEngine implements types.Engine.
var _ types.Engine = (*CoreEngine)(nil)

// Option configures custom upstream endpoints or transport hooks on CoreEngine (for offline testing & DI).
type Option func(*CoreEngine)

// WithClientFactory overrides the HTTP client constructor used across resolver, bench, and downloader.
func WithClientFactory(fn transport.ClientFactory) Option {
	return func(e *CoreEngine) {
		if fn != nil {
			e.clientFactory = fn
		}
	}
}

// WithHTTPClient injects a specific *http.Client for metadata resolution requests.
func WithHTTPClient(c *http.Client) Option {
	return func(e *CoreEngine) {
		e.resolverOpts.HTTPClient = c
	}
}

// WithGitHubAPIBaseURL overrides the GitHub REST API base URL (default "https://api.github.com").
func WithGitHubAPIBaseURL(baseURL string) Option {
	return func(e *CoreEngine) {
		e.resolverOpts.GitHubAPIBaseURL = baseURL
	}
}

// WithGitHubWebBaseURL overrides the GitHub web base URL (default "https://github.com").
func WithGitHubWebBaseURL(baseURL string) Option {
	return func(e *CoreEngine) {
		e.resolverOpts.GitHubWebBaseURL = baseURL
	}
}

// WithGitHubRawBaseURL overrides the GitHub raw content base URL (default "https://raw.githubusercontent.com").
func WithGitHubRawBaseURL(baseURL string) Option {
	return func(e *CoreEngine) {
		e.resolverOpts.GitHubRawBaseURL = baseURL
	}
}

// WithFDroidAPIBaseURL overrides the F-Droid API v1 base URL (default "https://f-droid.org/api/v1").
func WithFDroidAPIBaseURL(baseURL string) Option {
	return func(e *CoreEngine) {
		e.resolverOpts.FDroidAPIBaseURL = baseURL
	}
}

// WithFDroidRepoURL overrides the F-Droid APK repository base URL (default "https://f-droid.org/repo").
func WithFDroidRepoURL(baseURL string) Option {
	return func(e *CoreEngine) {
		e.resolverOpts.FDroidRepoURL = baseURL
	}
}

// WithAPKPureBaseURL overrides the APKPure public probe base URL (default "https://d.apkpure.com").
func WithAPKPureBaseURL(baseURL string) Option {
	return func(e *CoreEngine) {
		e.resolverOpts.APKPureBaseURL = baseURL
	}
}

// WithHuggingFaceURL overrides the HuggingFace Hub base URL (default "https://huggingface.co").
func WithHuggingFaceURL(baseURL string) Option {
	return func(e *CoreEngine) {
		e.resolverOpts.HuggingFaceURL = baseURL
	}
}

// WithWARPCandidateAddrs overrides the candidate loopback host:port endpoints probed by DetectWARP.
func WithWARPCandidateAddrs(addrs []string) Option {
	return func(e *CoreEngine) {
		e.cfg.WARPCandidateAddrs = append([]string(nil), addrs...)
		if len(addrs) > 0 {
			e.cfg.WARPAddr = config.NormalizeWARPAddr(addrs[0])
		}
		e.cfg.Normalize()
	}
}

// CoreEngine is the canonical Single-Core implementation of types.Engine.
type CoreEngine struct {
	cfg           *config.Config
	clientFactory transport.ClientFactory
	resolverOpts  resolver.Options
	resolver      *resolver.Resolver
	downloader    *downloader.Downloader
}

// New constructs a CoreEngine backed by cfg (falling back to config.DefaultConfig() if nil)
// and applies any functional Option hooks.
func New(cfg *config.Config, opts ...Option) *CoreEngine {
	var cloned *config.Config
	if cfg == nil {
		cloned = config.DefaultConfig()
	} else {
		cloned = cfg.Clone()
	}
	cloned.Normalize()

	e := &CoreEngine{
		cfg:           cloned,
		clientFactory: transport.NewHTTPClient,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}

	e.resolverOpts.ClientFactory = e.clientFactory
	e.resolverOpts.WARPAddr = e.cfg.WARPAddr
	e.resolverOpts.WARPDetector = func(ctx context.Context) (string, bool) {
		if !e.cfg.UseWARP {
			return "", false
		}
		return e.DetectWARP(ctx)
	}

	e.resolver = resolver.New(e.resolverOpts)
	e.downloader = downloader.New(downloader.Options{
		ClientFactory: e.clientFactory,
		Resolver:      e.resolver,
	})
	return e
}

// Config returns a defensive clone of the engine's effective runtime configuration.
func (e *CoreEngine) Config() *config.Config {
	return e.cfg.Clone()
}

// DetectWARP probes configured candidate SOCKS5 endpoints using an RFC 1928 No-Auth greeting
// and returns the first verified local Cloudflare WARP "host:port" address.
func (e *CoreEngine) DetectWARP(ctx context.Context) (string, bool) {
	return transport.DetectWARP(ctx, e.cfg.EffectiveWARPAddrs())
}

// Resolve normalizes and resolves req.Input into an actionable direct-link matrix, merging
// configured mirrors, proxy preferences, and live WARP detection from CoreEngine's Config.
func (e *CoreEngine) Resolve(ctx context.Context, req types.ResolveRequest) (*types.ResolveResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	merged := req
	if strings.TrimSpace(merged.PreferredProxy) == "" && strings.TrimSpace(e.cfg.ProxyURL) != "" {
		merged.PreferredProxy = e.cfg.ProxyURL
	}
	if len(merged.Mirrors) == 0 {
		merged.Mirrors = e.cfg.ActiveMirrors()
	}
	return e.resolver.Resolve(ctx, merged)
}

// BuildBenchRoutes constructs the candidate transport routes (Direct, Configured/Extra Proxy,
// Auto-Detected Cloudflare WARP, and matching enabled Public Mirrors) for targetURL.
func (e *CoreEngine) BuildBenchRoutes(
	ctx context.Context,
	targetURL string,
	extraProxy string,
	includeWARP bool,
) ([]types.RouteConfig, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	trimmedTarget := strings.TrimSpace(targetURL)
	if trimmedTarget == "" {
		return nil, errors.New("engine: empty targetURL for BuildBenchRoutes")
	}

	routes := []types.RouteConfig{
		{
			ID:   "direct",
			Name: "Direct Connection",
			Kind: types.RouteDirect,
		},
	}

	// Add user-configured and/or extra proxy routes (deduplicated).
	seenProxies := make(map[string]struct{}, 2)
	addProxyRoute := func(id, name, rawProxy string) {
		p := strings.TrimSpace(rawProxy)
		if p == "" {
			return
		}
		if _, dup := seenProxies[p]; dup {
			return
		}
		seenProxies[p] = struct{}{}
		routes = append(routes, types.RouteConfig{
			ID:       id,
			Name:     name,
			Kind:     types.RouteProxy,
			ProxyURL: p,
		})
	}
	addProxyRoute("proxy", "Configured Proxy", extraProxy)
	addProxyRoute("config-proxy", "Configured Proxy", e.cfg.ProxyURL)

	// Add Cloudflare WARP route when live RFC 1928 SOCKS5 daemon is detected.
	if includeWARP || e.cfg.UseWARP {
		if warpAddr, ok := e.DetectWARP(ctx); ok && warpAddr != "" {
			warpSocks := config.WARPSocksURL(warpAddr)
			if _, dup := seenProxies[warpSocks]; !dup {
				routes = append(routes, types.RouteConfig{
					ID:       "warp",
					Name:     fmt.Sprintf("Cloudflare WARP (%s)", warpAddr),
					Kind:     types.RouteWARP,
					ProxyURL: warpSocks,
				})
			}
		}
	}

	// Add all active MirrorRules matching targetURL's host.
	mirrorIdx := 0
	seenMirrors := make(map[string]struct{})
	for _, rule := range e.cfg.ActiveMirrors() {
		rewritten, ok := rule.RewriteURL(trimmedTarget)
		if !ok || rewritten == "" || rewritten == trimmedTarget {
			continue
		}
		if _, dup := seenMirrors[rewritten]; dup {
			continue
		}
		seenMirrors[rewritten] = struct{}{}
		mirrorIdx++
		label := strings.TrimSpace(rule.Name)
		if label == "" {
			label = fmt.Sprintf("Public Mirror #%d", mirrorIdx)
		}
		routes = append(routes, types.RouteConfig{
			ID:                fmt.Sprintf("mirror-%d", mirrorIdx),
			Name:              label,
			Kind:              types.RouteMirror,
			MirrorPrefix:      rule.Endpoint,
			TargetURLOverride: rewritten,
		})
	}

	return routes, nil
}

// Bench measures latency, jitter, stability, and bounded Range throughput across opts.Routes
// (auto-populating routes via BuildBenchRoutes when opts.Routes is empty).
func (e *CoreEngine) Bench(ctx context.Context, opts types.BenchOptions) (*types.BenchReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	effective := opts
	effective.TargetURL = strings.TrimSpace(effective.TargetURL)
	if effective.TargetURL == "" {
		return nil, errors.New("engine: empty target_url for Bench")
	}

	// Support shorthand inputs (gh://, hf://, apkpure://, fdroid://) seamlessly in Bench.
	lower := strings.ToLower(effective.TargetURL)
	if strings.HasPrefix(lower, "gh://") ||
		strings.HasPrefix(lower, "hf://") ||
		strings.HasPrefix(lower, "apkpure://") ||
		strings.HasPrefix(lower, "fdroid://") {
		resolved, err := e.Resolve(ctx, types.ResolveRequest{Input: effective.TargetURL})
		if err != nil {
			return nil, err
		}
		effective.TargetURL = resolved.OriginURL
	}

	if effective.ProbeBytes <= 0 {
		effective.ProbeBytes = e.cfg.BenchProbeBytes
	}
	if effective.LatencySamples <= 0 {
		effective.LatencySamples = e.cfg.BenchLatencySamples
	}
	if effective.Timeout <= 0 {
		effective.Timeout = e.cfg.BenchTimeout()
	}

	if len(effective.Routes) == 0 {
		routes, err := e.BuildBenchRoutes(ctx, effective.TargetURL, e.cfg.ProxyURL, e.cfg.UseWARP)
		if err != nil {
			return nil, err
		}
		effective.Routes = routes
	}

	return bench.RunWithClientFactory(ctx, effective, e.clientFactory)
}

// Download orchestrates end-to-end resolution, optional multi-route AutoRoute benchmarking,
// segmented crash-safe .part transfer, mandatory cryptographic digest verification, and
// atomic commit (or .cory-quarantine isolation upon hash mismatch).
func (e *CoreEngine) Download(ctx context.Context, opts types.DownloadOptions) (*types.DownloadResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	effective := opts
	if effective.Concurrency <= 0 {
		effective.Concurrency = e.cfg.Concurrency
	}
	if effective.ChunkSize <= 0 {
		effective.ChunkSize = e.cfg.ChunkSize
	}
	if effective.Quarantine == "" {
		effective.Quarantine = e.cfg.Quarantine
	}
	if !effective.AllowUnverified && e.cfg.AllowUnverified {
		effective.AllowUnverified = true
	}
	if effective.OutputPath == "" && effective.OutputDir == "" && e.cfg.DownloadDir != "" {
		effective.OutputDir = e.cfg.DownloadDir
	}

	if effective.ProgressFn != nil {
		effective.ProgressFn(types.DownloadProgress{
			Phase: types.PhaseResolving,
		})
	}

	preferredProxy := e.cfg.ProxyURL
	if effective.Route != nil && effective.Route.Kind == types.RouteProxy && effective.Route.ProxyURL != "" {
		preferredProxy = effective.Route.ProxyURL
	}

	resolved, err := e.Resolve(ctx, types.ResolveRequest{
		Input:          effective.Input,
		PreferredProxy: preferredProxy,
		UseWARP:        e.cfg.UseWARP,
		Mirrors:        e.cfg.ActiveMirrors(),
	})
	if err != nil {
		if effective.ProgressFn != nil {
			effective.ProgressFn(types.DownloadProgress{
				Phase: types.PhaseFailed,
			})
		}
		return nil, err
	}

	// Enforce mandatory verification policy fail-fast before spending network bandwidth on Bench/Download.
	expectedChecksum := resolved.Checksum
	if effective.ExpectedChecksum != nil {
		expectedChecksum = effective.ExpectedChecksum
	}
	if (expectedChecksum == nil || !expectedChecksum.IsTrusted()) && !effective.AllowUnverified {
		if effective.ProgressFn != nil {
			effective.ProgressFn(types.DownloadProgress{
				Phase:      types.PhaseFailed,
				FileName:   resolved.FileName,
				TotalBytes: resolved.FileSize,
			})
		}
		return nil, types.ErrMissingTrustedChecksum
	}

	var selectedRoute types.RouteConfig
	switch {
	case effective.Route != nil:
		selectedRoute = *effective.Route
		if selectedRoute.Kind == types.RouteMirror &&
			strings.TrimSpace(selectedRoute.TargetURLOverride) == "" &&
			strings.TrimSpace(selectedRoute.MirrorPrefix) == "" {
			matched := false
			for _, rule := range e.cfg.ActiveMirrors() {
				if rewritten, ok := rule.RewriteURL(resolved.OriginURL); ok && rewritten != "" && rewritten != resolved.OriginURL {
					selectedRoute.TargetURLOverride = rewritten
					selectedRoute.MirrorPrefix = rule.Endpoint
					if strings.TrimSpace(selectedRoute.Name) == "" || selectedRoute.Name == "Configured Mirror" {
						selectedRoute.Name = rule.Name
					}
					matched = true
					break
				}
			}
			if !matched {
				return nil, fmt.Errorf("engine: no active mirror rule matched %s", types.RedactURL(resolved.OriginURL))
			}
		}

	case effective.AutoRoute:
		routes, rErr := e.BuildBenchRoutes(ctx, resolved.OriginURL, e.cfg.ProxyURL, e.cfg.UseWARP)
		if rErr == nil && len(routes) > 1 {
			if effective.ProgressFn != nil {
				effective.ProgressFn(types.DownloadProgress{
					Phase:      types.PhaseBenching,
					FileName:   resolved.FileName,
					TotalBytes: resolved.FileSize,
				})
			}
			report, bErr := e.Bench(ctx, types.BenchOptions{
				TargetURL: resolved.OriginURL,
				Routes:    routes,
			})
			if bErr == nil && report != nil && report.BestRoute != nil {
				selectedRoute = *report.BestRoute
			} else {
				selectedRoute = e.defaultFallbackRoute(ctx)
			}
		} else if len(routes) == 1 {
			selectedRoute = routes[0]
		} else {
			selectedRoute = e.defaultFallbackRoute(ctx)
		}

	default:
		selectedRoute = e.defaultFallbackRoute(ctx)
	}

	return e.downloader.DownloadResolved(ctx, resolved, selectedRoute, effective)
}

func (e *CoreEngine) defaultFallbackRoute(ctx context.Context) types.RouteConfig {
	if p := strings.TrimSpace(e.cfg.ProxyURL); p != "" {
		return types.RouteConfig{
			ID:       "proxy",
			Name:     "Configured Proxy",
			Kind:     types.RouteProxy,
			ProxyURL: p,
		}
	}
	if e.cfg.UseWARP {
		if addr, ok := e.DetectWARP(ctx); ok && addr != "" {
			return types.RouteConfig{
				ID:       "warp",
				Name:     fmt.Sprintf("Cloudflare WARP (%s)", addr),
				Kind:     types.RouteWARP,
				ProxyURL: config.WARPSocksURL(addr),
			}
		}
	}
	return types.RouteConfig{
		ID:   "direct",
		Name: "Direct Connection",
		Kind: types.RouteDirect,
	}
}

// VerifyFile performs mandatory single-pass cryptographic verification of filePath against expected.
func (e *CoreEngine) VerifyFile(ctx context.Context, filePath string, expected types.ChecksumSpec) (*types.VerifyResult, error) {
	return verifier.VerifyFile(ctx, filePath, &expected, false)
}
