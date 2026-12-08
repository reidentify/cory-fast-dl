package gui

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/reidentify/cory-fast-dl/pkg/config"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

// mockEngine implements types.Engine using only pkg/types and Go stdlib for deterministic GUI testing.
type mockEngine struct {
	mu         sync.Mutex
	warpAddr   string
	warpOnline bool

	resolveFn  func(ctx context.Context, req types.ResolveRequest) (*types.ResolveResult, error)
	benchFn    func(ctx context.Context, opts types.BenchOptions) (*types.BenchReport, error)
	downloadFn func(ctx context.Context, opts types.DownloadOptions) (*types.DownloadResult, error)
	verifyFn   func(ctx context.Context, filePath string, expected types.ChecksumSpec) (*types.VerifyResult, error)

	lastResolveReq   types.ResolveRequest
	lastBenchOpts    types.BenchOptions
	lastDownloadOpts types.DownloadOptions
}

func (m *mockEngine) Resolve(ctx context.Context, req types.ResolveRequest) (*types.ResolveResult, error) {
	m.mu.Lock()
	m.lastResolveReq = req
	fn := m.resolveFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return &types.ResolveResult{
		Input:        req.Input,
		Source:       types.SourceGitHubRelease,
		FileName:     "cory-fast-dl-linux-amd64.tar.gz",
		FileSize:     8 * 1024 * 1024,
		AcceptRanges: true,
		OriginURL:    "https://github.com/reidentify/cory-fast-dl/releases/download/v0.1.0/cory-fast-dl-linux-amd64.tar.gz",
		Candidates: []types.LinkCandidate{
			{
				Kind: types.CandidateOrigin,
				Name: "Official GitHub Release",
				URL:  "https://github.com/reidentify/cory-fast-dl/releases/download/v0.1.0/cory-fast-dl-linux-amd64.tar.gz",
			},
		},
		Checksum: &types.ChecksumSpec{
			Algo:          types.HashSHA256,
			ExpectedHex:   strings.Repeat("a", 64),
			TrustedOrigin: true,
			SourceURL:     "https://api.github.com/repos/reidentify/cory-fast-dl/releases/latest",
		},
		ResolvedAt: time.Now().UTC(),
	}, nil
}

func (m *mockEngine) Bench(ctx context.Context, opts types.BenchOptions) (*types.BenchReport, error) {
	m.mu.Lock()
	m.lastBenchOpts = opts
	fn := m.benchFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, opts)
	}

	results := make([]types.BenchResult, 0, len(opts.Routes))
	var best *types.RouteConfig
	for i, rt := range opts.Routes {
		score := 70.0 + float64(i*8)
		if score > 98 {
			score = 98
		}
		rec := i == len(opts.Routes)-1
		if rec {
			rc := rt
			best = &rc
		}
		results = append(results, types.BenchResult{
			Route:           rt,
			Reachable:       true,
			StatusCode:      http.StatusPartialContent,
			LatencyMedianMs: 42.5 - float64(i*5),
			JitterMs:        3.2,
			ThroughputMBps:  12.4 + float64(i*6),
			SuccessRate:     1.0,
			Score:           score,
			Recommended:     rec,
		})
	}
	return &types.BenchReport{
		TargetURL:  opts.TargetURL,
		ProbeBytes: opts.ProbeBytes,
		Results:    results,
		BestRoute:  best,
		TestedAt:   time.Now().UTC(),
	}, nil
}

func (m *mockEngine) Download(ctx context.Context, opts types.DownloadOptions) (*types.DownloadResult, error) {
	m.mu.Lock()
	m.lastDownloadOpts = opts
	fn := m.downloadFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, opts)
	}

	chunks := []types.ChunkState{
		{Index: 0, Start: 0, End: 1023, Downloaded: 512, Done: false},
		{Index: 1, Start: 1024, End: 2047, Downloaded: 1024, Done: true},
	}
	if opts.ProgressFn != nil {
		opts.ProgressFn(types.DownloadProgress{
			Phase:           types.PhaseDownloading,
			FileName:        "release.tar.gz",
			DownloadedBytes: 1536,
			TotalBytes:      2048,
			SpeedMBps:       28.5,
			ETASeconds:      0.2,
			RouteUsed:       "warp (socks5://127.0.0.1:40000)",
			Chunks:          chunks,
		})
	}
	chunks[0].Downloaded = 1024
	chunks[0].Done = true
	if opts.ProgressFn != nil {
		opts.ProgressFn(types.DownloadProgress{
			Phase:           types.PhaseVerifying,
			FileName:        "release.tar.gz",
			DownloadedBytes: 2048,
			TotalBytes:      2048,
			SpeedMBps:       31.0,
			ETASeconds:      0,
			RouteUsed:       "warp (socks5://127.0.0.1:40000)",
			Chunks:          chunks,
		})
	}

	digest := strings.Repeat("b", 64)
	return &types.DownloadResult{
		Resolve: types.ResolveResult{
			Input:     opts.Input,
			Source:    types.SourceGitHubRelease,
			FileName:  "release.tar.gz",
			FileSize:  2048,
			OriginURL: "https://github.com/reidentify/cory-fast-dl/releases/download/v0.1.0/release.tar.gz",
		},
		FinalPath:    "/tmp/release.tar.gz",
		BytesWritten: 2048,
		DurationMs:   65,
		AvgSpeedMBps: 31.0,
		RouteUsed:    "warp (socks5://127.0.0.1:40000)",
		Verify: types.VerifyResult{
			Passed:         true,
			Algo:           types.HashSHA256,
			ExpectedHex:    digest,
			ActualHex:      digest,
			ActualSHA256:   digest,
			VerifiedSource: "Official GitHub Release API",
		},
	}, nil
}

func (m *mockEngine) VerifyFile(ctx context.Context, filePath string, expected types.ChecksumSpec) (*types.VerifyResult, error) {
	m.mu.Lock()
	fn := m.verifyFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, filePath, expected)
	}
	return &types.VerifyResult{
		Passed:       true,
		Algo:         expected.Algo,
		ExpectedHex:  expected.NormalizedHex(),
		ActualHex:    expected.NormalizedHex(),
		ActualSHA256: expected.NormalizedHex(),
	}, nil
}

func (m *mockEngine) DetectWARP(ctx context.Context) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.warpAddr, m.warpOnline
}

func TestEmbeddedWebAssetsZeroExternalCDNAndStrictCSP(t *testing.T) {
	sub, err := StaticFS()
	if err != nil {
		t.Fatalf("StaticFS failed: %v", err)
	}

	requiredFiles := []string{
		"index.html",
		"styles.css",
		"app.js",
		"manifest.webmanifest",
		"sw.js",
		"icon.svg",
	}
	for _, f := range requiredFiles {
		if _, err := fs.Stat(sub, f); err != nil {
			t.Fatalf("missing required embedded PWA asset %q: %v", f, err)
		}
	}

	urlPattern := regexp.MustCompile(`(?i)https?://[^\s"'<>)\]]+`)
	bannedCDNs := []string{
		"googleapis.com",
		"gstatic.com",
		"jsdelivr.net",
		"unpkg.com",
		"cdnjs.cloudflare.com",
		"tailwindcss.com",
		"bootcdn.net",
		"staticfile.org",
	}
	inlineHandlerPattern := regexp.MustCompile(`(?i)\son[a-z]+\s*=`)

	err = fs.WalkDir(sub, ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		raw, err := fs.ReadFile(sub, rel)
		if err != nil {
			return err
		}
		content := string(raw)
		lower := strings.ToLower(content)

		for _, cdn := range bannedCDNs {
			if strings.Contains(lower, cdn) {
				t.Errorf("asset %q contains banned external CDN domain %q", rel, cdn)
			}
		}

		matches := urlPattern.FindAllString(content, -1)
		for _, u := range matches {
			// Standard W3C SVG XML namespace identifier is not a network fetch.
			if u == "http://www.w3.org/2000/svg" {
				continue
			}
			t.Errorf("asset %q contains external HTTP(S) reference %q (zero-CDN policy violation)", rel, u)
		}

		if strings.HasSuffix(rel, ".html") {
			if inlineHandlerPattern.MatchString(content) {
				t.Errorf("HTML asset %q contains inline event attributes violating default-src 'self' CSP", rel)
			}
			// Ensure every <script> tag uses an external same-origin src attribute.
			scriptIdx := 0
			for {
				pos := strings.Index(lower[scriptIdx:], "<script")
				if pos < 0 {
					break
				}
				tagStart := scriptIdx + pos
				tagEnd := strings.IndexByte(lower[tagStart:], '>')
				if tagEnd < 0 {
					t.Errorf("unclosed <script> tag in %q", rel)
					break
				}
				openTag := lower[tagStart : tagStart+tagEnd+1]
				if !strings.Contains(openTag, `src="/`) {
					t.Errorf("inline or non-local <script> tag in %q violates strict CSP: %s", rel, openTag)
				}
				scriptIdx = tagStart + tagEnd + 1
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir embedded assets: %v", err)
	}

	// Verify semantic status palette and iOS PWA tags.
	cssBytes, _ := fs.ReadFile(sub, "styles.css")
	for _, colorHex := range []string{"#16a34a", "#dc2626", "#d97706"} {
		if !strings.Contains(strings.ToLower(string(cssBytes)), colorHex) {
			t.Errorf("styles.css missing mandatory semantic status color %s", colorHex)
		}
	}
	htmlBytes, _ := fs.ReadFile(sub, "index.html")
	if !strings.Contains(string(htmlBytes), `name="apple-mobile-web-app-capable" content="yes"`) {
		t.Errorf("index.html missing iOS standalone PWA meta tag")
	}

	// Verify HTTP serving headers & ExportPWA.
	srv := NewServer(config.DefaultConfig(), &mockEngine{}, Options{Headless: true})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	for _, endpoint := range []string{"/", "/styles.css", "/app.js", "/manifest.webmanifest", "/sw.js", "/icon.svg"} {
		resp, err := http.Get(ts.URL + endpoint)
		if err != nil {
			t.Fatalf("GET %s failed: %v", endpoint, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s status = %d, want 200", endpoint, resp.StatusCode)
		}
		if gotCSP := resp.Header.Get("Content-Security-Policy"); gotCSP != StrictCSP {
			t.Errorf("GET %s CSP = %q, want %q", endpoint, gotCSP, StrictCSP)
		}
	}

	exportDir := t.TempDir()
	if err := ExportPWA(exportDir); err != nil {
		t.Fatalf("ExportPWA failed: %v", err)
	}
	for _, f := range requiredFiles {
		if _, err := os.Stat(filepath.Join(exportDir, f)); err != nil {
			t.Errorf("exported PWA missing %q: %v", f, err)
		}
	}
}

func TestAuthTokenAndSameOriginCSRF(t *testing.T) {
	eng := &mockEngine{warpAddr: "127.0.0.1:40000", warpOnline: true}
	srv := NewServer(config.DefaultConfig(), eng, Options{
		Headless:  true,
		AuthToken: "cory-local-secret-token",
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Static shell remains loadable without token so UI can prompt for token.
	rootResp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	_ = rootResp.Body.Close()
	if rootResp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", rootResp.StatusCode)
	}

	// 2. Unauthenticated API call MUST fail with 401.
	unauthResp, err := http.Get(ts.URL + "/api/health")
	if err != nil {
		t.Fatalf("GET /api/health failed: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/health status = %d, want 401", unauthResp.StatusCode)
	}

	// 3. Valid Authorization: Bearer succeeds.
	reqBearer, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/health", nil)
	reqBearer.Header.Set("Authorization", "Bearer cory-local-secret-token")
	respBearer, err := http.DefaultClient.Do(reqBearer)
	if err != nil {
		t.Fatalf("Bearer /api/health failed: %v", err)
	}
	defer respBearer.Body.Close()
	if respBearer.StatusCode != http.StatusOK {
		t.Fatalf("Bearer /api/health status = %d, want 200", respBearer.StatusCode)
	}

	// 4. Valid X-Cory-Token succeeds.
	reqXTok, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/health", nil)
	reqXTok.Header.Set("X-Cory-Token", "cory-local-secret-token")
	respXTok, err := http.DefaultClient.Do(reqXTok)
	if err != nil {
		t.Fatalf("X-Cory-Token /api/health failed: %v", err)
	}
	_ = respXTok.Body.Close()
	if respXTok.StatusCode != http.StatusOK {
		t.Fatalf("X-Cory-Token /api/health status = %d, want 200", respXTok.StatusCode)
	}

	// 5. Cross-Origin CSRF attempt MUST be blocked with 403 even with valid token.
	csrfReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/config", strings.NewReader(`{"concurrency":16}`))
	csrfReq.Header.Set("Content-Type", "application/json")
	csrfReq.Header.Set("X-Cory-Token", "cory-local-secret-token")
	csrfReq.Header.Set("Origin", "https://malicious.example")
	csrfResp, err := http.DefaultClient.Do(csrfReq)
	if err != nil {
		t.Fatalf("CSRF test request failed: %v", err)
	}
	_ = csrfResp.Body.Close()
	if csrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("Cross-Origin POST status = %d, want 403 Forbidden", csrfResp.StatusCode)
	}

	// 6. Sec-Fetch-Site: cross-site MUST also be blocked with 403.
	secReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/config", strings.NewReader(`{"concurrency":16}`))
	secReq.Header.Set("Content-Type", "application/json")
	secReq.Header.Set("X-Cory-Token", "cory-local-secret-token")
	secReq.Header.Set("Sec-Fetch-Site", "cross-site")
	secResp, err := http.DefaultClient.Do(secReq)
	if err != nil {
		t.Fatalf("Sec-Fetch-Site test request failed: %v", err)
	}
	_ = secResp.Body.Close()
	if secResp.StatusCode != http.StatusForbidden {
		t.Fatalf("Sec-Fetch-Site cross-site status = %d, want 403 Forbidden", secResp.StatusCode)
	}

	// 7. Matching Same-Origin POST succeeds.
	sameOriginReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/config", strings.NewReader(`{"concurrency":16}`))
	sameOriginReq.Header.Set("Content-Type", "application/json")
	sameOriginReq.Header.Set("X-Cory-Token", "cory-local-secret-token")
	sameOriginReq.Header.Set("Origin", ts.URL)
	sameOriginResp, err := http.DefaultClient.Do(sameOriginReq)
	if err != nil {
		t.Fatalf("Same-Origin POST failed: %v", err)
	}
	_ = sameOriginResp.Body.Close()
	if sameOriginResp.StatusCode != http.StatusOK {
		t.Fatalf("Same-Origin POST status = %d, want 200", sameOriginResp.StatusCode)
	}
}

func TestConfigRedactionAndPasswordPreservation(t *testing.T) {
	cfg := config.DefaultConfig()
	rawSecret := "UltraSecretProxyPass_2026"
	cfg.ProxyURL = "socks5://cory:" + rawSecret + "@127.0.0.1:7890"

	eng := &mockEngine{}
	srv := NewServer(cfg, eng, Options{Headless: true})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// GET /api/config must redact password.
	getResp, err := http.Get(ts.URL + "/api/config")
	if err != nil {
		t.Fatalf("GET /api/config failed: %v", err)
	}
	bodyBytes, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if strings.Contains(string(bodyBytes), rawSecret) {
		t.Fatalf("GET /api/config leaked raw proxy password: %s", string(bodyBytes))
	}

	var gotCfg config.Config
	if err := json.Unmarshal(bodyBytes, &gotCfg); err != nil {
		t.Fatalf("unmarshal config response: %v", err)
	}
	if gotCfg.ProxyURL != "socks5://cory:***@127.0.0.1:7890" {
		t.Fatalf("redacted ProxyURL = %q, want socks5://cory:***@127.0.0.1:7890", gotCfg.ProxyURL)
	}

	// POST /api/config echoing back the redacted ProxyURL while updating concurrency & WARP
	// must NOT overwrite the raw in-memory password with literal "***".
	updatePayload := map[string]any{
		"proxy_url":        gotCfg.ProxyURL,
		"concurrency":      16,
		"warp_addr":        "socks5://127.0.0.1:40001",
		"allow_unverified": false,
	}
	rawPatch, _ := json.Marshal(updatePayload)
	postResp, err := http.Post(ts.URL+"/api/config", "application/json", bytes.NewReader(rawPatch))
	if err != nil {
		t.Fatalf("POST /api/config failed: %v", err)
	}
	postBody, _ := io.ReadAll(postResp.Body)
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/config status = %d: %s", postResp.StatusCode, string(postBody))
	}
	if strings.Contains(string(postBody), rawSecret) {
		t.Fatalf("POST /api/config response leaked raw proxy password")
	}

	// Verify internal raw config still retains full credentials for Engine dialing.
	srv.mu.RLock()
	internalProxy := srv.cfg.ProxyURL
	internalConcurrency := srv.cfg.Concurrency
	internalWARP := srv.cfg.WARPAddr
	srv.mu.RUnlock()

	if !strings.Contains(internalProxy, rawSecret) {
		t.Fatalf("in-memory raw ProxyURL lost password after masked UI save: got %q", internalProxy)
	}
	if internalConcurrency != 16 {
		t.Fatalf("Concurrency = %d, want 16", internalConcurrency)
	}
	if internalWARP != "127.0.0.1:40001" {
		t.Fatalf("WARPAddr = %q, want 127.0.0.1:40001", internalWARP)
	}
}

func TestResolveGatewayAndBenchEndpoints(t *testing.T) {
	// Start an upstream HTTP test server supporting full GET and HTTP Range requests.
	payload := []byte("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-cory-gateway-stream")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Accept-Ranges", "bytes")
		w.Header().Set("ETag", `"test-etag-v1"`)
		if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=0-9") {
			w.Header().Set("Content-Range", "bytes 0-9/56")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload[:10])
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.ProxyURL = "http://user:hiddenSecret@127.0.0.1:10809"

	eng := &mockEngine{
		warpAddr:   "127.0.0.1:40000",
		warpOnline: true,
		resolveFn: func(ctx context.Context, req types.ResolveRequest) (*types.ResolveResult, error) {
			return &types.ResolveResult{
				Input:        req.Input,
				Source:       types.SourceFDroid,
				FileName:     "org.fdroid.fdroid_1021050.apk",
				FileSize:     int64(len(payload)),
				AcceptRanges: true,
				OriginURL:    upstream.URL + "/repo/org.fdroid.fdroid_1021050.apk",
				Candidates: []types.LinkCandidate{
					{
						Kind: types.CandidateOrigin,
						Name: "F-Droid Official",
						URL:  upstream.URL + "/repo/org.fdroid.fdroid_1021050.apk",
					},
					{
						Kind:              types.CandidateMirror,
						Name:              "F-Droid TUNA Mirror",
						URL:               "https://mirrors.tuna.tsinghua.edu.cn/fdroid/repo/org.fdroid.fdroid_1021050.apk",
						NeedsUpstreamHash: true,
					},
					{
						Kind:     types.CandidateProxy,
						Name:     "Custom Proxy",
						URL:      upstream.URL + "/repo/org.fdroid.fdroid_1021050.apk",
						ViaProxy: req.PreferredProxy, // intentionally raw to test GUI redaction guard!
					},
				},
				Challenge: &types.BotChallengeWarning{
					Site:           "APKPure",
					StatusCode:     403,
					ChallengeType:  types.ChallengeCloudflareTurnstile,
					Message:        "Zero-bypass policy enforced; automatically switched to F-Droid signed index",
					FallbackSource: "F-Droid",
					FallbackURL:    upstream.URL + "/repo/org.fdroid.fdroid_1021050.apk",
				},
				Checksum: &types.ChecksumSpec{
					Algo:          types.HashSHA256,
					ExpectedHex:   strings.Repeat("c", 64),
					TrustedOrigin: true,
				},
				ResolvedAt: time.Now().UTC(),
			}, nil
		},
	}

	srv := NewServer(cfg, eng, Options{Headless: true})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Test POST /api/resolve
	resResp, err := http.Post(ts.URL+"/api/resolve", "application/json", strings.NewReader(`{"input":"org.fdroid.fdroid"}`))
	if err != nil {
		t.Fatalf("POST /api/resolve failed: %v", err)
	}
	resBytes, _ := io.ReadAll(resResp.Body)
	_ = resResp.Body.Close()
	if resResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/resolve status = %d: %s", resResp.StatusCode, string(resBytes))
	}
	if strings.Contains(string(resBytes), "hiddenSecret") {
		t.Fatalf("/api/resolve leaked proxy password: %s", string(resBytes))
	}

	var resolved ResolveResponse
	if err := json.Unmarshal(resBytes, &resolved); err != nil {
		t.Fatalf("unmarshal ResolveResponse: %v", err)
	}
	if len(resolved.GatewayLinks) != 3 {
		t.Fatalf("len(GatewayLinks) = %d, want 3 (warp, proxy, direct)", len(resolved.GatewayLinks))
	}
	if resolved.Challenge == nil || resolved.Challenge.ChallengeType != types.ChallengeCloudflareTurnstile {
		t.Fatalf("expected BotChallengeWarning in ResolveResponse, got %+v", resolved.Challenge)
	}

	var directGW string
	for _, gw := range resolved.GatewayLinks {
		if gw.Route == "direct" {
			directGW = gw.GatewayURL
		}
	}
	if directGW == "" {
		t.Fatalf("missing direct gateway_url in %+v", resolved.GatewayLinks)
	}

	// 2. Test GET /api/gateway full stream & HTTP Range passthrough
	gwResp, err := http.Get(directGW)
	if err != nil {
		t.Fatalf("GET gateway failed: %v", err)
	}
	gwData, _ := io.ReadAll(gwResp.Body)
	_ = gwResp.Body.Close()
	if gwResp.StatusCode != http.StatusOK || !bytes.Equal(gwData, payload) {
		t.Fatalf("gateway full stream mismatch: status=%d got=%q", gwResp.StatusCode, string(gwData))
	}
	if !strings.HasPrefix(gwResp.Header.Get("Content-Disposition"), "attachment;") {
		t.Errorf("gateway Content-Disposition = %q, want attachment", gwResp.Header.Get("Content-Disposition"))
	}

	rangeReq, _ := http.NewRequest(http.MethodGet, directGW, nil)
	rangeReq.Header.Set("Range", "bytes=0-9")
	rangeResp, err := http.DefaultClient.Do(rangeReq)
	if err != nil {
		t.Fatalf("Range GET gateway failed: %v", err)
	}
	rangeData, _ := io.ReadAll(rangeResp.Body)
	_ = rangeResp.Body.Close()
	if rangeResp.StatusCode != http.StatusPartialContent || string(rangeData) != "0123456789" {
		t.Fatalf("gateway Range status=%d body=%q, want 206 '0123456789'", rangeResp.StatusCode, string(rangeData))
	}

	// 3. Test gateway loop & metadata SSRF protection
	loopURL := ts.URL + "/api/gateway?route=direct&url=" + url.QueryEscape(ts.URL+"/api/gateway?url=http://example.com")
	loopResp, err := http.Get(loopURL)
	if err != nil {
		t.Fatalf("gateway loop check failed: %v", err)
	}
	_ = loopResp.Body.Close()
	if loopResp.StatusCode != http.StatusBadRequest {
		t.Errorf("recursive gateway status = %d, want 400", loopResp.StatusCode)
	}

	metaURL := ts.URL + "/api/gateway?route=direct&url=" + url.QueryEscape("http://169.254.169.254/latest/meta-data/")
	metaResp, err := http.Get(metaURL)
	if err != nil {
		t.Fatalf("gateway metadata check failed: %v", err)
	}
	_ = metaResp.Body.Close()
	if metaResp.StatusCode != http.StatusForbidden {
		t.Errorf("metadata SSRF gateway status = %d, want 403", metaResp.StatusCode)
	}

	// 4. Test POST /api/bench (Direct + Proxy + WARP + HuggingFace Mirror)
	benchBody := `{"target_url":"https://huggingface.co/BAAI/bge-m3/resolve/main/model.safetensors","proxies":["socks5:// domestic:secretDomestic@127.0.0.1:7890"]}`
	benchResp, err := http.Post(ts.URL+"/api/bench", "application/json", strings.NewReader(benchBody))
	if err != nil {
		t.Fatalf("POST /api/bench failed: %v", err)
	}
	benchBytes, _ := io.ReadAll(benchResp.Body)
	_ = benchResp.Body.Close()
	if benchResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/bench status = %d: %s", benchResp.StatusCode, string(benchBytes))
	}
	if strings.Contains(string(benchBytes), "hiddenSecret") || strings.Contains(string(benchBytes), "secretDomestic") {
		t.Fatalf("/api/bench leaked proxy credentials: %s", string(benchBytes))
	}

	var report types.BenchReport
	if err := json.Unmarshal(benchBytes, &report); err != nil {
		t.Fatalf("unmarshal BenchReport: %v", err)
	}
	if len(report.Results) < 4 {
		t.Fatalf("expected at least 4 routes (direct, configured proxy, extra proxy, warp, hf-mirror), got %d", len(report.Results))
	}
}

func TestDownloadSSEProgressVerifiedPassQuarantineRedAlertAndCancel(t *testing.T) {
	eng := &mockEngine{}
	srv := NewServer(config.DefaultConfig(), eng, Options{Headless: true})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Connect SSE client to /api/events.
	sseCtx, sseCancel := context.WithCancel(context.Background())
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/events", nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("connect /api/events failed: %v", err)
	}
	defer sseResp.Body.Close()
	if ct := sseResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("SSE Content-Type = %q, want text/event-stream", ct)
	}

	eventsCh := make(chan JobSnapshot, 64)
	go func() {
		scanner := bufio.NewScanner(sseResp.Body)
		var curEvent string
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "event: ") {
				curEvent = strings.TrimPrefix(line, "event: ")
			} else if strings.HasPrefix(line, "data: ") {
				raw := strings.TrimPrefix(line, "data: ")
				if curEvent == "job_update" || curEvent == "job_done" {
					var snap JobSnapshot
					if json.Unmarshal([]byte(raw), &snap) == nil && snap.ID != "" {
						eventsCh <- snap
					}
				}
			}
		}
	}()

	// Case 1: Green-light VERIFIED PASS with multi-chunk SSE updates.
	dlResp, err := http.Post(ts.URL+"/api/download", "application/json", strings.NewReader(`{"input":"reidentify/cory-fast-dl@v0.1.0"}`))
	if err != nil {
		t.Fatalf("POST /api/download failed: %v", err)
	}
	var startedJob JobSnapshot
	_ = json.NewDecoder(dlResp.Body).Decode(&startedJob)
	_ = dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusAccepted || startedJob.ID == "" {
		t.Fatalf("expected 202 Accepted with job ID, got status=%d job=%+v", dlResp.StatusCode, startedJob)
	}

	var sawChunks bool
	var finalGreen *JobSnapshot
	deadline := time.After(4 * time.Second)
	for finalGreen == nil {
		select {
		case ev := <-eventsCh:
			if ev.ID != startedJob.ID {
				continue
			}
			if len(ev.Progress.Chunks) > 0 {
				sawChunks = true
			}
			if ev.Status == JobCompleted {
				cp := ev
				finalGreen = &cp
			}
		case <-deadline:
			t.Fatalf("timed out waiting for completed SSE event for %s", startedJob.ID)
		}
	}
	if !sawChunks {
		t.Errorf("expected SSE stream to deliver real-time ChunkState telemetry")
	}
	if finalGreen.Badge != BadgeVerifiedPass || finalGreen.ExitCode != types.ExitOK {
		t.Errorf("green job badge=%q exit=%d, want %q and 0", finalGreen.Badge, finalGreen.ExitCode, BadgeVerifiedPass)
	}

	// Case 2: Red-light HASH MISMATCH · QUARANTINED tamper interception.
	eng.mu.Lock()
	eng.downloadFn = func(ctx context.Context, opts types.DownloadOptions) (*types.DownloadResult, error) {
		return &types.DownloadResult{
			Resolve: types.ResolveResult{
				Input:    opts.Input,
				FileName: "poisoned-mirror.apk",
			},
			BytesWritten: 4096,
			RouteUsed:    "mirror (https://untrusted-mirror.example)",
			Verify: types.VerifyResult{
				Passed:          false,
				Algo:            types.HashSHA256,
				ExpectedHex:     strings.Repeat("1", 64),
				ActualHex:       strings.Repeat("9", 64),
				ActualSHA256:    strings.Repeat("9", 64),
				QuarantinedPath: "/tmp/.cory-quarantine/poisoned-mirror.apk.part",
				ForensicsPath:   "/tmp/.cory-quarantine/poisoned-mirror.apk.forensics.json",
			},
		}, types.ErrHashMismatch
	}
	eng.mu.Unlock()

	badResp, err := http.Post(ts.URL+"/api/download", "application/json", strings.NewReader(`{"input":"https://untrusted-mirror.example/poisoned-mirror.apk"}`))
	if err != nil {
		t.Fatalf("POST /api/download (tampered) failed: %v", err)
	}
	var badJob JobSnapshot
	_ = json.NewDecoder(badResp.Body).Decode(&badJob)
	_ = badResp.Body.Close()

	var finalRed *JobSnapshot
	deadlineRed := time.After(4 * time.Second)
	for finalRed == nil {
		select {
		case ev := <-eventsCh:
			if ev.ID == badJob.ID && ev.Status == JobQuarantined {
				cp := ev
				finalRed = &cp
			}
		case <-deadlineRed:
			t.Fatalf("timed out waiting for quarantined red-alert SSE event")
		}
	}
	if finalRed.Badge != BadgeHashMismatch || finalRed.ExitCode != types.ExitHashMismatch {
		t.Fatalf("red-alert badge=%q exit=%d, want %q and %d", finalRed.Badge, finalRed.ExitCode, BadgeHashMismatch, types.ExitHashMismatch)
	}
	if finalRed.Result == nil || finalRed.Result.Verify.QuarantinedPath == "" || finalRed.Result.Verify.ForensicsPath == "" {
		t.Fatalf("expected quarantine & forensics paths on red-alert job result, got %+v", finalRed.Result)
	}

	// Case 3: Active Job Cancellation via POST /api/jobs/{id}/cancel.
	blockStarted := make(chan struct{})
	eng.mu.Lock()
	eng.downloadFn = func(ctx context.Context, opts types.DownloadOptions) (*types.DownloadResult, error) {
		close(blockStarted)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	eng.mu.Unlock()

	slowResp, err := http.Post(ts.URL+"/api/download", "application/json", strings.NewReader(`{"input":"https://example.com/large.iso"}`))
	if err != nil {
		t.Fatalf("POST /api/download (slow) failed: %v", err)
	}
	var slowJob JobSnapshot
	_ = json.NewDecoder(slowResp.Body).Decode(&slowJob)
	_ = slowResp.Body.Close()

	<-blockStarted
	cancelResp, err := http.Post(ts.URL+"/api/jobs/"+slowJob.ID+"/cancel", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST cancel failed: %v", err)
	}
	var canceledSnap JobSnapshot
	_ = json.NewDecoder(cancelResp.Body).Decode(&canceledSnap)
	_ = cancelResp.Body.Close()
	if canceledSnap.Status != JobCanceled || canceledSnap.Badge != BadgeCanceled {
		t.Fatalf("canceled job status=%q badge=%q, want canceled/%s", canceledSnap.Status, canceledSnap.Badge, BadgeCanceled)
	}
}

func TestVerifyEndpointAndLauncherCandidatesAndHeadlessRun(t *testing.T) {
	expectedDigest := strings.Repeat("d", 64)
	eng := &mockEngine{
		verifyFn: func(ctx context.Context, filePath string, expected types.ChecksumSpec) (*types.VerifyResult, error) {
			if strings.Contains(filePath, "corrupt") {
				return &types.VerifyResult{
					Passed:       false,
					Algo:         expected.Algo,
					ExpectedHex:  expected.NormalizedHex(),
					ActualHex:    strings.Repeat("0", 64),
					ActualSHA256: strings.Repeat("0", 64),
				}, types.ErrHashMismatch
			}
			return &types.VerifyResult{
				Passed:       true,
				Algo:         expected.Algo,
				ExpectedHex:  expected.NormalizedHex(),
				ActualHex:    expected.NormalizedHex(),
				ActualSHA256: expected.NormalizedHex(),
			}, nil
		},
	}

	srv := NewServer(config.DefaultConfig(), eng, Options{Headless: true})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Passing file verification
	passResp, err := http.Post(ts.URL+"/api/verify", "application/json",
		strings.NewReader(`{"file_path":"/tmp/good.bin","checksum":"sha256:`+expectedDigest+`"}`))
	if err != nil {
		t.Fatalf("POST /api/verify pass failed: %v", err)
	}
	var passResult VerifyResponse
	_ = json.NewDecoder(passResp.Body).Decode(&passResult)
	_ = passResp.Body.Close()
	if !passResult.Passed || passResult.ExitCode != types.ExitOK {
		t.Fatalf("expected verify pass, got %+v", passResult)
	}

	// Failing file verification
	failResp, err := http.Post(ts.URL+"/api/verify", "application/json",
		strings.NewReader(`{"file_path":"/tmp/corrupt.bin","checksum":"sha256:`+expectedDigest+`"}`))
	if err != nil {
		t.Fatalf("POST /api/verify corrupt failed: %v", err)
	}
	var failResult VerifyResponse
	_ = json.NewDecoder(failResp.Body).Decode(&failResult)
	_ = failResp.Body.Close()
	if failResult.Passed || failResult.ExitCode != types.ExitHashMismatch {
		t.Fatalf("expected verify mismatch exit=3, got %+v", failResult)
	}

	// Cross-platform OpenAppWindow candidate generation test
	alwaysExists := func(string) bool { return true }
	fakeLookPath := func(bin string) (string, error) {
		switch bin {
		case "msedge", "chromium", "xdg-open":
			return "/usr/bin/" + bin, nil
		default:
			return "", errors.New("not found")
		}
	}

	winCmds := buildAppWindowCandidates("windows", "http://127.0.0.1:18990", alwaysExists, fakeLookPath)
	if len(winCmds) < 2 || winCmds[0][1] != "--app=http://127.0.0.1:18990" {
		t.Fatalf("unexpected windows launcher candidates: %+v", winCmds)
	}
	macCmds := buildAppWindowCandidates("darwin", "http://127.0.0.1:18990", alwaysExists, fakeLookPath)
	if len(macCmds) < 2 || macCmds[0][0] != "open" || macCmds[0][2] != "Google Chrome" {
		t.Fatalf("unexpected darwin launcher candidates: %+v", macCmds)
	}
	linuxCmds := buildAppWindowCandidates("linux", "http://127.0.0.1:18990", alwaysExists, fakeLookPath)
	if len(linuxCmds) < 2 || linuxCmds[0][0] != "/usr/bin/chromium" || linuxCmds[0][1] != "--app=http://127.0.0.1:18990" {
		t.Fatalf("unexpected linux launcher candidates: %+v", linuxCmds)
	}
	if err := OpenAppWindow("javascript:alert(1)"); err == nil {
		t.Fatalf("OpenAppWindow must reject non-http(s) URLs")
	}

	// Headless Run() lifecycle test on ephemeral loopback port
	runCtx, runCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer runCancel()
	if err := Run(runCtx, config.DefaultConfig(), eng, Options{ListenAddr: "127.0.0.1:0", Headless: true}); err != nil {
		t.Fatalf("Run headless failed: %v", err)
	}
}
