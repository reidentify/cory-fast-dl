package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/reidentify/cory-fast-dl/pkg/config"
	"github.com/reidentify/cory-fast-dl/pkg/engine"
	"github.com/reidentify/cory-fast-dl/pkg/simnet"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

type selftestCheck struct {
	Name       string `json:"name"`
	Passed     bool   `json:"passed"`
	DurationMs int64  `json:"duration_ms"`
	Detail     string `json:"detail"`
}

type selftestReport struct {
	Passed     bool            `json:"passed"`
	Total      int             `json:"total"`
	Succeeded  int             `json:"succeeded"`
	DurationMs int64           `json:"duration_ms"`
	Checks     []selftestCheck `json:"checks"`
}

func runSelftest(ctx context.Context, out io.Writer, jsonOut bool) error {
	suiteStart := time.Now()
	cluster, err := simnet.NewCluster(simnet.ClusterOptions{
		PayloadSize:            1536 * 1024, // 1.5 MiB fast deterministic multi-chunk payload
		SlowProxyUsername:      "cory",
		SlowProxyPassword:      "topSecretPass!",
		SlowProxyLatency:       30 * time.Millisecond,
		SlowProxyRateBytesPerS: 600 * 1024,
		HTTPProxyLatency:       8 * time.Millisecond,
	})
	if err != nil {
		return fmt.Errorf("start local simnet cluster: %w", err)
	}
	defer cluster.Close()

	tmpDir, err := os.MkdirTemp("", "cory-fast-dl-selftest-*")
	if err != nil {
		return fmt.Errorf("create selftest temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	cfg := config.DefaultConfig()
	cfg.WARPAddr = cluster.WARPProxy.Addr()
	cfg.WARPCandidateAddrs = []string{cluster.WARPProxy.Addr()}
	cfg.Mirrors = []types.MirrorRule{cluster.GoodMirrorRule()}

	eng := engine.New(
		cfg,
		engine.WithGitHubAPIBaseURL(cluster.Origin.GitHubAPIBaseURL()),
		engine.WithGitHubWebBaseURL(cluster.Origin.GitHubWebBaseURL()),
		engine.WithGitHubRawBaseURL(cluster.Origin.GitHubRawBaseURL()),
		engine.WithHuggingFaceURL(cluster.Origin.HuggingFaceBaseURL()),
		engine.WithAPKPureBaseURL(cluster.Origin.APKPureBaseURL()),
		engine.WithFDroidAPIBaseURL(cluster.Origin.FDroidAPIBaseURL()),
		engine.WithFDroidRepoURL(cluster.Origin.FDroidRepoURL()),
		engine.WithWARPCandidateAddrs([]string{cluster.WARPProxy.Addr()}),
	)

	var checks []selftestCheck
	runCheck := func(name string, fn func() (string, error)) {
		st := time.Now()
		detail, cErr := fn()
		dur := time.Since(st).Milliseconds()
		if cErr != nil {
			checks = append(checks, selftestCheck{
				Name:       name,
				Passed:     false,
				DurationMs: dur,
				Detail:     cErr.Error(),
			})
			return
		}
		checks = append(checks, selftestCheck{
			Name:       name,
			Passed:     true,
			DurationMs: dur,
			Detail:     detail,
		})
	}

	// 1. Multi-source direct link resolution + official SHA-256 extraction
	runCheck("resolve_github_and_direct_matrix", func() (string, error) {
		res, rErr := eng.Resolve(ctx, types.ResolveRequest{
			Input:          "gh://reidentify/cory-fast-dl",
			PreferredProxy: cluster.HTTPProxy.ProxyURL(),
			UseWARP:        true,
			Mirrors:        cfg.Mirrors,
		})
		if rErr != nil {
			return "", rErr
		}
		if res.Checksum == nil || !res.Checksum.IsTrusted() || res.Checksum.NormalizedHex() != cluster.Origin.SHA256() {
			return "", fmt.Errorf("expected trusted SHA-256 %s, got %+v", cluster.Origin.SHA256(), res.Checksum)
		}
		if len(res.Candidates) < 3 {
			return "", fmt.Errorf("expected >=3 direct link candidates (origin/mirror/proxy/warp), got %d", len(res.Candidates))
		}
		return fmt.Sprintf("resolved %s (%d candidates, trusted sha256=%s...)", res.FileName, len(res.Candidates), res.Checksum.NormalizedHex()[:12]), nil
	})

	// 2. Cloudflare Turnstile zero-bypass compliance & F-Droid automatic fallback
	runCheck("apkpure_turnstile_zero_bypass_fallback", func() (string, error) {
		res, rErr := eng.Resolve(ctx, types.ResolveRequest{
			Input: "apkpure://org.fdroid.fdroid",
		})
		if rErr != nil {
			return "", rErr
		}
		if hits := cluster.Origin.APKPureHits(); hits != 1 {
			return "", fmt.Errorf("expected exactly 1 probe to Turnstile gate (zero bypass retries), got %d", hits)
		}
		if res.Source != types.SourceFDroid || res.Challenge == nil || res.Challenge.FallbackSource != "F-Droid" {
			return "", fmt.Errorf("expected graceful F-Droid fallback with BotChallengeWarning, got source=%s challenge=%+v", res.Source, res.Challenge)
		}
		return fmt.Sprintf("halted on %s (hits=1) -> fell back to %s (%s)", res.Challenge.ChallengeType, res.Challenge.FallbackSource, res.FileName), nil
	})

	// 3. Multi-route benchmark: Direct vs Simulated WARP SOCKS5 vs Throttled Auth SOCKS5 vs HTTP Proxy
	runCheck("warp_and_proxy_route_benchmark", func() (string, error) {
		warpAddr, ok := eng.DetectWARP(ctx)
		if !ok || warpAddr != cluster.WARPProxy.Addr() {
			return "", fmt.Errorf("DetectWARP failed: got (%q, %v), want %q", warpAddr, ok, cluster.WARPProxy.Addr())
		}
		routes := []types.RouteConfig{
			{ID: "direct", Name: "Direct", Kind: types.RouteDirect},
			{ID: "warp", Name: "Cloudflare WARP (Simulated SOCKS5)", Kind: types.RouteWARP, ProxyURL: config.WARPSocksURL(warpAddr)},
			{ID: "http-proxy", Name: "HTTP Proxy", Kind: types.RouteProxy, ProxyURL: cluster.HTTPProxy.ProxyURL()},
			{ID: "slow-socks5", Name: "Throttled Auth SOCKS5", Kind: types.RouteProxy, ProxyURL: cluster.SlowSOCKS5Proxy.ProxyURL()},
		}
		rep, bErr := eng.Bench(ctx, types.BenchOptions{
			TargetURL:      cluster.Origin.AssetURL("cory-bench.apk"),
			Routes:         routes,
			ProbeBytes:     512 * 1024,
			LatencySamples: 2,
			Timeout:        10 * time.Second,
		})
		if bErr != nil {
			return "", bErr
		}
		if rep.BestRoute == nil {
			return "", errors.New("expected non-nil BestRoute")
		}
		var warpScore, slowScore float64
		for _, r := range rep.Results {
			if !r.Reachable {
				return "", fmt.Errorf("route %s unreachable: %s", r.Route.ID, r.Error)
			}
			if r.Route.ID == "warp" {
				warpScore = r.Score
			}
			if r.Route.ID == "slow-socks5" {
				slowScore = r.Score
			}
		}
		if warpScore <= slowScore {
			return "", fmt.Errorf("expected high-speed WARP score (%.1f) > throttled SOCKS5 score (%.1f)", warpScore, slowScore)
		}
		return fmt.Sprintf("4 routes benchmarked; best=%s, warp_score=%.1f > throttled_proxy=%.1f", rep.BestRoute.ID, warpScore, slowScore), nil
	})

	// 4. Multi-threaded chunked download via WARP SOCKS5 + SHA-256 verification green pass
	runCheck("chunked_warp_download_sha256_pass", func() (string, error) {
		outFile := filepath.Join(tmpDir, "verified-installer.apk")
		warpRoute := types.RouteConfig{
			ID:       "warp",
			Name:     "Cloudflare WARP",
			Kind:     types.RouteWARP,
			ProxyURL: cluster.WARPProxy.ProxyURL(),
		}
		dlRes, dErr := eng.Download(ctx, types.DownloadOptions{
			Input:       cluster.Origin.AssetURL("verified-installer.apk"),
			OutputPath:  outFile,
			Concurrency: 4,
			ChunkSize:   384 * 1024,
			Route:       &warpRoute,
			AutoRoute:   false,
			Quarantine:  types.QuarantineIsolate,
			Resume:      true,
		})
		if dErr != nil {
			return "", dErr
		}
		if !dlRes.Verify.Passed || dlRes.Verify.ActualSHA256 != cluster.Origin.SHA256() {
			return "", fmt.Errorf("unexpected verify result: %+v", dlRes.Verify)
		}
		st, statErr := os.Stat(outFile)
		if statErr != nil || st.Size() != cluster.Origin.PayloadSize() {
			return "", fmt.Errorf("final verified file invalid: err=%v", statErr)
		}
		if cluster.WARPProxy.BytesRelayed() < cluster.Origin.PayloadSize() {
			return "", fmt.Errorf("expected WARP SOCKS5 tunnel to relay >=%d bytes, got %d", cluster.Origin.PayloadSize(), cluster.WARPProxy.BytesRelayed())
		}
		return fmt.Sprintf("downloaded %d bytes in 4 chunks over WARP SOCKS5; SHA-256 verified OK", dlRes.BytesWritten), nil
	})

	// 5. Poisoned public mirror tamper detection -> Red-light interception & 0400 forensic quarantine
	runCheck("poisoned_mirror_red_alert_quarantine", func() (string, error) {
		targetFile := filepath.Join(tmpDir, "poisoned-installer.apk")
		poisonRoute := types.RouteConfig{
			ID:                "mirror-poisoned",
			Name:              "Compromised Public Mirror",
			Kind:              types.RouteMirror,
			MirrorPrefix:      cluster.PoisonedMirror.BaseURL(),
			TargetURLOverride: cluster.PoisonedMirror.BaseURL() + "/files/poisoned-installer.apk",
		}
		dlRes, dErr := eng.Download(ctx, types.DownloadOptions{
			Input:       cluster.Origin.AssetURL("poisoned-installer.apk"),
			OutputPath:  targetFile,
			Concurrency: 4,
			ChunkSize:   384 * 1024,
			Route:       &poisonRoute,
			AutoRoute:   false,
			Quarantine:  types.QuarantineIsolate,
			Resume:      false,
		})
		if !errors.Is(dErr, types.ErrHashMismatch) {
			return "", fmt.Errorf("expected ErrHashMismatch on tampered payload, got err=%v", dErr)
		}
		if _, statErr := os.Stat(targetFile); !errors.Is(statErr, os.ErrNotExist) {
			return "", fmt.Errorf("SECURITY VIOLATION: tampered file was materialized at target path %s", targetFile)
		}
		if dlRes == nil || dlRes.Verify.QuarantinedPath == "" || dlRes.Verify.ForensicsPath == "" {
			return "", fmt.Errorf("expected quarantine & forensics paths in DownloadResult, got %+v", dlRes)
		}
		qInfo, qErr := os.Stat(dlRes.Verify.QuarantinedPath)
		if qErr != nil {
			return "", fmt.Errorf("quarantined file missing: %w", qErr)
		}
		if runtime.GOOS != "windows" && qInfo.Mode().Perm() != 0o400 {
			return "", fmt.Errorf("expected quarantined file mode 0400, got %o", qInfo.Mode().Perm())
		}
		if _, fErr := os.Stat(dlRes.Verify.ForensicsPath); fErr != nil {
			return "", fmt.Errorf("forensics JSON missing: %w", fErr)
		}
		return fmt.Sprintf("tampered mirror blocked (exit code %d); isolated to %s", types.ExitCodeForError(dErr), filepath.Base(dlRes.Verify.QuarantinedPath)), nil
	})

	succeeded := 0
	allPassed := true
	for _, c := range checks {
		if c.Passed {
			succeeded++
		} else {
			allPassed = false
		}
	}

	report := selftestReport{
		Passed:     allPassed,
		Total:      len(checks),
		Succeeded:  succeeded,
		DurationMs: time.Since(suiteStart).Milliseconds(),
		Checks:     checks,
	}

	if jsonOut {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(out, "Cory Fast DL — Local Adversarial & Protocol Self-Test (%d/%d passed in %dms)\n",
			report.Succeeded, report.Total, report.DurationMs)
		for _, c := range report.Checks {
			status := "[PASS]"
			if !c.Passed {
				status = "[FAIL]"
			}
			fmt.Fprintf(out, "  %-6s %-40s (%dms) %s\n", status, c.Name, c.DurationMs, c.Detail)
		}
	}

	if !allPassed {
		return errors.New("one or more selftest checks failed")
	}
	return nil
}
