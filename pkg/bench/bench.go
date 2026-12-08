// Package bench implements concurrent multi-route network benchmarking across Direct,
// Proxy (HTTP/HTTPS/SOCKS5/SOCKS5h), Cloudflare WARP, and Public Mirror channels,
// scoring TTFB latency, jitter, stability, and bounded Range throughput on a 0-100 scale.
package bench

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/reidentify/cory-fast-dl/pkg/resolver"
	"github.com/reidentify/cory-fast-dl/pkg/transport"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

const userAgentHeader = "cory-fast-dl/1.0"

// Run executes latency, jitter, stability, and bounded throughput probes across opts.Routes
// using transport.NewHTTPClient, returning a ranked BenchReport with BestRoute selected.
func Run(ctx context.Context, opts types.BenchOptions) (*types.BenchReport, error) {
	return RunWithClientFactory(ctx, opts, transport.NewHTTPClient)
}

// RunWithClientFactory executes multi-route benchmarking using a custom transport.ClientFactory
// (useful for injecting custom TLS roots in isolated tests).
func RunWithClientFactory(
	ctx context.Context,
	opts types.BenchOptions,
	factory transport.ClientFactory,
) (*types.BenchReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if factory == nil {
		factory = transport.NewHTTPClient
	}
	targetURL := opts.TargetURL
	if targetURL == "" {
		return nil, errors.New("bench: empty target_url")
	}
	if len(opts.Routes) == 0 {
		return nil, errors.New("bench: at least one route is required")
	}

	probeBytes := opts.ProbeBytes
	if probeBytes <= 0 {
		probeBytes = types.DefaultProbeBytes
	}
	samples := opts.LatencySamples
	if samples <= 0 {
		samples = types.DefaultLatencySample
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = types.DefaultBenchTimeout
	}

	results := make([]types.BenchResult, len(opts.Routes))
	var wg sync.WaitGroup
	for i, route := range opts.Routes {
		wg.Add(1)
		go func(idx int, rt types.RouteConfig) {
			defer wg.Done()
			results[idx] = probeSingleRoute(ctx, rt, targetURL, samples, probeBytes, timeout, factory)
		}(i, route)
	}
	wg.Wait()

	scoreAndRankResults(results)

	report := &types.BenchReport{
		TargetURL:  targetURL,
		ProbeBytes: probeBytes,
		Results:    results,
		TestedAt:   time.Now().UTC(),
	}
	if len(results) > 0 && results[0].Reachable {
		results[0].Recommended = true
		bestCopy := results[0].Route
		report.BestRoute = &bestCopy
	}
	return report, nil
}

func probeSingleRoute(
	ctx context.Context,
	route types.RouteConfig,
	targetURL string,
	samples int,
	probeBytes int64,
	timeout time.Duration,
	factory transport.ClientFactory,
) types.BenchResult {
	res := types.BenchResult{
		Route: route,
	}

	client, err := factory(route, timeout)
	if err != nil {
		res.Error = types.RedactURL(err.Error())
		return res
	}
	if tr, ok := client.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}

	effectiveURL := transport.ResolveRouteURL(route, targetURL)

	// Phase 1: LatencySamples lightweight TTFB probes (Range: bytes=0-0).
	latencies := make([]float64, 0, samples)
	var lastErr string
	var lastStatus int

	for i := 0; i < samples; i++ {
		if ctx.Err() != nil {
			res.Error = ctx.Err().Error()
			return res
		}

		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		req, reqErr := http.NewRequestWithContext(reqCtx, http.MethodGet, effectiveURL, nil)
		if reqErr != nil {
			cancel()
			res.Error = types.RedactURL(reqErr.Error())
			return res
		}
		req.Header.Set("User-Agent", userAgentHeader)
		req.Header.Set("Range", "bytes=0-0")
		req.Header.Set("Cache-Control", "no-cache")
		req.Close = true

		t0 := time.Now()
		resp, doErr := client.Do(req)
		ttfbMs := float64(time.Since(t0).Microseconds()) / 1000.0
		if doErr != nil {
			cancel()
			lastErr = types.RedactURL(doErr.Error())
			continue
		}

		bodySample, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel()

		lastStatus = resp.StatusCode

		// Zero-bypass compliance: immediately abort probing this route if anti-bot challenge is detected.
		if cType, challenged := resolver.DetectBotChallenge(resp.StatusCode, resp.Header, bodySample); challenged {
			res.Reachable = false
			res.StatusCode = resp.StatusCode
			res.Error = fmt.Sprintf("blocked by human verification challenge (%s)", cType)
			return res
		}

		if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusPartialContent {
			latencies = append(latencies, ttfbMs)
		} else {
			lastErr = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
	}

	res.StatusCode = lastStatus
	res.SuccessRate = round2(float64(len(latencies)) / float64(samples))
	if len(latencies) == 0 {
		res.Reachable = false
		if lastErr != "" {
			res.Error = lastErr
		} else {
			res.Error = "all latency probes failed"
		}
		return res
	}

	res.LatencyMedianMs = round2(computeMedian(latencies))
	res.JitterMs = round2(computeStdDev(latencies))

	// Phase 2: Bounded throughput probe (Range: bytes=0-<probeBytes-1>) via io.LimitReader.
	tpCtx, tpCancel := context.WithTimeout(ctx, timeout)
	defer tpCancel()

	tpReq, err := http.NewRequestWithContext(tpCtx, http.MethodGet, effectiveURL, nil)
	if err != nil {
		res.Reachable = false
		res.Error = types.RedactURL(err.Error())
		return res
	}
	tpReq.Header.Set("User-Agent", userAgentHeader)
	tpReq.Header.Set("Range", fmt.Sprintf("bytes=0-%d", probeBytes-1))
	tpReq.Header.Set("Cache-Control", "no-cache")

	tpStart := time.Now()
	tpResp, err := client.Do(tpReq)
	if err != nil {
		res.Reachable = false
		res.Error = types.RedactURL(err.Error())
		return res
	}
	defer func() { _ = tpResp.Body.Close() }()

	res.StatusCode = tpResp.StatusCode

	inspectLen := int64(4096)
	if probeBytes < inspectLen {
		inspectLen = probeBytes
	}
	headBuf, _ := io.ReadAll(io.LimitReader(tpResp.Body, inspectLen))
	if cType, challenged := resolver.DetectBotChallenge(tpResp.StatusCode, tpResp.Header, headBuf); challenged {
		res.Reachable = false
		res.Error = fmt.Sprintf("blocked by human verification challenge (%s)", cType)
		return res
	}

	if tpResp.StatusCode != http.StatusOK && tpResp.StatusCode != http.StatusPartialContent {
		res.Reachable = false
		res.Error = fmt.Sprintf("throughput probe returned HTTP %d", tpResp.StatusCode)
		return res
	}

	totalRead := int64(len(headBuf))
	remaining := probeBytes - totalRead
	if remaining > 0 {
		nRest, copyErr := io.Copy(io.Discard, io.LimitReader(tpResp.Body, remaining))
		totalRead += nRest
		if copyErr != nil && totalRead == 0 {
			res.Reachable = false
			res.Error = types.RedactURL(copyErr.Error())
			return res
		}
	}

	elapsed := time.Since(tpStart)
	if elapsed < 50*time.Microsecond {
		elapsed = 50 * time.Microsecond
	}

	if totalRead <= 0 {
		res.Reachable = false
		res.Error = "throughput probe received 0 bytes"
		return res
	}

	mb := float64(totalRead) / (1024.0 * 1024.0)
	res.ThroughputMBps = round2(mb / elapsed.Seconds())
	res.Reachable = true
	return res
}

// scoreAndRankResults applies the transparent 0-100 composite scoring formula:
//   - Throughput:             50 points (75% relative to fastest route + 25% absolute log curve)
//   - Low Latency (TTFB):     30 points (30 / (1 + median_ms / 100))
//   - Stability & Low Jitter: 20 points (15 * success_rate + 5 * success_rate / (1 + jitter_ms / 25))
func scoreAndRankResults(results []types.BenchResult) {
	maxTP := 0.0
	for _, r := range results {
		if r.Reachable && r.ThroughputMBps > maxTP {
			maxTP = r.ThroughputMBps
		}
	}

	for i := range results {
		r := &results[i]
		if !r.Reachable {
			r.Score = 0
			r.Recommended = false
			continue
		}

		// 1. Throughput component (0..50).
		tpScore := 0.0
		if maxTP > 0 && r.ThroughputMBps > 0 {
			relRatio := r.ThroughputMBps / maxTP
			absRatio := math.Log1p(r.ThroughputMBps) / math.Log1p(50.0)
			if absRatio > 1.0 {
				absRatio = 1.0
			}
			tpScore = 50.0 * (0.75*relRatio + 0.25*absRatio)
		}

		// 2. Low-latency component (0..30).
		latScore := 30.0 / (1.0 + math.Max(0, r.LatencyMedianMs)/100.0)

		// 3. Stability & low-jitter component (0..20).
		sr := math.Max(0, math.Min(1.0, r.SuccessRate))
		stabilityPts := 15.0 * sr
		jitterPts := (5.0 / (1.0 + math.Max(0, r.JitterMs)/25.0)) * sr
		stabScore := stabilityPts + jitterPts

		total := tpScore + latScore + stabScore
		if total > 100.0 {
			total = 100.0
		}
		if total < 0.0 {
			total = 0.0
		}
		r.Score = round2(total)
		r.Recommended = false
	}

	sort.SliceStable(results, func(i, j int) bool {
		a, b := results[i], results[j]
		if a.Reachable != b.Reachable {
			return a.Reachable
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.ThroughputMBps != b.ThroughputMBps {
			return a.ThroughputMBps > b.ThroughputMBps
		}
		return a.LatencyMedianMs < b.LatencyMedianMs
	})
}

func computeMedian(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	mid := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[mid]
	}
	return (cp[mid-1] + cp[mid]) / 2.0
}

func computeStdDev(vals []float64) float64 {
	if len(vals) <= 1 {
		return 0
	}
	sum := 0.0
	for _, v := range vals {
		sum += v
	}
	mean := sum / float64(len(vals))
	variance := 0.0
	for _, v := range vals {
		diff := v - mean
		variance += diff * diff
	}
	return math.Sqrt(variance / float64(len(vals)))
}

func round2(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*100) / 100
}
