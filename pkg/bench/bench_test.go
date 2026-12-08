package bench_test

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/reidentify/cory-fast-dl/pkg/bench"
	"github.com/reidentify/cory-fast-dl/pkg/simnet"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

func TestBench_MultiRouteScoringRankingAndRedaction(t *testing.T) {
	t.Parallel()

	secretPass := "BenchProxySecret456"
	cluster, err := simnet.NewCluster(simnet.ClusterOptions{
		PayloadSize:            1024 * 1024, // 1 MiB payload
		SlowProxyUsername:      "benchuser",
		SlowProxyPassword:      secretPass,
		SlowProxyLatency:       45 * time.Millisecond,
		SlowProxyRateBytesPerS: 256 * 1024, // 256 KiB/s throttled
	})
	if err != nil {
		t.Fatalf("NewCluster: %v", err)
	}
	defer func() { _ = cluster.Close() }()

	tmpLn, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := tmpLn.Addr().String()
	_ = tmpLn.Close()

	targetURL := cluster.Origin.AssetURL("cory-installer-v1.0.0.apk")
	goodMirrorURL, _ := cluster.GoodMirrorRule().RewriteURL(targetURL)

	routes := []types.RouteConfig{
		{
			ID:       "slow-proxy",
			Name:     "Throttled Authenticated SOCKS5",
			Kind:     types.RouteProxy,
			ProxyURL: cluster.SlowSOCKS5Proxy.ProxyURL(),
		},
		{
			ID:       "warp",
			Name:     "Local Cloudflare WARP",
			Kind:     types.RouteWARP,
			ProxyURL: cluster.WARPProxy.ProxyURL(),
		},
		{
			ID:                "mirror",
			Name:              "Clean Public Mirror",
			Kind:              types.RouteMirror,
			TargetURLOverride: goodMirrorURL,
		},
		{
			ID:                "challenged",
			Name:              "Turnstile Protected Mirror",
			Kind:              types.RouteMirror,
			TargetURLOverride: cluster.Origin.APKPureURL("org.cory.app"),
		},
		{
			ID:       "dead",
			Name:     "Unreachable Proxy",
			Kind:     types.RouteProxy,
			ProxyURL: "socks5://" + deadAddr,
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	report, err := bench.Run(ctx, types.BenchOptions{
		TargetURL:      targetURL,
		Routes:         routes,
		ProbeBytes:     128 * 1024, // Bounded 128 KiB throughput sample
		LatencySamples: 3,
		Timeout:        5 * time.Second,
	})
	if err != nil {
		t.Fatalf("bench.Run failed: %v", err)
	}

	if report.BestRoute == nil {
		t.Fatal("expected BestRoute to be selected")
	}
	if !report.Results[0].Recommended {
		t.Fatal("expected top-ranked route to have Recommended=true")
	}

	byID := map[string]types.BenchResult{}
	for _, r := range report.Results {
		byID[r.Route.ID] = r
	}

	if byID["challenged"].Reachable || byID["challenged"].Score != 0 {
		t.Fatalf("expected bot-challenged route to be unreachable with score 0, got %+v", byID["challenged"])
	}
	if byID["dead"].Reachable || byID["dead"].Score != 0 {
		t.Fatalf("expected dead proxy route to be unreachable with score 0, got %+v", byID["dead"])
	}

	if !byID["warp"].Reachable || !byID["slow-proxy"].Reachable {
		t.Fatalf("expected warp and slow-proxy to be reachable: warp=%+v slow=%+v", byID["warp"], byID["slow-proxy"])
	}
	if byID["warp"].Score <= byID["slow-proxy"].Score {
		t.Fatalf("expected fast WARP score (%.2f) > throttled high-latency proxy score (%.2f)",
			byID["warp"].Score, byID["slow-proxy"].Score)
	}
	if byID["warp"].LatencyMedianMs >= byID["slow-proxy"].LatencyMedianMs {
		t.Fatalf("expected WARP median latency (%.2fms) < 45ms slow proxy latency (%.2fms)",
			byID["warp"].LatencyMedianMs, byID["slow-proxy"].LatencyMedianMs)
	}

	// Ensure JSON serialization of BenchReport never leaks proxy passwords.
	serialized, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	if strings.Contains(string(serialized), secretPass) {
		t.Fatalf("serialized BenchReport leaked proxy password: %s", string(serialized))
	}
}
