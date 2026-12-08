package engine_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/reidentify/cory-fast-dl/pkg/config"
	"github.com/reidentify/cory-fast-dl/pkg/engine"
	"github.com/reidentify/cory-fast-dl/pkg/simnet"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

func TestCoreEngine_FullLifecycleOverSimCluster(t *testing.T) {
	t.Parallel()

	cluster, err := simnet.NewCluster(simnet.ClusterOptions{
		PayloadSize:            512 * 1024,
		SlowProxyUsername:      "enguser",
		SlowProxyPassword:      "engSecret99",
		SlowProxyLatency:       40 * time.Millisecond,
		SlowProxyRateBytesPerS: 256 * 1024,
	})
	if err != nil {
		t.Fatalf("NewCluster: %v", err)
	}
	defer func() { _ = cluster.Close() }()

	cfg := config.DefaultConfig()
	cfg.ProxyURL = cluster.SlowSOCKS5Proxy.ProxyURL()
	cfg.UseWARP = true
	cfg.BenchProbeBytes = 64 * 1024
	cfg.BenchLatencySamples = 2
	cfg.Mirrors = []config.MirrorRule{cluster.GoodMirrorRule()}

	var eng types.Engine = engine.New(
		cfg,
		engine.WithWARPCandidateAddrs([]string{cluster.WARPProxy.Addr()}),
		engine.WithGitHubAPIBaseURL(cluster.Origin.GitHubAPIBaseURL()),
		engine.WithGitHubWebBaseURL(cluster.Origin.GitHubWebBaseURL()),
		engine.WithGitHubRawBaseURL(cluster.Origin.GitHubRawBaseURL()),
		engine.WithFDroidAPIBaseURL(cluster.Origin.FDroidAPIBaseURL()),
		engine.WithFDroidRepoURL(cluster.Origin.FDroidRepoURL()),
		engine.WithAPKPureBaseURL(cluster.Origin.APKPureBaseURL()),
		engine.WithHuggingFaceURL(cluster.Origin.HuggingFaceBaseURL()),
	)

	ctx := context.Background()

	// 1. DetectWARP
	warpAddr, ok := eng.DetectWARP(ctx)
	if !ok || warpAddr != cluster.WARPProxy.Addr() {
		t.Fatalf("DetectWARP got (%q, %v), want (%q, true)", warpAddr, ok, cluster.WARPProxy.Addr())
	}

	// 2. BuildBenchRoutes & Bench via shorthand gh://
	core := eng.(*engine.CoreEngine)
	routes, err := core.BuildBenchRoutes(ctx, cluster.Origin.AssetURL("app.apk"), "", true)
	if err != nil || len(routes) < 4 {
		t.Fatalf("expected >= 4 bench routes (direct, proxy, warp, mirror), got %d (err=%v)", len(routes), err)
	}

	benchReport, err := eng.Bench(ctx, types.BenchOptions{
		TargetURL: "gh://cory/demo",
	})
	if err != nil || benchReport.BestRoute == nil {
		t.Fatalf("Bench(gh://cory/demo) failed: report=%+v err=%v", benchReport, err)
	}

	// 3. AutoRoute Download of APKPure target -> triggers Turnstile zero-bypass -> F-Droid fallback -> Bench -> Segmented Download -> Verify -> Commit!
	outDir := t.TempDir()
	var mu sync.Mutex
	seenPhases := map[string]bool{}

	dlOpts := types.DefaultDownloadOptions("apkpure://org.cory.openapp")
	dlOpts.OutputDir = outDir
	dlOpts.AutoRoute = true
	dlOpts.ProgressFn = func(p types.DownloadProgress) {
		mu.Lock()
		seenPhases[p.Phase] = true
		mu.Unlock()
	}

	dlRes, err := eng.Download(ctx, dlOpts)
	if err != nil {
		t.Fatalf("Engine.Download(apkpure://org.cory.openapp) failed: %v", err)
	}
	if dlRes.Resolve.Source != types.SourceFDroid {
		t.Fatalf("expected F-Droid fallback source, got %s", dlRes.Resolve.Source)
	}
	if !dlRes.Verify.Passed || dlRes.Verify.ActualSHA256 != cluster.Origin.SHA256() {
		t.Fatalf("unexpected VerifyResult: %+v", dlRes.Verify)
	}
	for _, wantPhase := range []string{types.PhaseResolving, types.PhaseBenching, types.PhaseDownloading, types.PhaseVerifying, types.PhaseCompleted} {
		if !seenPhases[wantPhase] {
			t.Fatalf("missing expected lifecycle phase %q in %v", wantPhase, seenPhases)
		}
	}

	diskBytes, err := os.ReadFile(dlRes.FinalPath)
	if err != nil || !bytes.Equal(diskBytes, cluster.Origin.Payload()) {
		t.Fatalf("downloaded file mismatch: err=%v", err)
	}

	// 4. Engine.VerifyFile contract check
	vRes, err := eng.VerifyFile(ctx, dlRes.FinalPath, types.ChecksumSpec{
		Algo:        types.HashSHA256,
		ExpectedHex: cluster.Origin.SHA256(),
		FromFlag:    true,
	})
	if err != nil || !vRes.Passed {
		t.Fatalf("Engine.VerifyFile pass check failed: res=%+v err=%v", vRes, err)
	}

	_, err = eng.VerifyFile(ctx, dlRes.FinalPath, types.ChecksumSpec{
		Algo:        types.HashSHA256,
		ExpectedHex: "0000000000000000000000000000000000000000000000000000000000000000",
		FromFlag:    true,
	})
	if !errors.Is(err, types.ErrHashMismatch) {
		t.Fatalf("expected ErrHashMismatch from Engine.VerifyFile, got %v", err)
	}

	// 5. Poisoned Mirror interception via Engine.Download
	poisonCfg := cfg.Clone()
	poisonCfg.Mirrors = []config.MirrorRule{cluster.PoisonedMirrorRule()}
	poisonEng := engine.New(poisonCfg)

	poisonOut := filepath.Join(outDir, "poisoned.apk")
	originAsset := cluster.Origin.AssetURL("cory-installer-v1.0.0.apk")
	poisonedURL, _ := cluster.PoisonedMirrorRule().RewriteURL(originAsset)

	pOpts := types.DefaultDownloadOptions(originAsset)
	pOpts.OutputPath = poisonOut
	pOpts.AutoRoute = false
	pOpts.Route = &types.RouteConfig{
		ID:                "poisoned",
		Name:              "Poisoned Mirror",
		Kind:              types.RouteMirror,
		TargetURLOverride: poisonedURL,
	}

	pRes, err := poisonEng.Download(ctx, pOpts)
	if !errors.Is(err, types.ErrHashMismatch) {
		t.Fatalf("expected ErrHashMismatch from poisoned mirror download, got %v", err)
	}
	if _, statErr := os.Stat(poisonOut); !os.IsNotExist(statErr) {
		t.Fatal("poisoned target file must NOT exist")
	}
	if pRes == nil || pRes.Verify.QuarantinedPath == "" {
		t.Fatalf("expected quarantined path on poisoned download result, got %+v", pRes)
	}
}
