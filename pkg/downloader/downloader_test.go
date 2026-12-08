package downloader_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/reidentify/cory-fast-dl/pkg/downloader"
	"github.com/reidentify/cory-fast-dl/pkg/simnet"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

func TestDownloader_SegmentedParallelVerifyAndAtomicCommit(t *testing.T) {
	t.Parallel()

	cluster, err := simnet.NewCluster(simnet.ClusterOptions{PayloadSize: 1024 * 1024}) // 1 MiB
	if err != nil {
		t.Fatalf("NewCluster: %v", err)
	}
	defer func() { _ = cluster.Close() }()

	dl := downloader.New(downloader.Options{})
	outPath := filepath.Join(t.TempDir(), "cory-installer-v1.0.0.apk")

	var mu sync.Mutex
	var phases []string
	var maxChunksSeen int

	opts := types.DefaultDownloadOptions(cluster.Origin.AssetURL("cory-installer-v1.0.0.apk"))
	opts.OutputPath = outPath
	opts.Concurrency = 8
	opts.ChunkSize = 128 * 1024 // 8 chunks of 128 KiB
	opts.ProgressFn = func(p types.DownloadProgress) {
		mu.Lock()
		defer mu.Unlock()
		if len(phases) == 0 || phases[len(phases)-1] != p.Phase {
			phases = append(phases, p.Phase)
		}
		if len(p.Chunks) > maxChunksSeen {
			maxChunksSeen = len(p.Chunks)
		}
	}

	res, err := dl.Download(context.Background(), opts)
	if err != nil {
		t.Fatalf("Download failed: %v", err)
	}
	if !res.Verify.Passed || res.Verify.ActualSHA256 != cluster.Origin.SHA256() {
		t.Fatalf("unexpected verify result: %+v", res.Verify)
	}
	if res.FinalPath != outPath {
		t.Fatalf("got FinalPath=%q, want %q", res.FinalPath, outPath)
	}
	if cluster.Origin.RangeRequests() < 8 {
		t.Fatalf("expected >= 8 Range 206 requests, got %d", cluster.Origin.RangeRequests())
	}
	if maxChunksSeen != 8 {
		t.Fatalf("expected 8 chunks reported in progress telemetry, got %d", maxChunksSeen)
	}

	// Staging artifacts (.part and .part.meta.json) must be cleaned up upon commit.
	if _, err := os.Stat(outPath + ".part"); !os.IsNotExist(err) {
		t.Fatal("expected .part staging file to be renamed away")
	}
	if _, err := os.Stat(outPath + ".part.meta.json"); !os.IsNotExist(err) {
		t.Fatal("expected .part.meta.json sidecar to be removed after commit")
	}

	written, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read final file: %v", err)
	}
	if !bytes.Equal(written, cluster.Origin.Payload()) {
		t.Fatal("final committed payload bytes did not match canonical origin payload")
	}
}

func TestDownloader_CrashSafeInterruptAndResume(t *testing.T) {
	t.Parallel()

	// Use 1 MiB payload and a 600 KiB/s throttled SOCKS5 route on Attempt 1 so we can cancel mid-flight deterministically.
	cluster, err := simnet.NewCluster(simnet.ClusterOptions{
		PayloadSize:            1024 * 1024,
		SlowProxyUsername:      "resumer",
		SlowProxyPassword:      "secret",
		SlowProxyLatency:       5 * time.Millisecond,
		SlowProxyRateBytesPerS: 600 * 1024,
	})
	if err != nil {
		t.Fatalf("NewCluster: %v", err)
	}
	defer func() { _ = cluster.Close() }()

	dl := downloader.New(downloader.Options{})
	outPath := filepath.Join(t.TempDir(), "resumable-release.apk")

	resolved := &types.ResolveResult{
		Input:        cluster.Origin.AssetURL("resumable-release.apk"),
		Source:       types.SourceGenericHTTPS,
		FileName:     "resumable-release.apk",
		FileSize:     cluster.Origin.PayloadSize(),
		AcceptRanges: true,
		ETag:         cluster.Origin.SHA256(),
		OriginURL:    cluster.Origin.AssetURL("resumable-release.apk"),
		Checksum: &types.ChecksumSpec{
			Algo:          types.HashSHA256,
			ExpectedHex:   cluster.Origin.SHA256(),
			TrustedOrigin: true,
		},
	}

	// Attempt 1: Cancel context once >= 300 KiB has been written to .part.
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()

	slowRoute := types.RouteConfig{
		ID:       "slow-proxy",
		Name:     "Throttled SOCKS5",
		Kind:     types.RouteProxy,
		ProxyURL: cluster.SlowSOCKS5Proxy.ProxyURL(),
	}

	opts1 := types.DefaultDownloadOptions(resolved.OriginURL)
	opts1.OutputPath = outPath
	opts1.Concurrency = 2
	opts1.ChunkSize = 256 * 1024 // 4 chunks of 256 KiB
	opts1.Resume = true
	opts1.ProgressFn = func(p types.DownloadProgress) {
		if p.Phase == types.PhaseDownloading && p.DownloadedBytes >= 300*1024 {
			cancel1()
		}
	}

	_, err = dl.DownloadResolved(ctx1, resolved, slowRoute, opts1)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on interrupted download, got: %v", err)
	}

	// Iron rule: unverified partial download MUST NEVER exist at final outPath!
	if _, statErr := os.Stat(outPath); !os.IsNotExist(statErr) {
		t.Fatal("unverified partial file must NEVER exist at final OutputPath")
	}
	if _, statErr := os.Stat(outPath + ".part"); statErr != nil {
		t.Fatalf("expected .part file to persist after cancellation: %v", statErr)
	}
	if _, statErr := os.Stat(outPath + ".part.meta.json"); statErr != nil {
		t.Fatalf("expected .part.meta.json sidecar to persist after cancellation: %v", statErr)
	}

	// Attempt 2: Resume over fast Direct route and complete remaining chunks!
	opts2 := opts1
	opts2.ProgressFn = nil
	directRoute := types.RouteConfig{ID: "direct", Name: "Direct", Kind: types.RouteDirect}

	res2, err := dl.DownloadResolved(context.Background(), resolved, directRoute, opts2)
	if err != nil {
		t.Fatalf("resumed DownloadResolved failed: %v", err)
	}
	if !res2.Resumed {
		t.Fatal("expected DownloadResult.Resumed == true")
	}
	if !res2.Verify.Passed || res2.Verify.ActualSHA256 != cluster.Origin.SHA256() {
		t.Fatalf("expected resumed payload to pass SHA-256 verification, got %+v", res2.Verify)
	}

	finalData, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read resumed final file: %v", err)
	}
	if !bytes.Equal(finalData, cluster.Origin.Payload()) {
		t.Fatal("resumed file bytes did not match canonical payload")
	}
}

func TestDownloader_DefectiveMirror200FallbackToSingleStream(t *testing.T) {
	t.Parallel()

	cluster, err := simnet.NewCluster(simnet.ClusterOptions{PayloadSize: 512 * 1024})
	if err != nil {
		t.Fatalf("NewCluster: %v", err)
	}
	defer func() { _ = cluster.Close() }()

	dl := downloader.New(downloader.Options{})
	outPath := filepath.Join(t.TempDir(), "norange-bundle.tar.gz")

	// Simulate an origin reporting AcceptRanges=true while the target endpoint ignores Range and returns 200 OK.
	resolved := &types.ResolveResult{
		Input:        cluster.Origin.NoRangeAssetURL("norange-bundle.tar.gz"),
		Source:       types.SourceGenericHTTPS,
		FileName:     "norange-bundle.tar.gz",
		FileSize:     cluster.Origin.PayloadSize(),
		AcceptRanges: true, // Intentionally true to trigger segmented workers encountering 200 OK!
		OriginURL:    cluster.Origin.NoRangeAssetURL("norange-bundle.tar.gz"),
		Checksum: &types.ChecksumSpec{
			Algo:          types.HashSHA256,
			ExpectedHex:   cluster.Origin.SHA256(),
			TrustedOrigin: true,
		},
	}

	opts := types.DefaultDownloadOptions(resolved.OriginURL)
	opts.OutputPath = outPath
	opts.Concurrency = 4
	opts.ChunkSize = 128 * 1024

	res, err := dl.DownloadResolved(context.Background(), resolved, types.RouteConfig{
		ID:   "direct",
		Kind: types.RouteDirect,
	}, opts)
	if err != nil {
		t.Fatalf("expected automatic single-stream fallback on 200 OK to succeed, got: %v", err)
	}
	if !res.Verify.Passed || res.Verify.ActualSHA256 != cluster.Origin.SHA256() {
		t.Fatalf("verify failed after 200 fallback: %+v", res.Verify)
	}
}

func TestDownloader_PoisonedMirrorRedAlertQuarantineAndFailClosedUnverified(t *testing.T) {
	t.Parallel()

	cluster, err := simnet.NewCluster(simnet.ClusterOptions{PayloadSize: 512 * 1024})
	if err != nil {
		t.Fatalf("NewCluster: %v", err)
	}
	defer func() { _ = cluster.Close() }()

	dl := downloader.New(downloader.Options{})
	tmpDir := t.TempDir()
	outPath := filepath.Join(tmpDir, "cory-installer-v1.0.0.apk")

	originURL := cluster.Origin.AssetURL("cory-installer-v1.0.0.apk")
	poisonedURL, ok := cluster.PoisonedMirrorRule().RewriteURL(originURL)
	if !ok {
		t.Fatal("failed to rewrite origin URL to PoisonedMirror")
	}

	// Official trusted checksum comes from Origin, while download route uses PoisonedMirror!
	resolved := &types.ResolveResult{
		Input:        originURL,
		Source:       types.SourceGenericHTTPS,
		FileName:     "cory-installer-v1.0.0.apk",
		FileSize:     cluster.Origin.PayloadSize(),
		AcceptRanges: true,
		OriginURL:    originURL,
		Checksum: &types.ChecksumSpec{
			Algo:          types.HashSHA256,
			ExpectedHex:   cluster.Origin.SHA256(),
			SourceURL:     originURL + ".sha256",
			TrustedOrigin: true,
		},
	}

	poisonedRoute := types.RouteConfig{
		ID:                "poisoned-mirror",
		Name:              "Poisoned Public Mirror",
		Kind:              types.RouteMirror,
		ProxyURL:          cluster.HTTPProxy.ProxyURL(),
		TargetURLOverride: poisonedURL,
	}

	opts := types.DefaultDownloadOptions(originURL)
	opts.OutputPath = outPath
	opts.Quarantine = types.QuarantineIsolate

	res, err := dl.DownloadResolved(context.Background(), resolved, poisonedRoute, opts)
	if !errors.Is(err, types.ErrHashMismatch) {
		t.Fatalf("expected ErrHashMismatch against poisoned mirror, got: %v", err)
	}
	if types.ExitCodeForError(err) != types.ExitHashMismatch {
		t.Fatalf("expected ExitHashMismatch (3), got %d", types.ExitCodeForError(err))
	}

	// Final destination file MUST NEVER exist!
	if _, statErr := os.Stat(outPath); !os.IsNotExist(statErr) {
		t.Fatal("SECURITY VIOLATION: poisoned payload was exposed at final OutputPath!")
	}
	if res == nil || res.Verify.QuarantinedPath == "" || res.Verify.ForensicsPath == "" {
		t.Fatalf("expected populated QuarantinedPath and ForensicsPath, got %+v", res)
	}
	qStat, err := os.Stat(res.Verify.QuarantinedPath)
	if err != nil {
		t.Fatalf("stat quarantined file: %v", err)
	}
	if runtime.GOOS == "windows" {
		if qStat.Mode().Perm()&0o222 != 0 {
			t.Fatalf("expected quarantined file to be read-only on Windows, got %04o", qStat.Mode().Perm())
		}
	} else if qStat.Mode().Perm() != 0o400 {
		t.Fatalf("expected quarantined file mode 0400, stat=%+v", qStat)
	}
	if !strings.Contains(res.Verify.QuarantinedPath, types.QuarantineDirName) {
		t.Fatalf("expected quarantine path inside %s, got %q", types.QuarantineDirName, res.Verify.QuarantinedPath)
	}

	// Unverified target MUST be blocked by default (AllowUnverified=false -> Exit Code 4)
	unvOut := filepath.Join(tmpDir, "unverified.zip")
	unvOpts := types.DefaultDownloadOptions(cluster.Origin.UnverifiedAssetURL("unverified.zip"))
	unvOpts.OutputPath = unvOut
	unvOpts.AllowUnverified = false

	_, err = dl.Download(context.Background(), unvOpts)
	if !errors.Is(err, types.ErrMissingTrustedChecksum) {
		t.Fatalf("expected ErrMissingTrustedChecksum when AllowUnverified=false, got %v", err)
	}
	if types.ExitCodeForError(err) != types.ExitUnverifiedBlocked {
		t.Fatalf("expected ExitUnverifiedBlocked (4), got %d", types.ExitCodeForError(err))
	}
	if _, statErr := os.Stat(unvOut); !os.IsNotExist(statErr) {
		t.Fatal("blocked unverified file must not exist")
	}

	// Explicit AllowUnverified=true permits commit while flagging UnverifiedAllowed=true
	unvOpts.AllowUnverified = true
	unvRes, err := dl.Download(context.Background(), unvOpts)
	if err != nil || !unvRes.Verify.Passed || !unvRes.Verify.UnverifiedAllowed {
		t.Fatalf("expected AllowUnverified=true to succeed, res=%+v err=%v", unvRes, err)
	}
}
