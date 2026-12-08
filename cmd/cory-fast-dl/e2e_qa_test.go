package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/reidentify/cory-fast-dl/internal/gui"
	"github.com/reidentify/cory-fast-dl/pkg/clipboard"
	"github.com/reidentify/cory-fast-dl/pkg/config"
	"github.com/reidentify/cory-fast-dl/pkg/simnet"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

var testBinaryPath string

func TestMain(m *testing.M) {
	tmpBinDir, err := os.MkdirTemp("", "cory-fast-dl-e2e-bin-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create temp binary dir: %v\n", err)
		os.Exit(1)
	}

	binName := "cory-fast-dl"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	testBinaryPath = filepath.Join(tmpBinDir, binName)

	buildCtx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	buildCmd := exec.CommandContext(buildCtx, "go", "build", "-o", testBinaryPath, ".")
	buildCmd.Env = os.Environ()
	out, buildErr := buildCmd.CombinedOutput()
	cancel()
	if buildErr != nil {
		_ = os.RemoveAll(tmpBinDir)
		fmt.Fprintf(os.Stderr, "failed to compile cory-fast-dl binary for E2E QA: %v\n%s\n", buildErr, string(out))
		os.Exit(1)
	}

	code := m.Run()
	_ = os.RemoveAll(tmpBinDir)
	os.Exit(code)
}

type subprocResult struct {
	ExitCode int
	Stdout   string
	Stderr   string
}

func buildClusterEnv(cluster *simnet.SimCluster, cfgPath, clipPath string, extraEnv ...string) []string {
	base := make([]string, 0, len(os.Environ())+16)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "CORY_") || strings.HasPrefix(kv, "NO_COLOR=") {
			continue
		}
		base = append(base, kv)
	}
	base = append(base, "NO_COLOR=1")
	if cfgPath != "" {
		base = append(base, config.EnvConfigPath+"="+cfgPath)
	}
	if clipPath != "" {
		base = append(base, clipboard.EnvClipboardFile+"="+clipPath)
	}
	if cluster != nil && cluster.Origin != nil {
		base = append(base,
			"CORY_GITHUB_API_URL="+cluster.Origin.GitHubAPIBaseURL(),
			"CORY_GITHUB_WEB_URL="+cluster.Origin.GitHubWebBaseURL(),
			"CORY_GITHUB_RAW_URL="+cluster.Origin.GitHubRawBaseURL(),
			"CORY_HUGGINGFACE_URL="+cluster.Origin.HuggingFaceBaseURL(),
			"CORY_APKPURE_BASE_URL="+cluster.Origin.APKPureBaseURL(),
			"CORY_FDROID_API_URL="+cluster.Origin.FDroidAPIBaseURL(),
			"CORY_FDROID_REPO_URL="+cluster.Origin.FDroidRepoURL(),
		)
	}
	if cluster != nil && cluster.WARPProxy != nil {
		base = append(base, config.EnvWARPAddr+"="+cluster.WARPProxy.Addr())
	}
	base = append(base, extraEnv...)
	return base
}

func runCorySubprocess(
	t *testing.T,
	timeout time.Duration,
	env []string,
	stdin io.Reader,
	args ...string,
) subprocResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, testBinaryPath, args...)
	cmd.Env = env
	if stdin != nil {
		cmd.Stdin = stdin
	}
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		t.Fatalf("subprocess %v timed out after %s\nstdout:\n%s\nstderr:\n%s",
			args, timeout, stdoutBuf.String(), stderrBuf.String())
	}

	exitCode := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			t.Fatalf("subprocess %v failed to execute: %v", args, err)
		}
	}

	return subprocResult{
		ExitCode: exitCode,
		Stdout:   stdoutBuf.String(),
		Stderr:   stderrBuf.String(),
	}
}

func writeTestConfig(t *testing.T, cfg *config.Config) string {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := config.SaveTo(cfgPath, cfg); err != nil {
		t.Fatalf("SaveTo(%s): %v", cfgPath, err)
	}
	return cfgPath
}

func assertNoSecretLeak(t *testing.T, contextLabel string, secret string, blobs ...string) {
	t.Helper()
	if secret == "" {
		return
	}
	for i, b := range blobs {
		if strings.Contains(b, secret) {
			t.Fatalf("SECURITY LEAK in %s (blob #%d): raw secret %q appeared in output:\n%s",
				contextLabel, i, secret, b)
		}
	}
}

func interruptProcess(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		return cmd.Process.Kill()
	}
	return nil
}

// =============================================================================
// E2E-1: 直链解析与一键复制 (resolve --copy) + 全链路密码脱敏
// =============================================================================

func TestE2E1_ResolveMatrixClipboardCopyAndPasswordRedaction(t *testing.T) {
	t.Parallel()

	const socksSecret = "SocksTopSecret_E2E1!"
	const httpSecret = "HttpTopSecret_E2E1!"

	cluster, err := simnet.NewCluster(simnet.ClusterOptions{
		PayloadSize:            512 * 1024,
		SlowProxyUsername:      "corysocks",
		SlowProxyPassword:      socksSecret,
		SlowProxyLatency:       10 * time.Millisecond,
		SlowProxyRateBytesPerS: 2 * 1024 * 1024,
		HTTPProxyUsername:      "coryhttp",
		HTTPProxyPassword:      httpSecret,
		HTTPProxyLatency:       5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewCluster: %v", err)
	}
	defer func() { _ = cluster.Close() }()

	cfg := config.DefaultConfig()
	cfg.UseWARP = true
	cfg.WARPAddr = cluster.WARPProxy.Addr()
	cfg.WARPCandidateAddrs = []string{cluster.WARPProxy.Addr()}
	cfg.Mirrors = []types.MirrorRule{cluster.GoodMirrorRule()}
	cfgPath := writeTestConfig(t, cfg)

	clipDir := t.TempDir()

	// 1. Verify all 4 upstream target families resolve official metadata & trusted SHA-256 anchors.
	targets := []struct {
		name       string
		input      string
		extraFlags []string
		wantSource types.SourceKind
		wantFile   string
	}{
		{
			name:       "GitHub_Release_Shorthand",
			input:      "gh://reidentify/cory-fast-dl@v1.0.0",
			extraFlags: []string{"--os", "linux", "--arch", "amd64"},
			wantSource: types.SourceGitHubRelease,
			wantFile:   "cory-fast-dl-v1.0.0-linux-amd64.tar.gz",
		},
		{
			name:       "GitHub_Raw_Blob_Rewrite",
			input:      cluster.Origin.GitHubWebBaseURL() + "/reidentify/cory-fast-dl/blob/main/cory-demo-app.apk",
			wantSource: types.SourceGitHubRaw,
			wantFile:   "cory-demo-app.apk",
		},
		{
			name:       "HuggingFace_LFS_Shorthand",
			input:      "hf://BAAI/bge-m3@main/model.safetensors",
			wantSource: types.SourceHuggingFace,
			wantFile:   "model.safetensors",
		},
		{
			name:       "Generic_Direct_Binary",
			input:      cluster.Origin.AssetURL("cory-installer-v1.0.0.apk"),
			wantSource: types.SourceGenericHTTPS,
			wantFile:   "cory-installer-v1.0.0.apk",
		},
	}

	for _, tc := range targets {
		t.Run(tc.name, func(t *testing.T) {
			clipFile := filepath.Join(clipDir, tc.name+".clip")
			env := buildClusterEnv(cluster, cfgPath, clipFile)

			args := []string{
				"resolve", tc.input,
				"--proxy", cluster.SlowSOCKS5Proxy.ProxyURL(),
				"--warp",
				"--json",
			}
			args = append(args, tc.extraFlags...)

			res := runCorySubprocess(t, 15*time.Second, env, nil, args...)
			if res.ExitCode != types.ExitOK {
				t.Fatalf("resolve %s failed (exit=%d):\nstdout=%s\nstderr=%s",
					tc.input, res.ExitCode, res.Stdout, res.Stderr)
			}
			assertNoSecretLeak(t, tc.name+" --json", socksSecret, res.Stdout, res.Stderr)

			var parsed types.ResolveResult
			if err := json.Unmarshal([]byte(res.Stdout), &parsed); err != nil {
				t.Fatalf("unmarshal ResolveResult JSON: %v\nraw:\n%s", err, res.Stdout)
			}
			if parsed.Source != tc.wantSource {
				t.Fatalf("Source = %q, want %q", parsed.Source, tc.wantSource)
			}
			if parsed.FileName != tc.wantFile {
				t.Fatalf("FileName = %q, want %q", parsed.FileName, tc.wantFile)
			}
			if parsed.FileSize != cluster.Origin.PayloadSize() || !parsed.AcceptRanges {
				t.Fatalf("unexpected FileSize=%d AcceptRanges=%v", parsed.FileSize, parsed.AcceptRanges)
			}
			if parsed.Checksum == nil || !parsed.Checksum.IsTrusted() || parsed.Checksum.NormalizedHex() != cluster.Origin.SHA256() {
				t.Fatalf("expected trusted SHA-256 %s, got %+v", cluster.Origin.SHA256(), parsed.Checksum)
			}
			if !strings.Contains(res.Stdout, "corysocks:***@") {
				t.Fatalf("expected masked proxy userinfo 'corysocks:***@' in JSON output:\n%s", res.Stdout)
			}
		})
	}

	// 2. Verify all 6 --copy modes write exact expected payloads to CORY_CLIPBOARD_FILE
	// and strictly mask credentials in both human table output and JSON mode.
	directURL := cluster.Origin.AssetURL("cory-installer-v1.0.0.apk")
	expectedMirrorURL, ok := cluster.GoodMirrorRule().RewriteURL(directURL)
	if !ok {
		t.Fatal("GoodMirrorRule failed to rewrite directURL")
	}

	copyCases := []struct {
		mode       string
		checkExact string
		checkSub   []string
	}{
		{
			mode:       "origin",
			checkExact: directURL,
		},
		{
			mode:       "mirror",
			checkExact: expectedMirrorURL,
		},
		{
			mode:       "proxy",
			checkExact: directURL,
		},
		{
			mode:       "warp",
			checkExact: directURL,
		},
		{
			mode:     "aria2",
			checkSub: []string{"aria2c ", `"cory-installer-v1.0.0.apk"`, `"` + directURL + `"`},
		},
		{
			mode:     "curl",
			checkSub: []string{"curl -fL", `"cory-installer-v1.0.0.apk"`, `"` + directURL + `"`},
		},
	}

	for _, cc := range copyCases {
		t.Run("Copy_"+cc.mode, func(t *testing.T) {
			clipFile := filepath.Join(clipDir, "copy-"+cc.mode+".txt")
			env := buildClusterEnv(cluster, cfgPath, clipFile)

			res := runCorySubprocess(t, 15*time.Second, env, nil,
				"resolve", directURL,
				"--proxy", cluster.HTTPProxy.ProxyURL(),
				"--warp",
				"--copy", cc.mode,
			)
			if res.ExitCode != types.ExitOK {
				t.Fatalf("resolve --copy %s failed (exit=%d): stderr=%s", cc.mode, res.ExitCode, res.Stderr)
			}

			rawClip, err := os.ReadFile(clipFile)
			if err != nil {
				t.Fatalf("read CORY_CLIPBOARD_FILE (%s): %v", clipFile, err)
			}
			clipText := string(rawClip)

			assertNoSecretLeak(t, "copy "+cc.mode, httpSecret, res.Stdout, res.Stderr, clipText)
			if !strings.Contains(res.Stdout, "coryhttp:***@") {
				t.Fatalf("expected redacted proxy 'coryhttp:***@' in human output:\n%s", res.Stdout)
			}
			if !strings.Contains(res.Stdout, "[COPIED]") {
				t.Fatalf("expected [COPIED] confirmation in stdout:\n%s", res.Stdout)
			}

			if cc.checkExact != "" && clipText != cc.checkExact {
				t.Fatalf("clipboard exact mismatch for --copy %s:\ngot : %q\nwant: %q", cc.mode, clipText, cc.checkExact)
			}
			for _, sub := range cc.checkSub {
				if !strings.Contains(clipText, sub) {
					t.Fatalf("clipboard for --copy %s missing %q:\ngot: %q", cc.mode, sub, clipText)
				}
			}
		})
	}
}

// =============================================================================
// E2E-2: APKPure Cloudflare Turnstile 零绕过合规回退
// =============================================================================

func TestE2E2_APKPureTurnstileZeroBypassComplianceAndFallback(t *testing.T) {
	t.Parallel()

	// Case A: Open-source package on APKPure hits Turnstile 403 -> exact 1 hit (zero bypass retry)
	// -> automatically falls back to F-Droid official signed repository + SHA-256 (exit 0).
	t.Run("OpenSource_FDroid_GracefulFallback", func(t *testing.T) {
		cluster, err := simnet.NewCluster(simnet.ClusterOptions{PayloadSize: 256 * 1024})
		if err != nil {
			t.Fatalf("NewCluster: %v", err)
		}
		defer func() { _ = cluster.Close() }()

		cfg := config.DefaultConfig()
		cfg.UseWARP = false
		cfgPath := writeTestConfig(t, cfg)
		env := buildClusterEnv(cluster, cfgPath, "")

		res := runCorySubprocess(t, 15*time.Second, env, nil,
			"resolve", "apkpure://org.fdroid.fdroid", "--json",
		)
		if res.ExitCode != types.ExitOK {
			t.Fatalf("expected exit 0 on F-Droid fallback, got %d:\nstdout=%s\nstderr=%s",
				res.ExitCode, res.Stdout, res.Stderr)
		}
		if hits := cluster.Origin.APKPureHits(); hits != 1 {
			t.Fatalf("COMPLIANCE VIOLATION: expected cluster.Origin.APKPureHits() == 1 (zero bypass retries), got %d", hits)
		}

		var resolved types.ResolveResult
		if err := json.Unmarshal([]byte(res.Stdout), &resolved); err != nil {
			t.Fatalf("unmarshal fallback ResolveResult: %v\n%s", err, res.Stdout)
		}
		if resolved.Source != types.SourceFDroid {
			t.Fatalf("expected fallback Source=%q, got %q", types.SourceFDroid, resolved.Source)
		}
		if resolved.Challenge == nil ||
			resolved.Challenge.ChallengeType != types.ChallengeCloudflareTurnstile ||
			resolved.Challenge.FallbackSource != "F-Droid" {
			t.Fatalf("expected Turnstile BotChallengeWarning with F-Droid fallback, got %+v", resolved.Challenge)
		}
		if resolved.Checksum == nil || !resolved.Checksum.IsTrusted() || resolved.Checksum.NormalizedHex() != cluster.Origin.SHA256() {
			t.Fatalf("expected official F-Droid SHA-256 %s, got %+v", cluster.Origin.SHA256(), resolved.Checksum)
		}
	})

	// Case B: Proprietary package not on F-Droid hits Turnstile 403 -> exact 1 hit -> exits with
	// code 2 (ExitHumanChallenge) and emits manual browser verification guidance.
	t.Run("Proprietary_NoFallback_ExitHumanChallenge", func(t *testing.T) {
		cluster, err := simnet.NewCluster(simnet.ClusterOptions{PayloadSize: 256 * 1024})
		if err != nil {
			t.Fatalf("NewCluster: %v", err)
		}
		defer func() { _ = cluster.Close() }()

		cfg := config.DefaultConfig()
		cfg.UseWARP = false
		cfgPath := writeTestConfig(t, cfg)
		env := buildClusterEnv(cluster, cfgPath, "")

		res := runCorySubprocess(t, 15*time.Second, env, nil,
			"resolve", "apkpure://com.closed.proprietary",
		)
		if res.ExitCode != types.ExitHumanChallenge {
			t.Fatalf("expected exit code %d (ExitHumanChallenge), got %d:\nstdout=%s\nstderr=%s",
				types.ExitHumanChallenge, res.ExitCode, res.Stdout, res.Stderr)
		}
		if hits := cluster.Origin.APKPureHits(); hits != 1 {
			t.Fatalf("COMPLIANCE VIOLATION: expected cluster.Origin.APKPureHits() == 1, got %d", hits)
		}
		for _, expectedPhrase := range []string{"[CHALLENGE]", "human verification", "cory-dl verify"} {
			if !strings.Contains(strings.ToLower(res.Stderr), strings.ToLower(expectedPhrase)) {
				t.Fatalf("expected compliance guidance %q in stderr:\n%s", expectedPhrase, res.Stderr)
			}
		}
	})
}

// =============================================================================
// E2E-3: 分片下载中途强杀与字节级断点续传 (download 中断 -> 续传)
// =============================================================================

func TestE2E3_SegmentedDownloadInterruptAndByteExactResume(t *testing.T) {
	t.Parallel()

	const payloadSize = 2 * 1024 * 1024 // Exact 2 MiB multi-chunk payload
	cluster, err := simnet.NewCluster(simnet.ClusterOptions{
		PayloadSize:            payloadSize,
		SlowProxyUsername:      "resumer",
		SlowProxyPassword:      "ResumeSecret_E2E3!",
		SlowProxyLatency:       15 * time.Millisecond,
		SlowProxyRateBytesPerS: 128 * 1024, // 128 KiB/s per worker * 4 workers = ~512 KiB/s (~4s total)
	})
	if err != nil {
		t.Fatalf("NewCluster: %v", err)
	}
	defer func() { _ = cluster.Close() }()

	cfg := config.DefaultConfig()
	cfg.UseWARP = true
	cfg.WARPAddr = cluster.WARPProxy.Addr()
	cfg.WARPCandidateAddrs = []string{cluster.WARPProxy.Addr()}
	cfgPath := writeTestConfig(t, cfg)
	env := buildClusterEnv(cluster, cfgPath, "")

	workDir := t.TempDir()
	targetFile := filepath.Join(workDir, "cory-2mib-resumable.apk")
	partFile := targetFile + ".part"
	metaFile := targetFile + ".part.meta.json"
	assetURL := cluster.Origin.AssetURL("cory-2mib-resumable.apk")

	// Phase 1: Start throttled multi-chunk download and interrupt mid-flight once .part & .part.meta.json
	// exist and >= 320 KiB has been relayed into staging.
	ctx1, cancel1 := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel1()

	cmd1 := exec.CommandContext(ctx1, testBinaryPath,
		"download", assetURL,
		"-o", targetFile,
		"-c", "4",
		"--chunk-size", "512KB",
		"--proxy", cluster.SlowSOCKS5Proxy.ProxyURL(),
	)
	cmd1.Env = env
	var out1, err1 bytes.Buffer
	cmd1.Stdout = &out1
	cmd1.Stderr = &err1

	if err := cmd1.Start(); err != nil {
		t.Fatalf("start first download subprocess: %v", err)
	}

	minRelayThreshold := int64(320 * 1024)
	if runtime.GOOS == "windows" {
		// On Windows, Process.Signal(os.Interrupt) falls back to hard Process.Kill(),
		// so wait until >= 1150 KiB is relayed across 4 chunks (guaranteeing >= 256 KiB checkpoint flush).
		minRelayThreshold = 1150 * 1024
	}
	pollDeadline := time.Now().Add(12 * time.Second)
	readyToInterrupt := false
	for time.Now().Before(pollDeadline) {
		relayed := cluster.SlowSOCKS5Proxy.BytesRelayed()
		_, partErr := os.Stat(partFile)
		_, metaErr := os.Stat(metaFile)
		if partErr == nil && metaErr == nil && relayed >= minRelayThreshold {
			readyToInterrupt = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !readyToInterrupt {
		_ = cmd1.Process.Kill()
		_ = cmd1.Wait()
		t.Fatalf("timed out waiting for partial staging progress (relayed=%d)\nstdout=%s\nstderr=%s",
			cluster.SlowSOCKS5Proxy.BytesRelayed(), out1.String(), err1.String())
	}

	if err := interruptProcess(cmd1); err != nil {
		t.Fatalf("interrupt first download subprocess: %v", err)
	}
	waitErr := cmd1.Wait()
	if waitErr == nil {
		t.Fatalf("expected interrupted download subprocess to exit non-zero, but it exited 0!")
	}

	// Assert final target file MUST NOT exist, while .part and .part.meta.json MUST exist with partial progress.
	if _, err := os.Stat(targetFile); !os.IsNotExist(err) {
		t.Fatalf("SECURITY/ATOMICITY VIOLATION: unverified partial targetFile exists after interrupt: err=%v", err)
	}
	partInfo, err := os.Stat(partFile)
	if err != nil || partInfo.Size() != payloadSize {
		t.Fatalf("expected preallocated %d-byte .part file, got info=%+v err=%v", payloadSize, partInfo, err)
	}
	rawMeta, err := os.ReadFile(metaFile)
	if err != nil {
		t.Fatalf("expected .part.meta.json to exist after interrupt: %v", err)
	}
	var savedMeta types.PartMetadata
	if err := json.Unmarshal(rawMeta, &savedMeta); err != nil {
		t.Fatalf("unmarshal .part.meta.json: %v", err)
	}
	var partialDownloaded int64
	for _, ch := range savedMeta.Chunks {
		partialDownloaded += ch.Downloaded
	}
	if partialDownloaded <= 0 || partialDownloaded >= payloadSize {
		t.Fatalf("expected partial progress in (0, %d), got %d bytes across %d chunks",
			payloadSize, partialDownloaded, len(savedMeta.Chunks))
	}

	// Phase 2: Resume download to the exact same path over high-speed WARP SOCKS5 with --json!
	res2 := runCorySubprocess(t, 20*time.Second, env, nil,
		"download", assetURL,
		"-o", targetFile,
		"-c", "4",
		"--chunk-size", "512KB",
		"--warp",
		"--json",
	)
	if res2.ExitCode != types.ExitOK {
		t.Fatalf("resumed download failed (exit=%d):\nstdout=%s\nstderr=%s",
			res2.ExitCode, res2.Stdout, res2.Stderr)
	}

	var dlRes types.DownloadResult
	if err := json.Unmarshal([]byte(res2.Stdout), &dlRes); err != nil {
		t.Fatalf("unmarshal resumed DownloadResult JSON: %v\n%s", err, res2.Stdout)
	}
	if !dlRes.Resumed {
		t.Fatalf("expected DownloadResult.Resumed == true, got false: %+v", dlRes)
	}
	if !dlRes.Verify.Passed || dlRes.Verify.ActualSHA256 != cluster.Origin.SHA256() {
		t.Fatalf("expected SHA-256 green pass (%s), got %+v", cluster.Origin.SHA256(), dlRes.Verify)
	}

	// Verify byte-for-byte identity with canonical 2 MiB payload & cleanup of .part and .part.meta.json.
	finalBytes, err := os.ReadFile(targetFile)
	if err != nil {
		t.Fatalf("read final resumed file: %v", err)
	}
	if !bytes.Equal(finalBytes, cluster.Origin.Payload()) {
		t.Fatal("resumed file bytes differ from canonical 2 MiB origin payload")
	}
	if _, err := os.Stat(partFile); !os.IsNotExist(err) {
		t.Fatalf("expected .part file to be cleaned up after commit, stat err=%v", err)
	}
	if _, err := os.Stat(metaFile); !os.IsNotExist(err) {
		t.Fatalf("expected .part.meta.json to be cleaned up after commit, stat err=%v", err)
	}
}

// =============================================================================
// E2E-4: 投毒镜像红灯拦截与 .cory-quarantine 隔离取证 + 无校验源默认阻断
// =============================================================================

func TestE2E4_PoisonedMirrorQuarantineForensicsAndUnverifiedGate(t *testing.T) {
	t.Parallel()

	const proxySecret = "ForensicsProxySecret_E2E4!"
	cluster, err := simnet.NewCluster(simnet.ClusterOptions{
		PayloadSize:       1024 * 1024, // 1 MiB multi-chunk payload
		SlowProxyUsername: "secops",
		SlowProxyPassword: proxySecret,
	})
	if err != nil {
		t.Fatalf("NewCluster: %v", err)
	}
	defer func() { _ = cluster.Close() }()

	// Sanity-check that PoisonedMirror serves forged .sha256 & SHA256SUMS matching its tampered payload.
	forgedResp, err := http.Get(cluster.PoisonedMirror.BaseURL() + "/files/cory-installer-v1.0.0.apk.sha256")
	if err != nil {
		t.Fatalf("probe PoisonedMirror forged .sha256: %v", err)
	}
	forgedBody, _ := io.ReadAll(forgedResp.Body)
	_ = forgedResp.Body.Close()
	if !strings.Contains(string(forgedBody), cluster.PoisonedMirror.PoisonedSHA256()) {
		t.Fatalf("expected PoisonedMirror to serve forged .sha256 %s, got %q",
			cluster.PoisonedMirror.PoisonedSHA256(), string(forgedBody))
	}

	cfg := config.DefaultConfig()
	cfg.ProxyURL = cluster.SlowSOCKS5Proxy.ProxyURL()
	cfg.UseWARP = false
	cfg.Quarantine = types.QuarantineIsolate
	cfg.Mirrors = []types.MirrorRule{cluster.PoisonedMirrorRule()}
	cfgPath := writeTestConfig(t, cfg)
	env := buildClusterEnv(cluster, cfgPath, "")

	// 1. Force download through PoisonedMirror (--mirror) for an official Origin URL.
	outDir := t.TempDir()
	poisonTarget := filepath.Join(outDir, "cory-installer-v1.0.0.apk")
	originURL := cluster.Origin.AssetURL("cory-installer-v1.0.0.apk")

	res := runCorySubprocess(t, 15*time.Second, env, nil,
		"download", originURL,
		"-o", poisonTarget,
		"-c", "4",
		"--chunk-size", "256KB",
		"--mirror",
		"--json",
	)
	if res.ExitCode != types.ExitHashMismatch {
		t.Fatalf("expected exit code %d (ExitHashMismatch), got %d:\nstdout=%s\nstderr=%s",
			types.ExitHashMismatch, res.ExitCode, res.Stdout, res.Stderr)
	}
	if cluster.PoisonedMirror.Requests() == 0 {
		t.Fatal("expected PoisonedMirror to receive download requests")
	}
	assertNoSecretLeak(t, "poisoned download output", proxySecret, res.Stdout, res.Stderr)

	// Target file MUST NEVER exist!
	if _, err := os.Stat(poisonTarget); !os.IsNotExist(err) {
		t.Fatalf("CRITICAL SECURITY FAILURE: poisoned payload materialized at target path %s!", poisonTarget)
	}
	if _, err := os.Stat(poisonTarget + ".part"); !os.IsNotExist(err) {
		t.Fatalf("expected staging .part to be moved into quarantine, stat err=%v", err)
	}

	// Inspect .cory-quarantine/*.bad (mode 0400) and redacted *.forensics.json.
	qDir := filepath.Join(outDir, types.QuarantineDirName)
	badMatches, err := filepath.Glob(filepath.Join(qDir, "*.bad"))
	if err != nil || len(badMatches) != 1 {
		t.Fatalf("expected exactly 1 *.bad file in %s, got %v (err=%v)", qDir, badMatches, err)
	}
	badInfo, err := os.Stat(badMatches[0])
	if err != nil {
		t.Fatalf("stat quarantined .bad file: %v", err)
	}
	if badInfo.Size() != cluster.Origin.PayloadSize() {
		t.Fatalf("quarantined .bad size = %d, want %d", badInfo.Size(), cluster.Origin.PayloadSize())
	}
	if runtime.GOOS != "windows" && badInfo.Mode().Perm() != 0o400 {
		t.Fatalf("expected quarantined .bad permissions 0400, got %04o", badInfo.Mode().Perm())
	}

	forensicsMatches, err := filepath.Glob(filepath.Join(qDir, "*.forensics.json"))
	if err != nil || len(forensicsMatches) != 1 {
		t.Fatalf("expected exactly 1 *.forensics.json in %s, got %v (err=%v)", qDir, forensicsMatches, err)
	}
	rawForensics, err := os.ReadFile(forensicsMatches[0])
	if err != nil {
		t.Fatalf("read forensics report: %v", err)
	}
	assertNoSecretLeak(t, "forensics.json", proxySecret, string(rawForensics))

	var fReport types.QuarantineForensics
	if err := json.Unmarshal(rawForensics, &fReport); err != nil {
		t.Fatalf("unmarshal QuarantineForensics: %v\n%s", err, string(rawForensics))
	}
	if fReport.ExpectedHex != cluster.Origin.SHA256() {
		t.Fatalf("forensics ExpectedHex = %q, want official origin SHA-256 %q", fReport.ExpectedHex, cluster.Origin.SHA256())
	}
	if fReport.ActualHex != cluster.PoisonedMirror.PoisonedSHA256() {
		t.Fatalf("forensics ActualHex = %q, want tampered SHA-256 %q", fReport.ActualHex, cluster.PoisonedMirror.PoisonedSHA256())
	}

	// 2. Unverified target without official checksum & without --checksum -> blocked with exit code 4!
	unverifiedURL := cluster.Origin.UnverifiedAssetURL("unsigned-tool.zip")
	unverifiedTarget := filepath.Join(outDir, "unsigned-tool.zip")

	blockedRes := runCorySubprocess(t, 15*time.Second, env, nil,
		"download", unverifiedURL,
		"-o", unverifiedTarget,
		"--direct",
	)
	if blockedRes.ExitCode != types.ExitUnverifiedBlocked {
		t.Fatalf("expected exit code %d (ExitUnverifiedBlocked), got %d:\nstdout=%s\nstderr=%s",
			types.ExitUnverifiedBlocked, blockedRes.ExitCode, blockedRes.Stdout, blockedRes.Stderr)
	}
	if _, err := os.Stat(unverifiedTarget); !os.IsNotExist(err) {
		t.Fatalf("unverified file must NOT be written when blocked by policy")
	}

	// Passing --allow-unverified explicitly permits saving and records UnverifiedAllowed=true.
	allowedRes := runCorySubprocess(t, 15*time.Second, env, nil,
		"download", unverifiedURL,
		"-o", unverifiedTarget,
		"--direct",
		"--allow-unverified",
		"--json",
	)
	if allowedRes.ExitCode != types.ExitOK {
		t.Fatalf("expected exit 0 with --allow-unverified, got %d: stderr=%s", allowedRes.ExitCode, allowedRes.Stderr)
	}
	var allowedDL types.DownloadResult
	if err := json.Unmarshal([]byte(allowedRes.Stdout), &allowedDL); err != nil {
		t.Fatalf("unmarshal --allow-unverified JSON: %v", err)
	}
	if !allowedDL.Verify.UnverifiedAllowed {
		t.Fatalf("expected Verify.UnverifiedAllowed == true, got %+v", allowedDL.Verify)
	}
	savedBytes, err := os.ReadFile(unverifiedTarget)
	if err != nil || !bytes.Equal(savedBytes, cluster.Origin.Payload()) {
		t.Fatalf("--allow-unverified saved payload mismatch: err=%v", err)
	}
}

// =============================================================================
// E2E-5: 本地模拟国内代理 vs Cloudflare WARP SOCKS5 多线测速 (bench)
// =============================================================================

func TestE2E5_MultiRouteBenchProxiesVsWARPAndRedaction(t *testing.T) {
	t.Parallel()

	const httpPass = "DomesticHttpPass_E2E5!"
	const socksPass = "SlowSocksPass_E2E5!"

	cluster, err := simnet.NewCluster(simnet.ClusterOptions{
		PayloadSize:            1024 * 1024,
		HTTPProxyUsername:      "cnhttp",
		HTTPProxyPassword:      httpPass,
		HTTPProxyLatency:       12 * time.Millisecond,
		SlowProxyUsername:      "cnsocks",
		SlowProxyPassword:      socksPass,
		SlowProxyLatency:       60 * time.Millisecond,
		SlowProxyRateBytesPerS: 200 * 1024, // 200 KiB/s high-latency throttled proxy
	})
	if err != nil {
		t.Fatalf("NewCluster: %v", err)
	}
	defer func() { _ = cluster.Close() }()

	cfg := config.DefaultConfig()
	cfg.Mirrors = nil
	cfgPath := writeTestConfig(t, cfg)
	env := buildClusterEnv(cluster, cfgPath, "")

	targetURL := cluster.Origin.AssetURL("bench-target.bin")
	res := runCorySubprocess(t, 25*time.Second, env, nil,
		"bench", targetURL,
		"--proxy", cluster.HTTPProxy.ProxyURL(),
		"--proxy", cluster.SlowSOCKS5Proxy.ProxyURL(),
		"--warp",
		"--warp-addr", cluster.WARPProxy.Addr(),
		"--probe-bytes", "256KB",
		"--samples", "3",
		"--json",
	)
	if res.ExitCode != types.ExitOK {
		t.Fatalf("bench failed (exit=%d):\nstdout=%s\nstderr=%s", res.ExitCode, res.Stdout, res.Stderr)
	}
	assertNoSecretLeak(t, "bench --json", httpPass, res.Stdout, res.Stderr)
	assertNoSecretLeak(t, "bench --json", socksPass, res.Stdout, res.Stderr)
	if !strings.Contains(res.Stdout, "cnhttp:***@") || !strings.Contains(res.Stdout, "cnsocks:***@") {
		t.Fatalf("expected redacted proxy credentials in bench JSON:\n%s", res.Stdout)
	}

	var report types.BenchReport
	if err := json.Unmarshal([]byte(res.Stdout), &report); err != nil {
		t.Fatalf("unmarshal BenchReport: %v\n%s", err, res.Stdout)
	}
	if report.BestRoute == nil {
		t.Fatal("expected non-nil BestRoute in BenchReport")
	}
	if len(report.Results) < 4 {
		t.Fatalf("expected >= 4 routes (direct, http_proxy, slow_auth_socks5, warp), got %d", len(report.Results))
	}

	var warpRes, slowRes *types.BenchResult
	for i := range report.Results {
		r := &report.Results[i]
		if !r.Reachable {
			t.Fatalf("expected route %s (%s) to be reachable, got error: %s", r.Route.ID, r.Route.Name, r.Error)
		}
		if r.Route.Kind == types.RouteWARP {
			warpRes = r
		}
		if strings.Contains(r.Route.ProxyURL, "cnsocks:") {
			slowRes = r
		}
	}
	if warpRes == nil || slowRes == nil {
		t.Fatalf("missing warp (%v) or slow_auth_socks5 (%v) in results: %+v", warpRes, slowRes, report.Results)
	}
	if warpRes.Score <= slowRes.Score+10.0 {
		t.Fatalf("expected high-speed WARP score (%.2f) to be significantly higher than throttled SOCKS5 score (%.2f)",
			warpRes.Score, slowRes.Score)
	}
	if warpRes.LatencyMedianMs >= slowRes.LatencyMedianMs {
		t.Fatalf("expected WARP latency (%.2fms) < slow SOCKS5 latency (%.2fms)",
			warpRes.LatencyMedianMs, slowRes.LatencyMedianMs)
	}
}

// =============================================================================
// E2E-6: CLI / TUI / GUI 三界面端到端对抗检查
// =============================================================================

func pickFreeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick free loopback port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestE2E6_CLISelftest_TUINonTTYSafety_And_GUISubprocessAdversarial(t *testing.T) {
	t.Parallel()

	// -------------------------------------------------------------------------
	// Part A: CLI built-in selftest --json subprocess verification
	// -------------------------------------------------------------------------
	t.Run("CLI_Selftest_Subprocess", func(t *testing.T) {
		cfgPath := writeTestConfig(t, config.DefaultConfig())
		env := buildClusterEnv(nil, cfgPath, "")
		res := runCorySubprocess(t, 30*time.Second, env, nil, "selftest", "--json")
		if res.ExitCode != types.ExitOK {
			t.Fatalf("selftest --json failed (exit=%d):\nstdout=%s\nstderr=%s",
				res.ExitCode, res.Stdout, res.Stderr)
		}
		var rep selftestReport
		if err := json.Unmarshal([]byte(res.Stdout), &rep); err != nil {
			t.Fatalf("unmarshal selftestReport: %v\n%s", err, res.Stdout)
		}
		if !rep.Passed || rep.Succeeded != rep.Total || rep.Total < 5 {
			t.Fatalf("unexpected selftest report: %+v", rep)
		}
	})

	// -------------------------------------------------------------------------
	// Part B: TUI non-TTY / piped stdin safety (zero panic, zero /dev/tty deadlock)
	// -------------------------------------------------------------------------
	t.Run("TUI_NonTTY_NoPanicOrDeadlock", func(t *testing.T) {
		cfgPath := writeTestConfig(t, config.DefaultConfig())
		env := buildClusterEnv(nil, cfgPath, "")

		// Pass empty reader (pipe) as stdin; must exit cleanly within < 5s without hanging on /dev/tty.
		res := runCorySubprocess(t, 5*time.Second, env, strings.NewReader(""), "tui")
		if strings.Contains(res.Stderr, "panic:") || strings.Contains(res.Stdout, "panic:") {
			t.Fatalf("TUI panicked under non-TTY stdin!\nstdout=%s\nstderr=%s", res.Stdout, res.Stderr)
		}
		if res.ExitCode != types.ExitGeneralErr {
			t.Fatalf("expected clean ExitGeneralErr (1) on non-TTY TUI invocation, got %d (stderr=%s)",
				res.ExitCode, res.Stderr)
		}
		if !strings.Contains(strings.ToLower(res.Stderr), "tty") && !strings.Contains(strings.ToLower(res.Stderr), "terminal") {
			t.Fatalf("expected clear non-TTY diagnostic message on stderr, got: %q", res.Stderr)
		}
	})

	// -------------------------------------------------------------------------
	// Part C: Real GUI Subprocess (--headless --token) End-to-End Adversarial QA
	// -------------------------------------------------------------------------
	t.Run("GUI_Subprocess_Auth_CSRF_REST_Gateway_SSE_Quarantine_ZeroCDN", func(t *testing.T) {
		const guiToken = "cory-e2e6-super-secret-gui-token"
		const cfgProxyPass = "GuiProxySecret_E2E6!"

		cluster, err := simnet.NewCluster(simnet.ClusterOptions{
			PayloadSize:       512 * 1024, // 512 KiB fast payload
			SlowProxyUsername: "guiuser",
			SlowProxyPassword: cfgProxyPass,
		})
		if err != nil {
			t.Fatalf("NewCluster: %v", err)
		}
		defer func() { _ = cluster.Close() }()

		dlDir := t.TempDir()
		cfg := config.DefaultConfig()
		cfg.ProxyURL = cluster.SlowSOCKS5Proxy.ProxyURL()
		cfg.UseWARP = true
		cfg.WARPAddr = cluster.WARPProxy.Addr()
		cfg.WARPCandidateAddrs = []string{cluster.WARPProxy.Addr()}
		cfg.DownloadDir = dlDir
		cfg.BenchProbeBytes = 64 * 1024
		cfg.BenchLatencySamples = 2
		cfg.Mirrors = []types.MirrorRule{cluster.GoodMirrorRule()}
		cfgPath := writeTestConfig(t, cfg)
		env := buildClusterEnv(cluster, cfgPath, "")

		listenAddr := pickFreeLoopbackAddr(t)
		baseURL := "http://" + listenAddr

		guiCtx, guiCancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer guiCancel()

		guiCmd := exec.CommandContext(guiCtx, testBinaryPath,
			"--config", cfgPath,
			"gui",
			"--listen", listenAddr,
			"--headless",
			"--token", guiToken,
		)
		guiCmd.Env = env
		var guiStdout, guiStderr bytes.Buffer
		guiCmd.Stdout = &guiStdout
		guiCmd.Stderr = &guiStderr

		if err := guiCmd.Start(); err != nil {
			t.Fatalf("start gui subprocess: %v", err)
		}
		defer func() {
			_ = interruptProcess(guiCmd)
			_ = guiCmd.Wait()
		}()

		// Wait until the GUI subprocess HTTP listener is accepting connections.
		httpClient := &http.Client{Timeout: 10 * time.Second}
		ready := false
		for i := 0; i < 100; i++ {
			resp, err := httpClient.Get(baseURL + "/")
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					ready = true
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !ready {
			t.Fatalf("GUI subprocess failed to listen on %s\nstdout=%s\nstderr=%s",
				baseURL, guiStdout.String(), guiStderr.String())
		}

		doAuthReq := func(method, path string, body io.Reader, extraHeaders map[string]string) (*http.Response, []byte) {
			t.Helper()
			req, err := http.NewRequest(method, baseURL+path, body)
			if err != nil {
				t.Fatalf("NewRequest %s %s: %v", method, path, err)
			}
			req.Header.Set("Authorization", "Bearer "+guiToken)
			if body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			for k, v := range extraHeaders {
				req.Header.Set(k, v)
			}
			resp, err := httpClient.Do(req)
			if err != nil {
				t.Fatalf("HTTP %s %s failed: %v", method, path, err)
			}
			data, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return resp, data
		}

		// 1. Unauthenticated GET /api/config -> 401 Unauthorized.
		unauthResp, err := httpClient.Get(baseURL + "/api/config")
		if err != nil {
			t.Fatalf("unauthenticated GET /api/config: %v", err)
		}
		_ = unauthResp.Body.Close()
		if unauthResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET /api/config status = %d, want 401", unauthResp.StatusCode)
		}

		// 2. Malicious cross-origin CSRF POST /api/config (even WITH valid token!) -> 403 Forbidden.
		csrfResp, _ := doAuthReq(http.MethodPost, "/api/config", strings.NewReader(`{"concurrency":12}`), map[string]string{
			"Origin": "https://evil.example",
		})
		if csrfResp.StatusCode != http.StatusForbidden {
			t.Fatalf("cross-origin POST /api/config status = %d, want 403", csrfResp.StatusCode)
		}

		// Valid GET /api/config -> 200 OK & proxy password strictly redacted.
		cfgResp, cfgBytes := doAuthReq(http.MethodGet, "/api/config", nil, nil)
		if cfgResp.StatusCode != http.StatusOK {
			t.Fatalf("authenticated GET /api/config status = %d: %s", cfgResp.StatusCode, string(cfgBytes))
		}
		assertNoSecretLeak(t, "GUI GET /api/config", cfgProxyPass, string(cfgBytes))
		if !strings.Contains(string(cfgBytes), "guiuser:***@") {
			t.Fatalf("expected redacted proxy in /api/config, got: %s", string(cfgBytes))
		}

		// 3. Authenticated GET /api/health -> 200 OK, WARP online.
		healthResp, healthBytes := doAuthReq(http.MethodGet, "/api/health", nil, nil)
		if healthResp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/health status = %d: %s", healthResp.StatusCode, string(healthBytes))
		}
		var healthPayload struct {
			Status       string `json:"status"`
			AuthRequired bool   `json:"auth_required"`
			WARP         struct {
				Online bool   `json:"online"`
				Addr   string `json:"addr"`
			} `json:"warp"`
		}
		if err := json.Unmarshal(healthBytes, &healthPayload); err != nil {
			t.Fatalf("unmarshal /api/health: %v", err)
		}
		if healthPayload.Status != "ok" || !healthPayload.AuthRequired || !healthPayload.WARP.Online || healthPayload.WARP.Addr != cluster.WARPProxy.Addr() {
			t.Fatalf("unexpected /api/health payload: %+v", healthPayload)
		}

		// 4. Authenticated POST /api/resolve -> 200 OK with trusted hash & gateway links.
		resolveResp, resolveBytes := doAuthReq(http.MethodPost, "/api/resolve",
			strings.NewReader(`{"input":"gh://reidentify/cory-fast-dl@v1.0.0","os":"linux","arch":"amd64"}`), nil)
		if resolveResp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/resolve status = %d: %s", resolveResp.StatusCode, string(resolveBytes))
		}
		assertNoSecretLeak(t, "GUI POST /api/resolve", cfgProxyPass, string(resolveBytes))
		var guiResolved gui.ResolveResponse
		if err := json.Unmarshal(resolveBytes, &guiResolved); err != nil {
			t.Fatalf("unmarshal gui.ResolveResponse: %v", err)
		}
		if guiResolved.Checksum == nil || guiResolved.Checksum.NormalizedHex() != cluster.Origin.SHA256() || len(guiResolved.GatewayLinks) < 3 {
			t.Fatalf("unexpected /api/resolve response: %+v", guiResolved)
		}

		// 5. Authenticated POST /api/bench -> 200 OK with redacted credentials & ranked routes.
		assetURL := cluster.Origin.AssetURL("gui-suite.apk")
		benchReqJSON := fmt.Sprintf(`{"target_url":%q,"probe_bytes":65536,"latency_samples":2}`, assetURL)
		benchResp, benchBytes := doAuthReq(http.MethodPost, "/api/bench", strings.NewReader(benchReqJSON), nil)
		if benchResp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/bench status = %d: %s", benchResp.StatusCode, string(benchBytes))
		}
		assertNoSecretLeak(t, "GUI POST /api/bench", cfgProxyPass, string(benchBytes))
		var guiBench types.BenchReport
		if err := json.Unmarshal(benchBytes, &guiBench); err != nil || guiBench.BestRoute == nil {
			t.Fatalf("unexpected /api/bench report (err=%v): %s", err, string(benchBytes))
		}

		// 6. Authenticated GET /api/gateway with Range: bytes=0-1023 -> 206 Partial Content (exact 1024 bytes).
		gwPath := "/api/gateway?route=warp&filename=slice.bin&url=" + url.QueryEscape(assetURL)
		gwResp, gwBytes := doAuthReq(http.MethodGet, gwPath, nil, map[string]string{
			"Range": "bytes=0-1023",
		})
		if gwResp.StatusCode != http.StatusPartialContent {
			t.Fatalf("GET /api/gateway Range status = %d, want 206 Partial Content (body=%s)", gwResp.StatusCode, string(gwBytes))
		}
		if len(gwBytes) != 1024 || !bytes.Equal(gwBytes, cluster.Origin.Payload()[:1024]) {
			t.Fatalf("GET /api/gateway 206 payload slice mismatch (len=%d)", len(gwBytes))
		}
		if !strings.HasPrefix(strings.ToLower(gwResp.Header.Get("Content-Disposition")), "attachment;") {
			t.Fatalf("expected attachment Content-Disposition on /api/gateway, got %q", gwResp.Header.Get("Content-Disposition"))
		}

		// 7. Connect SSE /api/events and verify BOTH green 'completed' download job AND red 'quarantined' poisoned mirror job!
		sseCtx, sseCancel := context.WithCancel(guiCtx)
		defer sseCancel()
		sseReq, err := http.NewRequestWithContext(sseCtx, http.MethodGet, baseURL+"/api/events", nil)
		if err != nil {
			t.Fatalf("build SSE request: %v", err)
		}
		sseReq.Header.Set("Authorization", "Bearer "+guiToken)
		sseStreamClient := &http.Client{} // No fixed body timeout for streaming EventSource
		sseResp, err := sseStreamClient.Do(sseReq)
		if err != nil {
			t.Fatalf("connect /api/events: %v", err)
		}
		defer func() { _ = sseResp.Body.Close() }()
		if sseResp.StatusCode != http.StatusOK || !strings.HasPrefix(sseResp.Header.Get("Content-Type"), "text/event-stream") {
			t.Fatalf("unexpected /api/events response: status=%d ct=%q", sseResp.StatusCode, sseResp.Header.Get("Content-Type"))
		}

		sseCh := make(chan gui.JobSnapshot, 128)
		go func() {
			scanner := bufio.NewScanner(sseResp.Body)
			scanner.Buffer(make([]byte, 16*1024), 1024*1024)
			var curEvent string
			for scanner.Scan() {
				line := scanner.Text()
				if strings.HasPrefix(line, "event: ") {
					curEvent = strings.TrimPrefix(line, "event: ")
				} else if strings.HasPrefix(line, "data: ") {
					raw := strings.TrimPrefix(line, "data: ")
					if curEvent == "job_update" || curEvent == "job_done" {
						var snap gui.JobSnapshot
						if json.Unmarshal([]byte(raw), &snap) == nil && snap.ID != "" {
							sseCh <- snap
						}
					}
				}
			}
		}()

		// 7a. Green download job -> SSE 'completed' + verified file committed.
		greenOut := filepath.Join(dlDir, "green-verified.apk")
		greenBody, _ := json.Marshal(map[string]any{
			"input":       assetURL,
			"output_path": greenOut,
			"concurrency": 4,
			"chunk_size":  131072,
			"auto_route":  false,
			"route": types.RouteConfig{
				ID:       "warp",
				Name:     "Cloudflare WARP",
				Kind:     types.RouteWARP,
				ProxyURL: cluster.WARPProxy.ProxyURL(),
			},
		})
		greenStartResp, greenStartBytes := doAuthReq(http.MethodPost, "/api/download", bytes.NewReader(greenBody), nil)
		if greenStartResp.StatusCode != http.StatusAccepted {
			t.Fatalf("POST /api/download (green) status = %d: %s", greenStartResp.StatusCode, string(greenStartBytes))
		}
		var greenInit gui.JobSnapshot
		if err := json.Unmarshal(greenStartBytes, &greenInit); err != nil || greenInit.ID == "" {
			t.Fatalf("unmarshal green JobSnapshot: %v (%s)", err, string(greenStartBytes))
		}

		var greenDone *gui.JobSnapshot
		greenTimer := time.NewTimer(15 * time.Second)
		defer greenTimer.Stop()
		for greenDone == nil {
			select {
			case ev := <-sseCh:
				if ev.ID == greenInit.ID && ev.Status == gui.JobCompleted {
					cp := ev
					greenDone = &cp
				}
			case <-greenTimer.C:
				t.Fatalf("timed out waiting for SSE completed event for job %s", greenInit.ID)
			}
		}
		if greenDone.Badge != gui.BadgeVerifiedPass || greenDone.ExitCode != types.ExitOK {
			t.Fatalf("unexpected green SSE terminal snapshot: %+v", greenDone)
		}
		greenDisk, err := os.ReadFile(greenOut)
		if err != nil || !bytes.Equal(greenDisk, cluster.Origin.Payload()) {
			t.Fatalf("green GUI download file mismatch: err=%v", err)
		}

		// 7b. Poisoned mirror download job -> SSE 'quarantined' red-alert event + target absent + 0400 quarantine!
		badOut := filepath.Join(dlDir, "red-poisoned.apk")
		poisonedURL, ok := cluster.PoisonedMirrorRule().RewriteURL(assetURL)
		if !ok {
			t.Fatal("PoisonedMirrorRule failed to rewrite assetURL")
		}
		badBody, _ := json.Marshal(map[string]any{
			"input":       assetURL,
			"output_path": badOut,
			"concurrency": 4,
			"chunk_size":  131072,
			"auto_route":  false,
			"quarantine":  types.QuarantineIsolate,
			"route": types.RouteConfig{
				ID:                "poisoned-mirror",
				Name:              "Compromised Mirror",
				Kind:              types.RouteMirror,
				MirrorPrefix:      cluster.PoisonedMirror.BaseURL(),
				TargetURLOverride: poisonedURL,
			},
		})
		badStartResp, badStartBytes := doAuthReq(http.MethodPost, "/api/download", bytes.NewReader(badBody), nil)
		if badStartResp.StatusCode != http.StatusAccepted {
			t.Fatalf("POST /api/download (poisoned) status = %d: %s", badStartResp.StatusCode, string(badStartBytes))
		}
		var badInit gui.JobSnapshot
		if err := json.Unmarshal(badStartBytes, &badInit); err != nil || badInit.ID == "" {
			t.Fatalf("unmarshal poisoned JobSnapshot: %v", err)
		}

		var badDone *gui.JobSnapshot
		badTimer := time.NewTimer(15 * time.Second)
		defer badTimer.Stop()
		for badDone == nil {
			select {
			case ev := <-sseCh:
				if ev.ID == badInit.ID && ev.Status == gui.JobQuarantined {
					cp := ev
					badDone = &cp
				}
			case <-badTimer.C:
				t.Fatalf("timed out waiting for SSE quarantined event for job %s", badInit.ID)
			}
		}
		if badDone.Badge != gui.BadgeHashMismatch || badDone.ExitCode != types.ExitHashMismatch {
			t.Fatalf("unexpected quarantined SSE snapshot: %+v", badDone)
		}
		if _, err := os.Stat(badOut); !os.IsNotExist(err) {
			t.Fatalf("CRITICAL: poisoned GUI download materialized at %s!", badOut)
		}
		if badDone.Result == nil || badDone.Result.Verify.QuarantinedPath == "" || badDone.Result.Verify.ForensicsPath == "" {
			t.Fatalf("expected quarantine & forensics paths on red-alert job result: %+v", badDone.Result)
		}
		if qSt, err := os.Stat(badDone.Result.Verify.QuarantinedPath); err != nil || (runtime.GOOS != "windows" && qSt.Mode().Perm() != 0o400) {
			t.Fatalf("expected 0400 quarantined file at %s (info=%+v err=%v)", badDone.Result.Verify.QuarantinedPath, qSt, err)
		}

		// 8. Static PWA shell endpoints (/, /manifest.webmanifest, /sw.js, /styles.css, /app.js)
		// enforce StrictCSP and contain ZERO external CDN references!
		extURLRegex := regexp.MustCompile(`(?i)https?://[^\s"'<>)\]]+`)
		for _, assetPath := range []string{"/", "/manifest.webmanifest", "/sw.js", "/styles.css", "/app.js", "/icon.svg"} {
			stResp, err := httpClient.Get(baseURL + assetPath)
			if err != nil {
				t.Fatalf("GET %s failed: %v", assetPath, err)
			}
			stBytes, _ := io.ReadAll(stResp.Body)
			_ = stResp.Body.Close()

			if stResp.StatusCode != http.StatusOK {
				t.Fatalf("GET %s status = %d, want 200", assetPath, stResp.StatusCode)
			}
			if gotCSP := stResp.Header.Get("Content-Security-Policy"); gotCSP != gui.StrictCSP {
				t.Fatalf("GET %s Content-Security-Policy = %q, want %q", assetPath, gotCSP, gui.StrictCSP)
			}
			if stResp.Header.Get("X-Content-Type-Options") != "nosniff" || stResp.Header.Get("X-Frame-Options") != "DENY" {
				t.Fatalf("GET %s missing security hardening headers: %+v", assetPath, stResp.Header)
			}

			for _, match := range extURLRegex.FindAllString(string(stBytes), -1) {
				if match == "http://www.w3.org/2000/svg" {
					continue
				}
				t.Fatalf("ZERO-CDN VIOLATION in %s: found external URL %q", assetPath, match)
			}
		}

		// Gracefully stop the GUI daemon via SIGINT on Unix (or TerminateProcess on Windows).
		sseCancel()
		if err := interruptProcess(guiCmd); err != nil {
			t.Fatalf("stop gui subprocess: %v", err)
		}
		waitErr := guiCmd.Wait()
		if runtime.GOOS != "windows" && waitErr != nil {
			t.Fatalf("expected GUI subprocess to shut down cleanly (exit 0) on SIGINT, got err=%v\nstderr=%s",
				waitErr, guiStderr.String())
		}
		if strings.Contains(guiStderr.String(), "panic:") {
			t.Fatalf("unexpected panic in GUI subprocess stderr:\n%s", guiStderr.String())
		}
	})

	// -------------------------------------------------------------------------
	// Part D: CLI Adversarial Parameter Boundaries & Content-Disposition '..' Traversal Defense
	// -------------------------------------------------------------------------
	t.Run("CLI_ParameterBoundaries_And_PathTraversal_Defense", func(t *testing.T) {
		cfgPath := writeTestConfig(t, config.DefaultConfig())
		env := buildClusterEnv(nil, cfgPath, "")

		badArgsMatrix := [][]string{
			{"download", "https://example.com/a.bin", "--chunk-size", "NaNB"},
			{"download", "https://example.com/a.bin", "--chunk-size", "+InfMB"},
			{"download", "https://example.com/a.bin", "--chunk-size", "1e30GB"},
			{"download", "https://example.com/a.bin", "-c", "0"},
			{"download", "https://example.com/a.bin", "-c", "-4"},
			{"download", "https://example.com/a.bin", "--direct", "--warp"},
			{"download", "http://evil.example/plaintext-downgrade.bin", "--direct", "--allow-unverified"},
			{"bench", "https://example.com/a.bin", "--probe-bytes", "NaNKB"},
		}
		for _, args := range badArgsMatrix {
			r := runCorySubprocess(t, 10*time.Second, env, nil, args...)
			if r.ExitCode != types.ExitGeneralErr {
				t.Fatalf("expected ExitGeneralErr (1) for adversarial args %v, got %d (stderr=%s)",
					args, r.ExitCode, r.Stderr)
			}
		}

		// Malicious upstream sending Content-Disposition: attachment; filename=".." must NEVER escape output dir!
		payload := []byte("safe-traversal-regression-payload-bytes")
		sum := sha256.Sum256(payload)
		sumHex := hex.EncodeToString(sum[:])

		maliciousOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Disposition", `attachment; filename=".."`)
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write(payload)
			}
		}))
		defer maliciousOrigin.Close()

		nestedOutDir := filepath.Join(t.TempDir(), "sandbox", "downloads")
		if err := os.MkdirAll(nestedOutDir, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}

		dlRes := runCorySubprocess(t, 15*time.Second, env, nil,
			"download", maliciousOrigin.URL+"/download",
			"-d", nestedOutDir,
			"--direct",
			"--sha256", sumHex,
			"--json",
		)
		if dlRes.ExitCode != types.ExitOK {
			t.Fatalf("download with malicious Content-Disposition '..' failed (exit=%d): stderr=%s",
				dlRes.ExitCode, dlRes.Stderr)
		}
		var parsedDL types.DownloadResult
		if err := json.Unmarshal([]byte(dlRes.Stdout), &parsedDL); err != nil {
			t.Fatalf("unmarshal DownloadResult: %v", err)
		}
		wantSafePath := filepath.Join(nestedOutDir, "download.bin")
		if parsedDL.FinalPath != wantSafePath {
			t.Fatalf("PATH TRAVERSAL ESCAPE: FinalPath = %q, want %q", parsedDL.FinalPath, wantSafePath)
		}
	})
}
