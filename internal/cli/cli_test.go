package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/reidentify/cory-fast-dl/pkg/config"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

type mockEngine struct {
	mu sync.Mutex

	resolveFn    func(ctx context.Context, req types.ResolveRequest) (*types.ResolveResult, error)
	benchFn      func(ctx context.Context, opts types.BenchOptions) (*types.BenchReport, error)
	downloadFn   func(ctx context.Context, opts types.DownloadOptions) (*types.DownloadResult, error)
	verifyFileFn func(ctx context.Context, filePath string, expected types.ChecksumSpec) (*types.VerifyResult, error)
	warpAddr     string
	warpOnline   bool

	lastResolveReq   types.ResolveRequest
	lastBenchOpts    types.BenchOptions
	lastDownloadOpts types.DownloadOptions
	lastVerifyPath   string
	lastVerifySpec   types.ChecksumSpec
}

func (m *mockEngine) Resolve(ctx context.Context, req types.ResolveRequest) (*types.ResolveResult, error) {
	m.mu.Lock()
	m.lastResolveReq = req
	fn := m.resolveFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return &types.ResolveResult{Input: req.Input}, nil
}

func (m *mockEngine) Bench(ctx context.Context, opts types.BenchOptions) (*types.BenchReport, error) {
	m.mu.Lock()
	m.lastBenchOpts = opts
	fn := m.benchFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, opts)
	}
	return &types.BenchReport{TargetURL: opts.TargetURL}, nil
}

func (m *mockEngine) Download(ctx context.Context, opts types.DownloadOptions) (*types.DownloadResult, error) {
	m.mu.Lock()
	m.lastDownloadOpts = opts
	fn := m.downloadFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, opts)
	}
	return &types.DownloadResult{}, nil
}

func (m *mockEngine) VerifyFile(ctx context.Context, filePath string, expected types.ChecksumSpec) (*types.VerifyResult, error) {
	m.mu.Lock()
	m.lastVerifyPath = filePath
	m.lastVerifySpec = expected
	fn := m.verifyFileFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, filePath, expected)
	}
	return &types.VerifyResult{Passed: true, Algo: expected.Algo, ExpectedHex: expected.NormalizedHex(), ActualHex: expected.NormalizedHex()}, nil
}

func (m *mockEngine) DetectWARP(_ context.Context) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.warpAddr, m.warpOnline
}

func runCLI(t *testing.T, args []string, deps Deps) (int, string, string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	code := Execute(context.Background(), args, deps, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

func isolatedConfigPath(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	t.Setenv(config.EnvConfigPath, p)
	return p
}

func TestExecuteHelpAndVersion(t *testing.T) {
	isolatedConfigPath(t)

	// No args -> concise usage summary, exit 0.
	code, out, errOut := runCLI(t, nil, Deps{})
	if code != types.ExitOK {
		t.Fatalf("Execute(nil) code = %d, want 0 (stderr=%s)", code, errOut)
	}
	for _, want := range []string{"resolve", "download", "bench", "verify", "Exit Codes:"} {
		if !strings.Contains(out, want) {
			t.Fatalf("usage output missing %q:\n%s", want, out)
		}
	}

	// Optional argv[0] binary name compatibility + version --json.
	code, out, errOut = runCLI(t, []string{"cory-dl", "version", "--json"}, Deps{})
	if code != types.ExitOK {
		t.Fatalf("version --json code = %d, stderr=%s", code, errOut)
	}
	var verPayload map[string]string
	if err := json.Unmarshal([]byte(out), &verPayload); err != nil {
		t.Fatalf("unmarshal version --json: %v\nout=%s", err, out)
	}
	if verPayload["version"] != "0.1.0" {
		t.Fatalf("unexpected version payload: %#v", verPayload)
	}

	// Unknown command -> exit 1.
	code, _, errOut = runCLI(t, []string{"nonexistent-subcmd"}, Deps{})
	if code != types.ExitGeneralErr || !strings.Contains(errOut, "unknown command") {
		t.Fatalf("expected ExitGeneralErr for unknown command, got code=%d stderr=%q", code, errOut)
	}
}

func TestResolveCommandCopyModesJSONAndRedaction(t *testing.T) {
	isolatedConfigPath(t)
	hashHex := strings.Repeat("c3", 32)

	eng := &mockEngine{
		resolveFn: func(_ context.Context, req types.ResolveRequest) (*types.ResolveResult, error) {
			return &types.ResolveResult{
				Input:        req.Input,
				Source:       types.SourceGitHubRelease,
				FileName:     "cli-linux-amd64.tar.gz",
				FileSize:     16 * 1024 * 1024,
				AcceptRanges: true,
				OriginURL:    "https://github.com/org/cli/releases/download/v1.0/cli-linux-amd64.tar.gz",
				Checksum: &types.ChecksumSpec{
					Algo:          types.HashSHA256,
					ExpectedHex:   hashHex,
					TrustedOrigin: true,
				},
				Candidates: []types.LinkCandidate{
					{
						Kind:     types.CandidateOrigin,
						Name:     "GitHub Origin",
						URL:      "https://github.com/org/cli/releases/download/v1.0/cli-linux-amd64.tar.gz",
						Aria2Cmd: `aria2c -x16 "https://github.com/org/cli/releases/download/v1.0/cli-linux-amd64.tar.gz"`,
						CurlCmd:  `curl -fLO "https://github.com/org/cli/releases/download/v1.0/cli-linux-amd64.tar.gz"`,
					},
					{
						Kind:              types.CandidateMirror,
						Name:              "Public Mirror",
						URL:               "https://mirror.example.org/https://github.com/org/cli/releases/download/v1.0/cli-linux-amd64.tar.gz",
						NeedsUpstreamHash: true,
					},
					{
						Kind:     types.CandidateProxy,
						Name:     "Custom Proxy",
						URL:      "https://github.com/org/cli/releases/download/v1.0/cli-linux-amd64.tar.gz",
						ViaProxy: "socks5://alice:rawPassSecret@127.0.0.1:1080",
					},
					{
						Kind:     types.CandidateWARP,
						Name:     "Cloudflare WARP",
						URL:      "https://github.com/org/cli/releases/download/v1.0/cli-linux-amd64.tar.gz",
						ViaProxy: "socks5://127.0.0.1:40000",
					},
				},
			}, nil
		},
	}

	var lastCopied string
	deps := Deps{
		NewEngine: func(_ *config.Config) types.Engine { return eng },
		CopyClipboard: func(text string) error {
			lastCopied = text
			return nil
		},
	}

	// 1. Table output + interspersed flags + --copy mirror + --no-color.
	code, out, errOut := runCLI(t, []string{
		"resolve",
		"https://github.com/org/cli/releases/latest",
		"--os", "linux",
		"--arch", "amd64",
		"--asset", "tar.gz",
		"--proxy", "socks5://alice:rawPassSecret@127.0.0.1:1080",
		"--warp",
		"--copy", "mirror",
		"--no-color",
	}, deps)
	if code != types.ExitOK {
		t.Fatalf("resolve failed with code=%d stderr=%s", code, errOut)
	}
	if eng.lastResolveReq.OS != "linux" || eng.lastResolveReq.Arch != "amd64" || eng.lastResolveReq.AssetFilter != "tar.gz" || !eng.lastResolveReq.UseWARP {
		t.Fatalf("ResolveRequest flags not propagated: %#v", eng.lastResolveReq)
	}
	if lastCopied != "https://mirror.example.org/https://github.com/org/cli/releases/download/v1.0/cli-linux-amd64.tar.gz" {
		t.Fatalf("unexpected mirror copied text: %q", lastCopied)
	}
	if !strings.Contains(out, "[COPIED]") || !strings.Contains(out, "mirror") {
		t.Fatalf("expected explicit copy confirmation in stdout:\n%s", out)
	}
	if strings.Contains(out, "rawPassSecret") {
		t.Fatalf("resolve table leaked proxy password:\n%s", out)
	}
	if strings.Contains(out, "\x1b[") {
		t.Fatalf("--no-color output contained ANSI escape codes:\n%q", out)
	}

	// 2. Test remaining --copy targets: origin, proxy, warp, aria2, curl.
	for _, mode := range []string{"origin", "proxy", "warp", "aria2", "curl"} {
		lastCopied = ""
		c, _, eOut := runCLI(t, []string{"resolve", "https://github.com/org/cli/releases/latest", "--copy", mode}, deps)
		if c != types.ExitOK || lastCopied == "" {
			t.Fatalf("resolve --copy %s failed: code=%d copied=%q stderr=%s", mode, c, lastCopied, eOut)
		}
	}

	// 3. Test --json output is pure valid JSON and redacts proxy password.
	code, jsonOut, errOut := runCLI(t, []string{
		"resolve", "https://github.com/org/cli/releases/latest", "--copy", "origin", "--json",
	}, deps)
	if code != types.ExitOK {
		t.Fatalf("resolve --json failed: code=%d stderr=%s", code, errOut)
	}
	if strings.Contains(jsonOut, "rawPassSecret") {
		t.Fatalf("resolve --json leaked proxy password:\n%s", jsonOut)
	}
	var parsed types.ResolveResult
	if err := json.Unmarshal([]byte(jsonOut), &parsed); err != nil {
		t.Fatalf("resolve --json produced invalid JSON: %v\n%s", err, jsonOut)
	}
	if !strings.Contains(errOut, "[COPIED]") {
		t.Fatalf("expected copy notice on stderr in --json mode, got stderr=%q", errOut)
	}
}

func TestDownloadCommandAliasesFlagsNoColorAndExitCodes(t *testing.T) {
	isolatedConfigPath(t)
	validSHA := strings.Repeat("5e", 32)

	eng := &mockEngine{
		warpAddr:   "127.0.0.1:40000",
		warpOnline: true,
		downloadFn: func(_ context.Context, opts types.DownloadOptions) (*types.DownloadResult, error) {
			if opts.ProgressFn != nil {
				opts.ProgressFn(types.DownloadProgress{
					Phase:           types.PhaseDownloading,
					DownloadedBytes: 2048,
					TotalBytes:      4096,
					SpeedMBps:       15.2,
				})
			}
			return &types.DownloadResult{
				FinalPath:    "/tmp/out/pkg.tar.gz",
				BytesWritten: 4096,
				AvgSpeedMBps: 15.2,
				RouteUsed:    "Cloudflare WARP (127.0.0.1:40000)",
				Verify: types.VerifyResult{
					Passed:       true,
					Algo:         types.HashSHA256,
					ExpectedHex:  validSHA,
					ActualHex:    validSHA,
					ActualSHA256: validSHA,
				},
			}, nil
		},
	}
	deps := Deps{NewEngine: func(_ *config.Config) types.Engine { return eng }}

	// 1. Alias "dl" + NO_COLOR env + non-TTY clean output (no \r or \033[K) + [PASS] SHA-256 Verified.
	t.Setenv("NO_COLOR", "1")
	code, out, errOut := runCLI(t, []string{
		"dl",
		"https://example.com/pkg.tar.gz",
		"-o", "/tmp/out/pkg.tar.gz",
		"-c", "12",
		"--chunk-size", "8MB",
		"--warp",
		"--sha256", validSHA,
		"--quarantine", "delete",
		"--no-resume",
	}, deps)
	if code != types.ExitOK {
		t.Fatalf("dl failed: code=%d stderr=%s", code, errOut)
	}
	if eng.lastDownloadOpts.Concurrency != 12 ||
		eng.lastDownloadOpts.ChunkSize != 8*1024*1024 ||
		eng.lastDownloadOpts.Resume ||
		eng.lastDownloadOpts.Quarantine != types.QuarantineDelete ||
		eng.lastDownloadOpts.Route == nil ||
		eng.lastDownloadOpts.Route.Kind != types.RouteWARP ||
		eng.lastDownloadOpts.ExpectedChecksum == nil ||
		eng.lastDownloadOpts.ExpectedChecksum.NormalizedHex() != validSHA {
		t.Fatalf("unexpected DownloadOptions: %#v", eng.lastDownloadOpts)
	}
	if !strings.Contains(out, "[PASS] SHA-256 Verified") {
		t.Fatalf("missing '[PASS] SHA-256 Verified' in stdout:\n%s", out)
	}
	if strings.Contains(out, "\r") || strings.Contains(out, "\x1b[") {
		t.Fatalf("non-TTY NO_COLOR output contained control/ANSI sequences: %q", out)
	}
	t.Setenv("NO_COLOR", "")

	// 2. Exit code 3: Hash Mismatch -> Red Alert Quarantine message via alias "get".
	qFile := "/tmp/out/.cory-quarantine/pkg.tar.gz.part.99"
	eng.downloadFn = func(_ context.Context, _ types.DownloadOptions) (*types.DownloadResult, error) {
		return &types.DownloadResult{
			Verify: types.VerifyResult{
				Passed:          false,
				Algo:            types.HashSHA256,
				ExpectedHex:     validSHA,
				ActualHex:       strings.Repeat("00", 32),
				QuarantinedPath: qFile,
			},
		}, types.ErrHashMismatch
	}
	code, _, errOut = runCLI(t, []string{"get", "https://example.com/pkg.tar.gz"}, deps)
	if code != types.ExitHashMismatch {
		t.Fatalf("expected ExitHashMismatch (3), got %d", code)
	}
	if !strings.Contains(errOut, "[BLOCKED] HASH MISMATCH -> Quarantined to "+qFile) {
		t.Fatalf("missing quarantine alert in stderr:\n%s", errOut)
	}

	// 3. Exit code 2: Human verification challenge (zero-bypass compliance).
	eng.downloadFn = func(_ context.Context, _ types.DownloadOptions) (*types.DownloadResult, error) {
		return nil, fmt.Errorf("apkpure turnstile: %w", types.ErrHumanVerificationRequired)
	}
	code, _, _ = runCLI(t, []string{"download", "https://apkpure.com/closed-app"}, deps)
	if code != types.ExitHumanChallenge {
		t.Fatalf("expected ExitHumanChallenge (2), got %d", code)
	}

	// 4. Exit code 4: Missing trusted checksum blocked by fail-closed policy.
	eng.downloadFn = func(_ context.Context, _ types.DownloadOptions) (*types.DownloadResult, error) {
		return nil, types.ErrMissingTrustedChecksum
	}
	code, _, _ = runCLI(t, []string{"download", "https://example.com/unverified.bin"}, deps)
	if code != types.ExitUnverifiedBlocked {
		t.Fatalf("expected ExitUnverifiedBlocked (4), got %d", code)
	}
}

func TestBenchMultiProxyMirrorsRankingAndRedaction(t *testing.T) {
	isolatedConfigPath(t)

	eng := &mockEngine{
		warpAddr:   "127.0.0.1:40000",
		warpOnline: false,
		benchFn: func(_ context.Context, opts types.BenchOptions) (*types.BenchReport, error) {
			results := make([]types.BenchResult, 0, len(opts.Routes))
			var best *types.RouteConfig
			for i, r := range opts.Routes {
				score := float64(50 + i*10)
				rec := i == len(opts.Routes)-1
				if rec {
					cp := r
					best = &cp
				}
				results = append(results, types.BenchResult{
					Route:           r,
					Reachable:       true,
					StatusCode:      206,
					LatencyMedianMs: 25.0,
					JitterMs:        1.8,
					ThroughputMBps:  42.0,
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
				TestedAt:   time.Now(),
			}, nil
		},
	}
	deps := Deps{NewEngine: func(_ *config.Config) types.Engine { return eng }}

	// Pass multiple --proxy flags (repeatable + comma-separated), --warp-addr, --no-direct on a HuggingFace URL.
	target := "https://huggingface.co/meta/model/resolve/main/weights.bin"
	code, out, errOut := runCLI(t, []string{
		"bench",
		target,
		"--no-direct",
		"--proxy", "socks5://u1:secretAlpha@127.0.0.1:1080",
		"--proxy", "http://u2:secretBeta@127.0.0.1:8080,socks5://127.0.0.1:2080",
		"--warp",
		"--warp-addr", "127.0.0.1:40001",
		"--probe-bytes", "2MB",
		"--samples", "4",
		"--timeout", "12s",
	}, deps)
	if code != types.ExitOK {
		t.Fatalf("bench failed: code=%d stderr=%s", code, errOut)
	}

	// Expect: 3 proxies + 1 WARP (127.0.0.1:40001) + 1 active HuggingFace mirror (hf-mirror.com) = 5 routes, 0 direct.
	gotRoutes := eng.lastBenchOpts.Routes
	if len(gotRoutes) != 5 {
		t.Fatalf("expected 5 assembled bench routes (3 proxy + 1 warp + 1 hf-mirror), got %d: %#v", len(gotRoutes), gotRoutes)
	}
	if eng.lastBenchOpts.ProbeBytes != 2*1024*1024 || eng.lastBenchOpts.LatencySamples != 4 || eng.lastBenchOpts.Timeout != 12*time.Second {
		t.Fatalf("unexpected BenchOptions parameters: %#v", eng.lastBenchOpts)
	}
	// Raw credentials MUST be preserved in-memory for Engine dialing...
	if gotRoutes[0].ProxyURL != "socks5://u1:secretAlpha@127.0.0.1:1080" {
		t.Fatalf("in-memory RouteConfig lost raw dial credentials: %q", gotRoutes[0].ProxyURL)
	}
	// ...and MUST be 100% redacted in CLI output!
	if strings.Contains(out, "secretAlpha") || strings.Contains(out, "secretBeta") {
		t.Fatalf("bench table leaked raw proxy password:\n%s", out)
	}
	if !strings.Contains(out, "[RECOMMENDED]") || !strings.Contains(out, "Recommended Command:") {
		t.Fatalf("bench output missing recommendation summary:\n%s", out)
	}

	// Verify --json output also scrubs all proxy credentials.
	code, jsonOut, errOut := runCLI(t, []string{
		"bench", target, "--proxy", "socks5://u1:secretAlpha@127.0.0.1:1080", "--json",
	}, deps)
	if code != types.ExitOK {
		t.Fatalf("bench --json failed: code=%d stderr=%s", code, errOut)
	}
	if strings.Contains(jsonOut, "secretAlpha") {
		t.Fatalf("bench --json leaked proxy password:\n%s", jsonOut)
	}
}

func TestVerifyCommandPassAndMismatch(t *testing.T) {
	isolatedConfigPath(t)
	goodMD5 := strings.Repeat("9a", 16)

	eng := &mockEngine{
		verifyFileFn: func(_ context.Context, _ string, expected types.ChecksumSpec) (*types.VerifyResult, error) {
			if expected.NormalizedHex() == goodMD5 {
				return &types.VerifyResult{
					Passed:       true,
					Algo:         types.HashMD5,
					ExpectedHex:  goodMD5,
					ActualHex:    goodMD5,
					ActualSHA256: strings.Repeat("11", 32),
				}, nil
			}
			return &types.VerifyResult{
				Passed:      false,
				Algo:        expected.Algo,
				ExpectedHex: expected.NormalizedHex(),
				ActualHex:   strings.Repeat("ff", 16),
			}, types.ErrHashMismatch
		},
	}
	deps := Deps{NewEngine: func(_ *config.Config) types.Engine { return eng }}

	code, out, errOut := runCLI(t, []string{"verify", "/tmp/app.apk", "--md5", goodMD5}, deps)
	if code != types.ExitOK || !strings.Contains(out, "[PASS] MD5 Verified") {
		t.Fatalf("verify pass failed: code=%d out=%q stderr=%q", code, out, errOut)
	}

	badMD5 := strings.Repeat("0b", 16)
	code, _, errOut = runCLI(t, []string{"verify", "/tmp/app.apk", "--checksum", "md5:" + badMD5}, deps)
	if code != types.ExitHashMismatch || !strings.Contains(errOut, "[BLOCKED] HASH MISMATCH") {
		t.Fatalf("verify mismatch expected code 3, got code=%d stderr=%q", code, errOut)
	}
}

func TestConfigCommandLifecycleAndPasswordRedaction(t *testing.T) {
	cfgFile := isolatedConfigPath(t)
	deps := Deps{}

	// 1. config path
	code, out, _ := runCLI(t, []string{"config", "path"}, deps)
	if code != types.ExitOK || strings.TrimSpace(out) != cfgFile {
		t.Fatalf("config path = %q, want %q (code=%d)", strings.TrimSpace(out), cfgFile, code)
	}

	// 2. config set-proxy with credentials
	rawProxy := "http://admin:ultraSecretPass42@proxy.internal:8080"
	code, out, errOut := runCLI(t, []string{"config", "set-proxy", rawProxy}, deps)
	if code != types.ExitOK {
		t.Fatalf("config set-proxy failed: code=%d stderr=%s", code, errOut)
	}
	if strings.Contains(out, "ultraSecretPass42") || !strings.Contains(out, "admin:***@proxy.internal:8080") {
		t.Fatalf("set-proxy output was not properly redacted:\n%s", out)
	}

	// 3. config set-warp
	code, _, errOut = runCLI(t, []string{"config", "set-warp", "socks5://127.0.0.1:40009"}, deps)
	if code != types.ExitOK {
		t.Fatalf("config set-warp failed: code=%d stderr=%s", code, errOut)
	}

	// 4. config enable-mirror (matches GitHub template by substring and scrubs mirror token if any)
	code, out, errOut = runCLI(t, []string{
		"config", "enable-mirror", "github", "https://gh-worker.example.dev?token=mirrorSecretToken99",
	}, deps)
	if code != types.ExitOK {
		t.Fatalf("config enable-mirror failed: code=%d stderr=%s", code, errOut)
	}
	if strings.Contains(out, "mirrorSecretToken99") {
		t.Fatalf("enable-mirror output leaked sensitive query token:\n%s", out)
	}

	// 5. Verify disk file retains usable runtime credentials while 'config show' & '--json' strictly redact them!
	loadedDisk, err := config.LoadFrom(cfgFile)
	if err != nil {
		t.Fatalf("LoadFrom(%s): %v", cfgFile, err)
	}
	if loadedDisk.ProxyURL != rawProxy || loadedDisk.WARPAddr != "127.0.0.1:40009" {
		t.Fatalf("saved config mismatch on disk: %#v", loadedDisk)
	}

	code, showText, _ := runCLI(t, []string{"config", "show"}, deps)
	if code != types.ExitOK {
		t.Fatalf("config show failed with code %d", code)
	}
	if strings.Contains(showText, "ultraSecretPass42") || strings.Contains(showText, "mirrorSecretToken99") {
		t.Fatalf("config show leaked credentials:\n%s", showText)
	}

	code, showJSON, _ := runCLI(t, []string{"config", "show", "--json"}, deps)
	if code != types.ExitOK {
		t.Fatalf("config show --json failed with code %d", code)
	}
	if strings.Contains(showJSON, "ultraSecretPass42") || strings.Contains(showJSON, "mirrorSecretToken99") {
		t.Fatalf("config show --json leaked credentials:\n%s", showJSON)
	}

	// 6. config reset
	code, _, errOut = runCLI(t, []string{"config", "reset"}, deps)
	if code != types.ExitOK {
		t.Fatalf("config reset failed: code=%d stderr=%s", code, errOut)
	}
	afterReset, err := config.LoadFrom(cfgFile)
	if err != nil || afterReset.ProxyURL != "" {
		t.Fatalf("expected empty ProxyURL after reset, got %#v (err=%v)", afterReset, err)
	}
}

func TestGUIAndSelftestInjection(t *testing.T) {
	isolatedConfigPath(t)
	eng := &mockEngine{}

	var capturedGUI GUIOptions
	var selftestJSON bool

	deps := Deps{
		NewEngine: func(_ *config.Config) types.Engine { return eng },
		RunGUI: func(_ context.Context, _ *config.Config, _ types.Engine, opts GUIOptions) error {
			capturedGUI = opts
			return nil
		},
		RunSelftest: func(_ context.Context, out io.Writer, jsonOut bool) error {
			selftestJSON = jsonOut
			fmt.Fprintln(out, `{"selftest":"ok"}`)
			return nil
		},
	}

	code, _, errOut := runCLI(t, []string{
		"gui", "--listen", "127.0.0.1:18999", "--headless", "--token", "tok123",
	}, deps)
	if code != types.ExitOK {
		t.Fatalf("gui failed: code=%d stderr=%s", code, errOut)
	}
	if capturedGUI.ListenAddr != "127.0.0.1:18999" || !capturedGUI.Headless || capturedGUI.AuthToken != "tok123" {
		t.Fatalf("unexpected GUIOptions: %#v", capturedGUI)
	}

	code, out, errOut := runCLI(t, []string{"selftest", "--json"}, deps)
	if code != types.ExitOK || !selftestJSON || !strings.Contains(out, `"selftest":"ok"`) {
		t.Fatalf("selftest --json failed: code=%d json=%v out=%q stderr=%q", code, selftestJSON, out, errOut)
	}
}
