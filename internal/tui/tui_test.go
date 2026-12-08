package tui

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/reidentify/cory-fast-dl/pkg/config"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

type fakeEngine struct {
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
}

func (f *fakeEngine) Resolve(ctx context.Context, req types.ResolveRequest) (*types.ResolveResult, error) {
	f.mu.Lock()
	f.lastResolveReq = req
	fn := f.resolveFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return &types.ResolveResult{Input: req.Input}, nil
}

func (f *fakeEngine) Bench(ctx context.Context, opts types.BenchOptions) (*types.BenchReport, error) {
	f.mu.Lock()
	f.lastBenchOpts = opts
	fn := f.benchFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, opts)
	}
	return &types.BenchReport{TargetURL: opts.TargetURL}, nil
}

func (f *fakeEngine) Download(ctx context.Context, opts types.DownloadOptions) (*types.DownloadResult, error) {
	f.mu.Lock()
	f.lastDownloadOpts = opts
	fn := f.downloadFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, opts)
	}
	return &types.DownloadResult{}, nil
}

func (f *fakeEngine) VerifyFile(ctx context.Context, filePath string, expected types.ChecksumSpec) (*types.VerifyResult, error) {
	f.mu.Lock()
	fn := f.verifyFileFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, filePath, expected)
	}
	return &types.VerifyResult{Passed: true}, nil
}

func (f *fakeEngine) DetectWARP(_ context.Context) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.warpAddr, f.warpOnline
}

// drainCmd executes a tea.Cmd tree (including tea.BatchMsg) up to maxSteps,
// feeding non-tick messages back into m.Update deterministically.
func drainCmd(t *testing.T, m *Model, cmd tea.Cmd, maxSteps int) {
	t.Helper()
	queue := []tea.Cmd{cmd}
	steps := 0
	for len(queue) > 0 && steps < maxSteps {
		curr := queue[0]
		queue = queue[1:]
		if curr == nil {
			continue
		}
		steps++
		msg := curr()
		if msg == nil {
			continue
		}
		if batch, ok := msg.(tea.BatchMsg); ok {
			queue = append(queue, batch...)
			continue
		}
		// Skip periodic spinner tick loops during synchronous test draining.
		if _, isTick := msg.(tea.QuitMsg); isTick {
			continue
		}
		_, next := m.Update(msg)
		if next != nil {
			queue = append(queue, next)
		}
	}
}

func sendKeyRunes(m *Model, s string) tea.Cmd {
	var last tea.Cmd
	for _, r := range s {
		_, last = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	return last
}

func TestTUIResolveComplianceAndCopyShortcuts(t *testing.T) {
	expectedHash := strings.Repeat("a1", 32)
	eng := &fakeEngine{
		warpAddr:   "127.0.0.1:40000",
		warpOnline: true,
		resolveFn: func(_ context.Context, req types.ResolveRequest) (*types.ResolveResult, error) {
			return &types.ResolveResult{
				Input:        req.Input,
				Source:       types.SourceFDroid,
				FileName:     "org.fdroid.fdroid_1021050.apk",
				FileSize:     12 * 1024 * 1024,
				AcceptRanges: true,
				OriginURL:    "https://f-droid.org/repo/org.fdroid.fdroid_1021050.apk",
				Checksum: &types.ChecksumSpec{
					Algo:          types.HashSHA256,
					ExpectedHex:   expectedHash,
					TrustedOrigin: true,
				},
				Challenge: &types.BotChallengeWarning{
					Site:           "APKPure",
					StatusCode:     403,
					ChallengeType:  types.ChallengeCloudflareTurnstile,
					Message:        "检测到 Cloudflare Turnstile 验证门禁，遵循零绕过合规策略已自动切换开放仓库",
					FallbackSource: "F-Droid",
					FallbackURL:    "https://f-droid.org/repo/org.fdroid.fdroid_1021050.apk",
				},
				Candidates: []types.LinkCandidate{
					{
						Kind:     types.CandidateOrigin,
						Name:     "F-Droid Official Origin",
						URL:      "https://f-droid.org/repo/org.fdroid.fdroid_1021050.apk",
						Aria2Cmd: `aria2c -x16 "https://f-droid.org/repo/org.fdroid.fdroid_1021050.apk"`,
					},
					{
						Kind:              types.CandidateMirror,
						Name:              "F-Droid Tsinghua TUNA Mirror",
						URL:               "https://mirrors.tuna.tsinghua.edu.cn/fdroid/repo/org.fdroid.fdroid_1021050.apk",
						NeedsUpstreamHash: true,
						Aria2Cmd:          `aria2c -x16 -o "org.fdroid.fdroid_1021050.apk" "https://mirrors.tuna.tsinghua.edu.cn/fdroid/repo/org.fdroid.fdroid_1021050.apk"`,
					},
				},
				ResolvedAt: time.Now(),
			}, nil
		},
	}

	var copied []string
	copyFn := func(text string) error {
		copied = append(copied, text)
		return nil
	}

	cfg := config.DefaultConfig()
	m := NewModel(cfg, eng, copyFn, "")
	_, _ = m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})

	// Type URL containing digits 1-4 while input is focused; must NOT switch tabs!
	sendKeyRunes(m, "https://apkpure.com/fdroid/org.fdroid.fdroid/1234")
	if m.ActiveTab() != TabResolve {
		t.Fatalf("typing digits in focused URL input switched tab to %v", m.ActiveTab())
	}

	// Press Enter to resolve.
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	drainCmd(t, m, cmd, 16)

	view := m.View()
	for _, want := range []string{
		"COMPLIANCE FALLBACK",
		"APKPure",
		"cloudflare-turnstile",
		"F-Droid",
		"org.fdroid.fdroid_1021050.apk",
		"YES",
		expectedHash,
		"F-Droid Tsinghua TUNA Mirror",
	} {
		if !strings.Contains(view, want) {
			t.Fatalf("Resolve View() missing %q:\n%s", want, view)
		}
	}

	// Move down to second candidate (TUNA Mirror) and press 'c' to copy direct link.
	_, _ = m.Update(tea.KeyMsg{Type: tea.KeyDown})
	_, copyLinkCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	drainCmd(t, m, copyLinkCmd, 8)

	if len(copied) != 1 || copied[0] != "https://mirrors.tuna.tsinghua.edu.cn/fdroid/repo/org.fdroid.fdroid_1021050.apk" {
		t.Fatalf("unexpected clipboard after 'c': %#v", copied)
	}

	// Press 'a' to copy Aria2 command.
	_, copyAriaCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	drainCmd(t, m, copyAriaCmd, 8)

	if len(copied) != 2 || !strings.Contains(copied[1], "aria2c") || !strings.Contains(copied[1], "mirrors.tuna.tsinghua.edu.cn") {
		t.Fatalf("unexpected clipboard after 'a': %#v", copied)
	}
}

func TestTUIBenchViewAndRecommendation(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ProxyURL = "socks5://user:superSecretPass@127.0.0.1:1080"

	best := types.RouteConfig{
		ID:           "mirror-1",
		Name:         "HuggingFace Mirror (hf-mirror)",
		Kind:         types.RouteMirror,
		MirrorPrefix: "https://hf-mirror.com",
	}

	eng := &fakeEngine{
		warpAddr:   "127.0.0.1:40000",
		warpOnline: true,
		benchFn: func(_ context.Context, opts types.BenchOptions) (*types.BenchReport, error) {
			return &types.BenchReport{
				TargetURL:  opts.TargetURL,
				ProbeBytes: 1024 * 1024,
				BestRoute:  &best,
				Results: []types.BenchResult{
					{
						Route:           best,
						Reachable:       true,
						StatusCode:      206,
						LatencyMedianMs: 28.4,
						JitterMs:        2.1,
						ThroughputMBps:  46.80,
						SuccessRate:     1.0,
						Score:           96.5,
						Recommended:     true,
					},
					{
						Route: types.RouteConfig{
							ID:       "cloudflare-warp",
							Name:     "Cloudflare WARP (127.0.0.1:40000)",
							Kind:     types.RouteWARP,
							ProxyURL: "socks5://127.0.0.1:40000",
						},
						Reachable:       true,
						StatusCode:      206,
						LatencyMedianMs: 65.0,
						JitterMs:        5.4,
						ThroughputMBps:  19.25,
						SuccessRate:     1.0,
						Score:           78.0,
					},
					{
						Route: types.RouteConfig{
							ID:       "custom-proxy",
							Name:     "Custom Proxy (socks5://user:superSecretPass@127.0.0.1:1080)",
							Kind:     types.RouteProxy,
							ProxyURL: cfg.ProxyURL,
						},
						Reachable: false,
						Error:     "connection refused",
					},
				},
			}, nil
		},
	}

	m := NewModel(cfg, eng, nil, "https://huggingface.co/bert-base/resolve/main/model.safetensors")
	// Switch to Tab [2] Bench via key '2' and press Enter to benchmark.
	_, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'2'}})
	if m.ActiveTab() != TabBench {
		t.Fatalf("expected TabBench, got %v", m.ActiveTab())
	}

	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	drainCmd(t, m, cmd, 16)

	// Verify routes constructed for Bench included Direct, Proxy, WARP, and hf-mirror!
	if len(eng.lastBenchOpts.Routes) < 4 {
		t.Fatalf("expected >=4 routes passed to Bench, got %d: %#v", len(eng.lastBenchOpts.Routes), eng.lastBenchOpts.Routes)
	}

	view := m.View()
	for _, want := range []string{
		"HuggingFace Mirror",
		"46.80 MB/s",
		"28.4 ms",
		"96.5",
		"[RECOMMENDED]",
		"Cloudflare WARP",
	} {
		if !strings.Contains(view, want) {
			t.Fatalf("Bench View() missing %q:\n%s", want, view)
		}
	}
	if strings.Contains(view, "superSecretPass") {
		t.Fatalf("Bench View() leaked raw proxy password:\n%s", view)
	}
}

func TestTUIDownloadChunkMatrixAndVerifiedPassBanner(t *testing.T) {
	expectedSHA := strings.Repeat("2b", 32)
	progressObserved := false

	var m *Model
	eng := &fakeEngine{
		resolveFn: func(_ context.Context, req types.ResolveRequest) (*types.ResolveResult, error) {
			return &types.ResolveResult{
				Input:        req.Input,
				Source:       types.SourceGitHubRelease,
				FileName:     "tool-linux-amd64.tar.gz",
				FileSize:     8 * 1024 * 1024,
				AcceptRanges: true,
				OriginURL:    req.Input,
				Checksum: &types.ChecksumSpec{
					Algo:          types.HashSHA256,
					ExpectedHex:   expectedSHA,
					TrustedOrigin: true,
				},
				Candidates: []types.LinkCandidate{
					{
						Kind: types.CandidateOrigin,
						Name: "GitHub Official Release",
						URL:  req.Input,
					},
				},
			}, nil
		},
		downloadFn: func(_ context.Context, opts types.DownloadOptions) (*types.DownloadResult, error) {
			if opts.ProgressFn != nil {
				opts.ProgressFn(types.DownloadProgress{
					Phase:           types.PhaseDownloading,
					FileName:        "tool-linux-amd64.tar.gz",
					DownloadedBytes: 5 * 1024 * 1024,
					TotalBytes:      8 * 1024 * 1024,
					SpeedMBps:       32.5,
					ETASeconds:      3,
					RouteUsed:       "Direct",
					Chunks: []types.ChunkState{
						{Index: 0, Start: 0, End: 2*1024*1024 - 1, Downloaded: 2 * 1024 * 1024, Done: true},
						{Index: 1, Start: 2 * 1024 * 1024, End: 4*1024*1024 - 1, Downloaded: 2 * 1024 * 1024, Done: true},
						{Index: 2, Start: 4 * 1024 * 1024, End: 6*1024*1024 - 1, Downloaded: 1 * 1024 * 1024, Done: false},
						{Index: 3, Start: 6 * 1024 * 1024, End: 8*1024*1024 - 1, Downloaded: 0, Done: false},
					},
				})
			}
			return &types.DownloadResult{
				FinalPath:    "/tmp/downloads/tool-linux-amd64.tar.gz",
				BytesWritten: 8 * 1024 * 1024,
				DurationMs:   250,
				AvgSpeedMBps: 32.0,
				RouteUsed:    "Direct",
				Verify: types.VerifyResult{
					Passed:         true,
					Algo:           types.HashSHA256,
					ExpectedHex:    expectedSHA,
					ActualHex:      expectedSHA,
					ActualSHA256:   expectedSHA,
					VerifiedSource: "GitHub Release Digest",
				},
			}, nil
		},
	}

	m = NewModel(config.DefaultConfig(), eng, nil, "https://github.com/org/tool/releases/download/v1.0.0/tool-linux-amd64.tar.gz")

	// Resolve first via Enter.
	_, resCmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	drainCmd(t, m, resCmd, 16)

	// Press 'd' in Resolve panel to jump straight to Download & start segmented transfer!
	_, dlCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	if m.ActiveTab() != TabDownload {
		t.Fatalf("pressing 'd' did not jump to TabDownload; got %v", m.ActiveTab())
	}

	// Step through stream events so we inspect both the mid-flight chunk matrix and final verdict.
	curr := dlCmd
	for i := 0; i < 16 && curr != nil; i++ {
		msg := curr()
		_, curr = m.Update(msg)
		v := m.View()
		if strings.Contains(v, "#00") && strings.Contains(v, "#02") {
			progressObserved = true
		}
	}

	if !progressObserved {
		t.Fatalf("expected chunk progress matrix (#00..#03) to be rendered during download")
	}

	finalView := m.View()
	for _, want := range []string{
		"VERIFIED PASS · SHA-256 MATCHED",
		"/tmp/downloads/tool-linux-amd64.tar.gz",
		expectedSHA,
		"#00",
		"#03",
	} {
		if !strings.Contains(finalView, want) {
			t.Fatalf("Download pass View() missing %q:\n%s", want, finalView)
		}
	}
}

func TestTUIDownloadHashMismatchRedAlertInterception(t *testing.T) {
	expectedSHA := strings.Repeat("aa", 32)
	poisonedSHA := strings.Repeat("ff", 32)
	quarantineFile := "/tmp/downloads/.cory-quarantine/app.tar.gz.part.1700000000"
	forensicsFile := quarantineFile + ".forensics.json"

	eng := &fakeEngine{
		downloadFn: func(_ context.Context, opts types.DownloadOptions) (*types.DownloadResult, error) {
			if opts.ProgressFn != nil {
				opts.ProgressFn(types.DownloadProgress{
					Phase:           types.PhaseQuarantined,
					FileName:        "app.tar.gz",
					DownloadedBytes: 4096,
					TotalBytes:      4096,
					RouteUsed:       "Untrusted Public Mirror",
				})
			}
			return &types.DownloadResult{
				RouteUsed: "Untrusted Public Mirror",
				Verify: types.VerifyResult{
					Passed:          false,
					Algo:            types.HashSHA256,
					ExpectedHex:     expectedSHA,
					ActualHex:       poisonedSHA,
					ActualSHA256:    poisonedSHA,
					QuarantinedPath: quarantineFile,
					ForensicsPath:   forensicsFile,
				},
			}, types.ErrHashMismatch
		},
	}

	m := NewModel(config.DefaultConfig(), eng, nil, "https://example.com/app.tar.gz")
	// Switch to Tab [3] Download and press Enter.
	_, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'3'}})
	_, dlCmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	drainCmd(t, m, dlCmd, 16)

	view := m.View()
	for _, want := range []string{
		"RED ALERT · HASH MISMATCH INTERCEPTED",
		".cory-quarantine",
		quarantineFile,
		forensicsFile,
		expectedSHA,
		poisonedSHA,
	} {
		if !strings.Contains(view, want) {
			t.Fatalf("Red Alert View() missing %q:\n%s", want, view)
		}
	}
}

func TestTUIConfigPanelRedactionAndWARPStatus(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ProxyURL = "http://alice:myTopSecret99@proxy.example.com:8080"
	cfg.Concurrency = 16

	eng := &fakeEngine{
		warpAddr:   "127.0.0.1:40000",
		warpOnline: true,
	}

	m := NewModel(cfg, eng, nil, "https://example.com/file.bin")

	// Tab cycle to Tab [4] Config (0 -> 1 -> 2 -> 3).
	for i := 0; i < 3; i++ {
		_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyTab})
		drainCmd(t, m, cmd, 8)
	}
	if m.ActiveTab() != TabConfig {
		t.Fatalf("expected TabConfig after 3 Tab presses, got %v", m.ActiveTab())
	}

	view := m.View()
	if strings.Contains(view, "myTopSecret99") {
		t.Fatalf("Config View() leaked plaintext proxy password:\n%s", view)
	}
	for _, want := range []string{
		"http://alice:***@proxy.example.com:8080",
		"ONLINE (socks5://127.0.0.1:40000)",
		"16 线程",
		"ENFORCED",
		"HuggingFace Mirror",
	} {
		if !strings.Contains(view, want) {
			t.Fatalf("Config View() missing %q:\n%s", want, view)
		}
	}
}
