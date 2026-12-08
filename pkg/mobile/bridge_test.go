package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/reidentify/cory-fast-dl/pkg/config"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

type stubMobileEngine struct {
	tamperDownload bool
}

func (s *stubMobileEngine) Resolve(ctx context.Context, req types.ResolveRequest) (*types.ResolveResult, error) {
	return &types.ResolveResult{
		Input:        req.Input,
		Source:       types.SourceGitHubRelease,
		FileName:     "cory-android-arm64.tar.gz",
		FileSize:     4096,
		AcceptRanges: true,
		OriginURL:    "https://github.com/reidentify/cory-fast-dl/releases/download/v0.1.0/cory-android-arm64.tar.gz",
		Candidates: []types.LinkCandidate{
			{
				Kind:     types.CandidateProxy,
				Name:     "Mobile Proxy",
				URL:      "https://github.com/reidentify/cory-fast-dl/releases/download/v0.1.0/cory-android-arm64.tar.gz",
				ViaProxy: req.PreferredProxy,
			},
		},
		Checksum: &types.ChecksumSpec{
			Algo:          types.HashSHA256,
			ExpectedHex:   strings.Repeat("e", 64),
			TrustedOrigin: true,
		},
		ResolvedAt: time.Now().UTC(),
	}, nil
}

func (s *stubMobileEngine) Bench(ctx context.Context, opts types.BenchOptions) (*types.BenchReport, error) {
	results := make([]types.BenchResult, 0, len(opts.Routes))
	for i, rt := range opts.Routes {
		results = append(results, types.BenchResult{
			Route:           rt,
			Reachable:       true,
			StatusCode:      http.StatusPartialContent,
			LatencyMedianMs: 25.0 + float64(i*4),
			ThroughputMBps:  20.0,
			Score:           88.0,
			Recommended:     i == 0,
		})
	}
	var best *types.RouteConfig
	if len(opts.Routes) > 0 {
		rc := opts.Routes[0]
		best = &rc
	}
	return &types.BenchReport{
		TargetURL:  opts.TargetURL,
		ProbeBytes: opts.ProbeBytes,
		Results:    results,
		BestRoute:  best,
		TestedAt:   time.Now().UTC(),
	}, nil
}

func (s *stubMobileEngine) Download(ctx context.Context, opts types.DownloadOptions) (*types.DownloadResult, error) {
	if opts.ProgressFn != nil {
		opts.ProgressFn(types.DownloadProgress{
			Phase:           types.PhaseDownloading,
			FileName:        "cory-android-arm64.tar.gz",
			DownloadedBytes: 2048,
			TotalBytes:      4096,
			SpeedMBps:       19.5,
			RouteUsed:       "socks5://mobileUser:secretMobPass@127.0.0.1:7890",
			Chunks: []types.ChunkState{
				{Index: 0, Start: 0, End: 2047, Downloaded: 2048, Done: true},
				{Index: 1, Start: 2048, End: 4095, Downloaded: 0, Done: false},
			},
		})
	}

	if s.tamperDownload {
		return &types.DownloadResult{
			Resolve: types.ResolveResult{
				Input:    opts.Input,
				FileName: "cory-android-arm64.tar.gz",
			},
			BytesWritten: 4096,
			Verify: types.VerifyResult{
				Passed:          false,
				Algo:            types.HashSHA256,
				ExpectedHex:     strings.Repeat("e", 64),
				ActualHex:       strings.Repeat("f", 64),
				ActualSHA256:    strings.Repeat("f", 64),
				QuarantinedPath: "/data/user/0/app/.cory-quarantine/cory-android-arm64.tar.gz.part",
			},
		}, types.ErrHashMismatch
	}

	digest := strings.Repeat("e", 64)
	return &types.DownloadResult{
		Resolve: types.ResolveResult{
			Input:    opts.Input,
			FileName: "cory-android-arm64.tar.gz",
		},
		FinalPath:    "/data/user/0/app/files/cory-android-arm64.tar.gz",
		BytesWritten: 4096,
		AvgSpeedMBps: 21.0,
		RouteUsed:    "socks5://mobileUser:secretMobPass@127.0.0.1:7890",
		Verify: types.VerifyResult{
			Passed:       true,
			Algo:         types.HashSHA256,
			ExpectedHex:  digest,
			ActualHex:    digest,
			ActualSHA256: digest,
		},
	}, nil
}

func (s *stubMobileEngine) VerifyFile(ctx context.Context, filePath string, expected types.ChecksumSpec) (*types.VerifyResult, error) {
	if strings.Contains(filePath, "bad") {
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
}

func (s *stubMobileEngine) DetectWARP(ctx context.Context) (string, bool) {
	return "127.0.0.1:40000", true
}

type captureListener struct {
	mu      sync.Mutex
	updates []string
}

func (c *captureListener) OnProgress(progressJSON string) {
	c.mu.Lock()
	c.updates = append(c.updates, progressJSON)
	c.mu.Unlock()
}

func TestBridgeGomobileSignatureCompatibility(t *testing.T) {
	// Verify every exported method on *Bridge uses strictly gomobile-compatible types:
	// string, int, bool, []byte, error, or ProgressListener.
	bt := reflect.TypeOf(&Bridge{})
	errorType := reflect.TypeOf((*error)(nil)).Elem()
	listenerType := reflect.TypeOf((*ProgressListener)(nil)).Elem()
	byteSliceType := reflect.TypeOf([]byte(nil))

	isAllowed := func(typ reflect.Type) bool {
		switch typ.Kind() {
		case reflect.String, reflect.Int, reflect.Int64, reflect.Int32, reflect.Bool, reflect.Float64:
			return true
		}
		return typ == errorType || typ == listenerType || typ == byteSliceType
	}

	for i := 0; i < bt.NumMethod(); i++ {
		m := bt.Method(i)
		mt := m.Type
		// Index 0 is the receiver *Bridge.
		for p := 1; p < mt.NumIn(); p++ {
			inType := mt.In(p)
			if !isAllowed(inType) {
				t.Errorf("Bridge.%s parameter %d has non-gomobile type %v", m.Name, p, inType)
			}
		}
		for r := 0; r < mt.NumOut(); r++ {
			outType := mt.Out(r)
			if !isAllowed(outType) {
				t.Errorf("Bridge.%s return %d has non-gomobile type %v", m.Name, r, outType)
			}
		}
	}
}

func TestBridgeResolveBenchDownloadVerifyAndGateway(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ProxyURL = "socks5://mobileUser:secretMobPass@127.0.0.1:7890"

	eng := &stubMobileEngine{}
	bridge := NewBridgeWithConfig(cfg, eng)
	bridge.SetTimeoutSeconds(10)

	// 1. Config redaction & update
	cfgJSON, err := bridge.GetConfigJSON()
	if err != nil {
		t.Fatalf("GetConfigJSON failed: %v", err)
	}
	if strings.Contains(cfgJSON, "secretMobPass") {
		t.Fatalf("GetConfigJSON leaked password: %s", cfgJSON)
	}
	updatedCfg, err := bridge.UpdateConfigJSON(`{"concurrency":12,"proxy_url":"socks5://mobileUser:***@127.0.0.1:7890"}`)
	if err != nil {
		t.Fatalf("UpdateConfigJSON failed: %v", err)
	}
	if !strings.Contains(updatedCfg, `"concurrency":12`) {
		t.Fatalf("expected concurrency 12 in updated config: %s", updatedCfg)
	}

	// 2. ResolveJSON
	resJSON, err := bridge.ResolveJSON("reidentify/cory-fast-dl@latest")
	if err != nil {
		t.Fatalf("ResolveJSON failed: %v", err)
	}
	if strings.Contains(resJSON, "secretMobPass") {
		t.Fatalf("ResolveJSON leaked proxy password: %s", resJSON)
	}
	var res types.ResolveResult
	if err := json.Unmarshal([]byte(resJSON), &res); err != nil || res.FileName == "" {
		t.Fatalf("invalid ResolveResult JSON: err=%v res=%+v", err, res)
	}

	// 3. BenchJSON
	benchJSON, err := bridge.BenchJSON("https://huggingface.co/model/weights.bin")
	if err != nil {
		t.Fatalf("BenchJSON failed: %v", err)
	}
	if strings.Contains(benchJSON, "secretMobPass") {
		t.Fatalf("BenchJSON leaked proxy password: %s", benchJSON)
	}
	var report types.BenchReport
	if err := json.Unmarshal([]byte(benchJSON), &report); err != nil || len(report.Results) < 3 {
		t.Fatalf("unexpected BenchReport: err=%v count=%d", err, len(report.Results))
	}

	// 4. DownloadJSON with ProgressListener
	listener := &captureListener{}
	bridge.SetProgressListener(listener)
	dlJSON, err := bridge.DownloadJSON(`{"input":"reidentify/cory-fast-dl@latest","concurrency":4}`)
	if err != nil {
		t.Fatalf("DownloadJSON failed: %v", err)
	}
	if strings.Contains(dlJSON, "secretMobPass") {
		t.Fatalf("DownloadJSON leaked proxy password: %s", dlJSON)
	}
	listener.mu.Lock()
	progCount := len(listener.updates)
	firstProg := ""
	if progCount > 0 {
		firstProg = listener.updates[0]
	}
	listener.mu.Unlock()
	if progCount == 0 || strings.Contains(firstProg, "secretMobPass") {
		t.Fatalf("progress updates missing or leaked secret: count=%d first=%s", progCount, firstProg)
	}

	// 5. Tampered download returns both forensic JSON and ErrHashMismatch
	eng.tamperDownload = true
	tamperJSON, err := bridge.DownloadJSON("https://mirror.example/bad.apk")
	if !errors.Is(err, types.ErrHashMismatch) {
		t.Fatalf("expected ErrHashMismatch, got %v", err)
	}
	if !strings.Contains(tamperJSON, ".cory-quarantine") {
		t.Fatalf("expected forensic quarantine JSON even on ErrHashMismatch, got %s", tamperJSON)
	}

	// 6. VerifyFileJSON pass & mismatch
	digest := strings.Repeat("a", 64)
	vPassJSON, err := bridge.VerifyFileJSON("/sdcard/Download/good.apk", "sha256:"+digest)
	if err != nil || !strings.Contains(vPassJSON, `"passed":true`) {
		t.Fatalf("VerifyFileJSON pass unexpected: err=%v json=%s", err, vPassJSON)
	}
	vFailJSON, err := bridge.VerifyFileJSON("/sdcard/Download/bad.apk", digest)
	if !errors.Is(err, types.ErrHashMismatch) || !strings.Contains(vFailJSON, `"passed":false`) {
		t.Fatalf("VerifyFileJSON mismatch unexpected: err=%v json=%s", err, vFailJSON)
	}

	// 7. StartLocalGateway & stream real bytes through mobile gateway
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("mobile-gateway-payload-ok"))
	}))
	defer upstream.Close()

	gwBase, err := bridge.StartLocalGateway("127.0.0.1:0", "mob-tok-1")
	if err != nil {
		t.Fatalf("StartLocalGateway failed: %v", err)
	}
	defer func() {
		_ = bridge.StopLocalGateway()
	}()
	if !bridge.IsGatewayRunning() || bridge.GatewayURL() != gwBase {
		t.Fatalf("gateway state mismatch: running=%v url=%q", bridge.IsGatewayRunning(), bridge.GatewayURL())
	}

	gwReq, _ := http.NewRequest(http.MethodGet, gwBase+"/api/gateway?route=direct&url="+url.QueryEscape(upstream.URL+"/pkg.apk"), nil)
	gwReq.Header.Set("X-Cory-Token", "mob-tok-1")
	gwResp, err := http.DefaultClient.Do(gwReq)
	if err != nil {
		t.Fatalf("mobile local gateway fetch failed: %v", err)
	}
	gwBytes, _ := io.ReadAll(gwResp.Body)
	_ = gwResp.Body.Close()
	if gwResp.StatusCode != http.StatusOK || string(gwBytes) != "mobile-gateway-payload-ok" {
		t.Fatalf("mobile gateway status=%d body=%q", gwResp.StatusCode, string(gwBytes))
	}

	if err := bridge.StopLocalGateway(); err != nil {
		t.Fatalf("StopLocalGateway failed: %v", err)
	}
	if bridge.IsGatewayRunning() {
		t.Fatalf("expected gateway stopped")
	}
}
