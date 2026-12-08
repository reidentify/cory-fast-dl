package types

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRedactedProxyURLAndRedactURL(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "empty",
			in:   "",
			want: "",
		},
		{
			name: "warp_no_credentials",
			in:   "socks5://127.0.0.1:40000",
			want: "socks5://127.0.0.1:40000",
		},
		{
			name: "socks5_user_and_password",
			in:   "socks5://cory:SuperS3cret!@127.0.0.1:1080",
			want: "socks5://cory:***@127.0.0.1:1080",
		},
		{
			name: "http_user_and_encoded_password",
			in:   "http://admin:p%40ss%3A123@proxy.example.com:8080",
			want: "http://admin:***@proxy.example.com:8080",
		},
		{
			name: "password_only_empty_user",
			in:   "socks5://:onlypass@127.0.0.1:1080",
			want: "socks5://:***@127.0.0.1:1080",
		},
		{
			name: "username_only_no_password",
			in:   "http://readonly@127.0.0.1:8080",
			want: "http://readonly@127.0.0.1:8080",
		},
		{
			name: "malformed_unescaped_at_in_password",
			in:   "socks5://alice:my@raw@secret@127.0.0.1:1080",
			want: "socks5://alice:***@127.0.0.1:1080",
		},
		{
			name: "bare_host_port_with_credentials",
			in:   "bob:topsecret@127.0.0.1:7890",
			want: "bob:***@127.0.0.1:7890",
		},
		{
			name: "sensitive_query_tokens",
			in:   "https://mirror.example.com/file.tar.gz?version=1&token=mySecretToken&secret=xyz#frag",
			want: "https://mirror.example.com/file.tar.gz?version=1&token=***&secret=***#frag",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rc := RouteConfig{
				ID:       "r1",
				Name:     "Test Route",
				Kind:     RouteProxy,
				ProxyURL: tc.in,
			}
			got := rc.RedactedProxyURL()
			if got != tc.want {
				t.Fatalf("RedactedProxyURL(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRouteConfigJSONRedactionPreservesRuntimeDialCredentials(t *testing.T) {
	rawSecret := "UltraSecretProxyPass99!"
	rawProxy := "socks5://operator:" + rawSecret + "@10.0.0.2:1080"

	route := RouteConfig{
		ID:       "custom-socks",
		Name:     "Operator SOCKS5",
		Kind:     RouteProxy,
		ProxyURL: rawProxy,
	}

	report := BenchReport{
		TargetURL:  "https://github.com/cli/cli/releases/download/v2.60.0/gh_2.60.0_linux_amd64.tar.gz",
		ProbeBytes: DefaultProbeBytes,
		Results: []BenchResult{
			{
				Route:           route,
				Reachable:       true,
				StatusCode:      206,
				LatencyMedianMs: 42.5,
				JitterMs:        3.1,
				ThroughputMBps:  28.4,
				SuccessRate:     1.0,
				Score:           94.2,
				Recommended:     true,
			},
		},
		BestRoute: &route,
		TestedAt:  time.Now().UTC(),
	}

	// Runtime in-memory field MUST stay intact for golang.org/x/net/proxy dialer.
	if route.ProxyURL != rawProxy {
		t.Fatalf("runtime ProxyURL mutated: got %q, want %q", route.ProxyURL, rawProxy)
	}

	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("json.Marshal(BenchReport) error: %v", err)
	}
	jsonStr := string(encoded)
	if strings.Contains(jsonStr, rawSecret) {
		t.Fatalf("SECURITY FAILURE: serialized BenchReport leaked raw proxy password: %s", jsonStr)
	}
	if !strings.Contains(jsonStr, "socks5://operator:***@10.0.0.2:1080") {
		t.Fatalf("expected redacted proxy URL in JSON output, got: %s", jsonStr)
	}

	// Verify json.Unmarshal into RouteConfig still accepts full runtime credentials from internal callers.
	var decodedRoute RouteConfig
	if err := json.Unmarshal([]byte(`{"id":"p1","name":"P1","kind":"proxy","proxy_url":"`+rawProxy+`"}`), &decodedRoute); err != nil {
		t.Fatalf("json.Unmarshal(RouteConfig) error: %v", err)
	}
	if decodedRoute.ProxyURL != rawProxy {
		t.Fatalf("json.Unmarshal did not preserve runtime ProxyURL: got %q, want %q", decodedRoute.ProxyURL, rawProxy)
	}
}

func TestDownloadOptionsMarshalIgnoresProgressFn(t *testing.T) {
	opts := DefaultDownloadOptions("cli/cli")
	opts.ProgressFn = func(DownloadProgress) {}
	opts.Route = &RouteConfig{
		ID:       "p1",
		Name:     "Proxy",
		Kind:     RouteProxy,
		ProxyURL: "http://user:secret123@127.0.0.1:7890",
	}

	raw, err := json.Marshal(opts)
	if err != nil {
		t.Fatalf("json.Marshal(DownloadOptions) with ProgressFn failed: %v", err)
	}
	if strings.Contains(string(raw), "secret123") {
		t.Fatalf("DownloadOptions JSON leaked proxy password: %s", string(raw))
	}
}

func TestExitCodeForError(t *testing.T) {
	if got := ExitCodeForError(nil); got != ExitOK {
		t.Fatalf("nil error exit code = %d, want %d", got, ExitOK)
	}
	if got := ExitCodeForError(fmt.Errorf("apkpure gate: %w", ErrHumanVerificationRequired)); got != ExitHumanChallenge {
		t.Fatalf("human challenge exit code = %d, want %d", got, ExitHumanChallenge)
	}
	if got := ExitCodeForError(fmt.Errorf("poisoned mirror: %w", ErrHashMismatch)); got != ExitHashMismatch {
		t.Fatalf("hash mismatch exit code = %d, want %d", got, ExitHashMismatch)
	}
	if got := ExitCodeForError(fmt.Errorf("no upstream digest: %w", ErrMissingTrustedChecksum)); got != ExitUnverifiedBlocked {
		t.Fatalf("missing checksum exit code = %d, want %d", got, ExitUnverifiedBlocked)
	}
	if got := ExitCodeForError(errors.New("network timeout")); got != ExitGeneralErr {
		t.Fatalf("general error exit code = %d, want %d", got, ExitGeneralErr)
	}
}

func TestChecksumSpecTrustAndParsing(t *testing.T) {
	untrustedMirrorHash := ChecksumSpec{
		Algo:          HashSHA256,
		ExpectedHex:   strings.Repeat("a", 64),
		SourceURL:     "https://untrusted-mirror.example.com/SHA256SUMS",
		TrustedOrigin: false,
		FromFlag:      false,
	}
	if untrustedMirrorHash.IsTrusted() {
		t.Fatal("untrusted mirror checksum must NOT be accepted as trusted")
	}

	parsed, err := ParseChecksumFlag("SHA256:" + strings.Repeat("A", 64))
	if err != nil {
		t.Fatalf("ParseChecksumFlag valid sha256 error: %v", err)
	}
	if !parsed.IsTrusted() || !parsed.FromFlag || parsed.Algo != HashSHA256 {
		t.Fatalf("unexpected parsed ChecksumSpec: %+v", parsed)
	}
	if parsed.NormalizedHex() != strings.Repeat("a", 64) {
		t.Fatalf("expected normalized lowercase hex, got %q", parsed.NormalizedHex())
	}

	bareMD5, err := ParseChecksumFlag(strings.Repeat("f", 32))
	if err != nil || bareMD5.Algo != HashMD5 {
		t.Fatalf("bare 32-char MD5 parse failed: spec=%+v err=%v", bareMD5, err)
	}

	if _, err := ParseChecksumFlag("crc32:12345678"); err == nil {
		t.Fatal("expected unsupported algorithm error")
	}
}

func TestMirrorRuleRewriteURL(t *testing.T) {
	hfRule := MirrorRule{
		Name:        "hf-mirror",
		MatchHost:   "huggingface.co",
		RewriteMode: RewriteModeReplaceHost,
		Endpoint:    "https://hf-mirror.com",
	}
	gotHF, ok := hfRule.RewriteURL("https://huggingface.co/Qwen/Qwen2.5-7B/resolve/main/model.safetensors?download=true")
	if !ok || gotHF != "https://hf-mirror.com/Qwen/Qwen2.5-7B/resolve/main/model.safetensors?download=true" {
		t.Fatalf("HuggingFace rewrite mismatch: ok=%v got=%q", ok, gotHF)
	}

	tunaFDroid := MirrorRule{
		Name:        "TUNA F-Droid",
		MatchHost:   "f-droid.org",
		RewriteMode: RewriteModeReplaceHost,
		Endpoint:    "https://mirrors.tuna.tsinghua.edu.cn/fdroid/repo",
	}
	gotFDroid, ok := tunaFDroid.RewriteURL("https://f-droid.org/repo/org.fdroid.fdroid_1021051.apk")
	if !ok || gotFDroid != "https://mirrors.tuna.tsinghua.edu.cn/fdroid/repo/org.fdroid.fdroid_1021051.apk" {
		t.Fatalf("F-Droid TUNA rewrite mismatch: ok=%v got=%q", ok, gotFDroid)
	}

	ghPrefix := MirrorRule{
		Name:        "Custom GH Prefix",
		MatchHost:   "github.com",
		RewriteMode: RewriteModePrefix,
		Endpoint:    "https://gh-accel.example.dev/",
	}
	gotGH, ok := ghPrefix.RewriteURL("https://github.com/junegunn/fzf/releases/download/v0.60.0/fzf-0.60.0-linux_amd64.tar.gz")
	if !ok || gotGH != "https://gh-accel.example.dev/https://github.com/junegunn/fzf/releases/download/v0.60.0/fzf-0.60.0-linux_amd64.tar.gz" {
		t.Fatalf("GitHub prefix rewrite mismatch: ok=%v got=%q", ok, gotGH)
	}

	disabledTemplate := MirrorRule{
		Name:        "GH Template",
		MatchHost:   "github.com",
		RewriteMode: RewriteModePrefix,
		Endpoint:    "",
		Disabled:    true,
	}
	if _, ok := disabledTemplate.RewriteURL("https://github.com/cli/cli/releases/download/v1/a.zip"); ok {
		t.Fatal("disabled template rule must not rewrite URLs")
	}
}

// Compile-time check that Engine contract signatures match project specification.
type mockEngine struct{}

func (mockEngine) Resolve(context.Context, ResolveRequest) (*ResolveResult, error) {
	return nil, nil
}
func (mockEngine) Bench(context.Context, BenchOptions) (*BenchReport, error) {
	return nil, nil
}
func (mockEngine) Download(context.Context, DownloadOptions) (*DownloadResult, error) {
	return nil, nil
}
func (mockEngine) VerifyFile(context.Context, string, ChecksumSpec) (*VerifyResult, error) {
	return nil, nil
}
func (mockEngine) DetectWARP(context.Context) (string, bool) {
	return "", false
}

var _ Engine = mockEngine{}
