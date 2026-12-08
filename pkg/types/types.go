// Package types defines the frozen public data structures, sentinel errors,
// exit codes, and core Engine contract for cory-fast-dl ("Single-Core Multi-Shell").
//
// All shells (CLI, Bubble Tea TUI, Zero-CDN Web GUI/PWA, and 5-platform wrappers)
// communicate exclusively through these types and the Engine interface.
package types

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// Default operational constants shared across Core Engine, CLI, TUI, and GUI.
const (
	DefaultConcurrency         = 8
	DefaultChunkSize     int64 = 4 * 1024 * 1024 // 4 MiB
	DefaultProbeBytes    int64 = 1 * 1024 * 1024 // 1 MiB (within 1MB~2MB range)
	DefaultLatencySample       = 3
	DefaultBenchTimeout        = 15 * time.Second
	QuarantineDirName          = ".cory-quarantine"
)

// Standard process exit codes for deterministic CLI & CI automation.
const (
	ExitOK                = 0
	ExitGeneralErr        = 1
	ExitHumanChallenge    = 2
	ExitHashMismatch      = 3
	ExitUnverifiedBlocked = 4
)

// Sentinel errors returned by Engine implementations.
var (
	// ErrHumanVerificationRequired indicates the upstream site presented a CAPTCHA,
	// Cloudflare Turnstile, or anti-bot challenge. Automated bypass is strictly forbidden.
	ErrHumanVerificationRequired = errors.New("human verification required: automated challenge bypass is prohibited by compliance policy")

	// ErrHashMismatch indicates the downloaded payload failed cryptographic digest verification.
	ErrHashMismatch = errors.New("checksum verification failed: cryptographic hash mismatch")

	// ErrMissingTrustedChecksum indicates no trusted checksum anchor could be established
	// while mandatory verification is enforced (AllowUnverified == false).
	ErrMissingTrustedChecksum = errors.New("missing trusted checksum: blocked by mandatory verification policy")
)

// ExitCodeForError maps an operational error to its standard CLI exit code.
func ExitCodeForError(err error) int {
	if err == nil {
		return ExitOK
	}
	switch {
	case errors.Is(err, ErrHumanVerificationRequired):
		return ExitHumanChallenge
	case errors.Is(err, ErrHashMismatch):
		return ExitHashMismatch
	case errors.Is(err, ErrMissingTrustedChecksum):
		return ExitUnverifiedBlocked
	default:
		return ExitGeneralErr
	}
}

// SourceKind identifies the upstream repository or origin category.
type SourceKind string

const (
	SourceGitHubRelease SourceKind = "github_release"
	SourceGitHubRaw     SourceKind = "github_raw"
	SourceAPKPure       SourceKind = "apkpure"
	SourceFDroid        SourceKind = "fdroid"
	SourceHuggingFace   SourceKind = "huggingface"
	SourceGenericHTTPS  SourceKind = "generic_https"
)

func (s SourceKind) String() string {
	return string(s)
}

// HashAlgo enumerates supported cryptographic and legacy digest algorithms.
type HashAlgo string

const (
	HashSHA256 HashAlgo = "sha256"
	HashSHA512 HashAlgo = "sha512"
	HashMD5    HashAlgo = "md5"
)

func (h HashAlgo) String() string {
	return string(h)
}

// Valid reports whether the hash algorithm is supported by the verifier.
func (h HashAlgo) Valid() bool {
	switch h {
	case HashSHA256, HashSHA512, HashMD5:
		return true
	default:
		return false
	}
}

// ChecksumSpec captures an expected file digest and its provenance trust anchor.
//
// Security invariant: Mirrors must NEVER supply ChecksumSpec anchors. A ChecksumSpec
// is considered authoritative only when TrustedOrigin || FromFlag is true.
type ChecksumSpec struct {
	Algo          HashAlgo `json:"algo"`
	ExpectedHex   string   `json:"expected_hex"`
	SourceURL     string   `json:"source_url,omitempty"`
	TrustedOrigin bool     `json:"trusted_origin"`
	FromFlag      bool     `json:"from_flag"`
}

// NormalizedHex returns the trimmed lowercase hexadecimal digest string.
func (c ChecksumSpec) NormalizedHex() string {
	return strings.ToLower(strings.TrimSpace(c.ExpectedHex))
}

// IsTrusted reports whether the checksum comes from an official origin or explicit user input
// and contains a valid non-empty hexadecimal digest.
func (c ChecksumSpec) IsTrusted() bool {
	if !c.TrustedOrigin && !c.FromFlag {
		return false
	}
	if !c.Algo.Valid() {
		return false
	}
	norm := c.NormalizedHex()
	if norm == "" {
		return false
	}
	_, err := hex.DecodeString(norm)
	return err == nil
}

// ParseChecksumFlag parses a user-supplied checksum expression such as
// "sha256:e3b0c442...", "sha512:...", "md5:...", or a bare 64/128/32-char hex string.
func ParseChecksumFlag(raw string) (*ChecksumSpec, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty checksum value")
	}

	var algo HashAlgo
	var digest string

	if idx := strings.IndexByte(s, ':'); idx > 0 {
		algo = HashAlgo(strings.ToLower(strings.TrimSpace(s[:idx])))
		digest = strings.ToLower(strings.TrimSpace(s[idx+1:]))
	} else {
		digest = strings.ToLower(s)
		switch len(digest) {
		case 64:
			algo = HashSHA256
		case 128:
			algo = HashSHA512
		case 32:
			algo = HashMD5
		default:
			return nil, fmt.Errorf("cannot infer hash algorithm from %d-char hex digest; use algo:hex format", len(digest))
		}
	}

	if !algo.Valid() {
		return nil, fmt.Errorf("unsupported hash algorithm %q (supported: sha256, sha512, md5)", algo)
	}
	expectedLen := map[HashAlgo]int{
		HashSHA256: 64,
		HashSHA512: 128,
		HashMD5:    32,
	}[algo]
	if len(digest) != expectedLen {
		return nil, fmt.Errorf("invalid %s hex length: got %d, want %d", algo, len(digest), expectedLen)
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return nil, fmt.Errorf("invalid %s hex string: %w", algo, err)
	}

	return &ChecksumSpec{
		Algo:          algo,
		ExpectedHex:   digest,
		TrustedOrigin: true,
		FromFlag:      true,
	}, nil
}

// Standard bot/human challenge classification identifiers.
const (
	ChallengeCloudflareTurnstile = "cloudflare-turnstile"
	ChallengeCaptcha             = "captcha"
	ChallengeHTTP403             = "http-403-challenge"
)

// BotChallengeWarning records a detected anti-bot or human verification gate
// along with zero-bypass compliance messaging and any automatic compliant fallback source.
type BotChallengeWarning struct {
	Site           string `json:"site"`                      // e.g. "APKPure"
	TriggerURL     string `json:"trigger_url,omitempty"`     // Original URL that triggered the gate
	StatusCode     int    `json:"status_code,omitempty"`     // HTTP status code (e.g. 403, 503)
	ChallengeType  string `json:"challenge_type"`            // "cloudflare-turnstile" | "captcha" | "http-403-challenge"
	Message        string `json:"message"`                   // Compliance notice & user action hint
	FallbackSource string `json:"fallback_source,omitempty"` // e.g. "F-Droid" or "Official GitHub Release"
	FallbackURL    string `json:"fallback_url,omitempty"`    // Compliant fallback URL if automatically resolved
}

func (w BotChallengeWarning) String() string {
	if w.FallbackURL != "" {
		return fmt.Sprintf("[%s] detected %s (%s); fallback -> %s (%s)",
			w.Site, w.ChallengeType, w.Message, w.FallbackSource, w.FallbackURL)
	}
	return fmt.Sprintf("[%s] detected %s: %s", w.Site, w.ChallengeType, w.Message)
}

// Mirror rewrite strategy constants.
const (
	RewriteModePrefix      = "prefix"
	RewriteModeReplaceHost = "replace_host"
)

// MirrorRule defines a transparent URL rewrite rule for public or user-configured mirrors.
// Aliased in pkg/config as config.MirrorRule for zero-conversion interoperability.
type MirrorRule struct {
	Name        string `json:"name"`
	MatchHost   string `json:"match_host"`            // e.g. "github.com", "huggingface.co", "f-droid.org"
	RewriteMode string `json:"rewrite_mode"`          // "prefix" | "replace_host"
	Endpoint    string `json:"endpoint"`              // e.g. "https://hf-mirror.com"
	Disabled    bool   `json:"disabled"`              // When true, rule is stored as an inactive template
	Description string `json:"description,omitempty"` // Human-readable usage note
}

// IsEnabled reports whether the mirror rule is active and configured with a non-empty endpoint.
func (m MirrorRule) IsEnabled() bool {
	return !m.Disabled && strings.TrimSpace(m.Endpoint) != "" && strings.TrimSpace(m.MatchHost) != ""
}

// MatchesHost checks whether host (with or without port) matches m.MatchHost case-insensitively.
func (m MirrorRule) MatchesHost(host string) bool {
	want := strings.ToLower(strings.TrimSpace(m.MatchHost))
	if want == "" {
		return false
	}
	got := strings.ToLower(strings.TrimSpace(host))
	if _, _, wantErr := net.SplitHostPort(want); wantErr == nil {
		return got == want
	}
	if h, _, err := net.SplitHostPort(got); err == nil {
		got = h
	}
	return got == want
}

// RewriteURL applies the mirror rule to rawURL if the rule is enabled and matches rawURL's host.
// Returns the rewritten URL and true when applied, or ("", false) otherwise.
func (m MirrorRule) RewriteURL(rawURL string) (string, bool) {
	if !m.IsEnabled() {
		return "", false
	}
	orig, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || orig.Scheme == "" || orig.Host == "" {
		return "", false
	}
	if !m.MatchesHost(orig.Host) {
		return "", false
	}

	endpointRaw := strings.TrimRight(strings.TrimSpace(m.Endpoint), "/")
	switch strings.ToLower(strings.TrimSpace(m.RewriteMode)) {
	case RewriteModePrefix:
		return endpointRaw + "/" + strings.TrimSpace(rawURL), true

	case RewriteModeReplaceHost:
		ep, err := url.Parse(endpointRaw)
		if err != nil || ep.Scheme == "" || ep.Host == "" {
			return "", false
		}
		out := *orig
		out.Scheme = ep.Scheme
		out.Host = ep.Host

		epPath := strings.TrimRight(ep.Path, "/")
		origPath := orig.Path
		if !strings.HasPrefix(origPath, "/") {
			origPath = "/" + origPath
		}
		if epPath != "" {
			// Avoid duplicating overlapping trailing path segment (e.g. "/fdroid/repo" + "/repo/app.apk").
			lastSlash := strings.LastIndexByte(epPath, '/')
			if lastSlash >= 0 {
				tailSeg := epPath[lastSlash:] // e.g. "/repo"
				if tailSeg != "/" && (origPath == tailSeg || strings.HasPrefix(origPath, tailSeg+"/")) {
					origPath = strings.TrimPrefix(origPath, tailSeg)
				}
			}
			out.Path = epPath + origPath
			out.RawPath = ""
		}
		return out.String(), true

	default:
		return "", false
	}
}

// Candidate link kind constants for LinkCandidate.Kind.
const (
	CandidateOrigin = "origin"
	CandidateMirror = "mirror"
	CandidateProxy  = "proxy"
	CandidateWARP   = "warp"
)

// ResolveRequest describes user input and environment hints for resolving direct download matrices.
type ResolveRequest struct {
	Input          string       `json:"input"`
	OS             string       `json:"os,omitempty"`
	Arch           string       `json:"arch,omitempty"`
	AssetFilter    string       `json:"asset_filter,omitempty"`
	PreferredProxy string       `json:"preferred_proxy,omitempty"`
	UseWARP        bool         `json:"use_warp,omitempty"`
	Mirrors        []MirrorRule `json:"mirrors,omitempty"`
}

// LinkCandidate represents one actionable download path in the resolved direct-link matrix.
type LinkCandidate struct {
	Kind              string `json:"kind"`                // "origin" | "mirror" | "proxy" | "warp"
	Name              string `json:"name"`                // Display label for CLI/TUI/GUI
	URL               string `json:"url"`                 // Resolved target URL
	ViaProxy          string `json:"via_proxy,omitempty"` // Redacted proxy URL for display
	NeedsUpstreamHash bool   `json:"needs_upstream_hash"` // True for untrusted mirrors requiring origin hash verification
	Aria2Cmd          string `json:"aria2_cmd,omitempty"` // Ready-to-copy aria2c command (with redacted proxy)
	CurlCmd           string `json:"curl_cmd,omitempty"`  // Ready-to-copy curl command (with redacted proxy)
}

// ResolveResult aggregates metadata, candidate routes, trusted checksums, and compliance warnings.
type ResolveResult struct {
	Input        string               `json:"input"`
	Source       SourceKind           `json:"source"`
	FileName     string               `json:"file_name"`
	FileSize     int64                `json:"file_size"`
	AcceptRanges bool                 `json:"accept_ranges"`
	ETag         string               `json:"etag,omitempty"`
	OriginURL    string               `json:"origin_url"`
	Candidates   []LinkCandidate      `json:"candidates"`
	Checksum     *ChecksumSpec        `json:"checksum,omitempty"`
	Warnings     []string             `json:"warnings,omitempty"`
	Challenge    *BotChallengeWarning `json:"challenge,omitempty"`
	ResolvedAt   time.Time            `json:"resolved_at"`
}

// RouteKind categorizes network transport channels for benchmarking and downloading.
type RouteKind string

const (
	RouteDirect RouteKind = "direct"
	RouteProxy  RouteKind = "proxy"
	RouteWARP   RouteKind = "warp"
	RouteMirror RouteKind = "mirror"
)

func (k RouteKind) String() string {
	return string(k)
}

// RouteConfig specifies how to dial and fetch a target over a specific transport channel.
//
// Security note: ProxyURL holds raw credentials in memory for runtime dialing,
// while RedactedProxyURL() and MarshalJSON() automatically redact passwords when serialized.
type RouteConfig struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	Kind              RouteKind `json:"kind"`
	ProxyURL          string    `json:"proxy_url,omitempty"`
	MirrorPrefix      string    `json:"mirror_prefix,omitempty"`
	TargetURLOverride string    `json:"target_url_override,omitempty"`
}

// RedactedProxyURL returns ProxyURL with any password or sensitive query tokens masked as "***".
func (r RouteConfig) RedactedProxyURL() string {
	return RedactURL(r.ProxyURL)
}

// Redacted returns a copy of RouteConfig safe for logging and external serialization.
func (r RouteConfig) Redacted() RouteConfig {
	cp := r
	cp.ProxyURL = r.RedactedProxyURL()
	cp.MirrorPrefix = RedactURL(r.MirrorPrefix)
	cp.TargetURLOverride = RedactURL(r.TargetURLOverride)
	return cp
}

// MarshalJSON ensures proxy credentials in RouteConfig are never leaked into JSON logs or Web APIs.
func (r RouteConfig) MarshalJSON() ([]byte, error) {
	type plainRouteConfig RouteConfig
	return json.Marshal(plainRouteConfig(r.Redacted()))
}

// BenchOptions configures multi-route latency, jitter, and Range throughput probing.
type BenchOptions struct {
	TargetURL      string        `json:"target_url"`
	Routes         []RouteConfig `json:"routes"`
	ProbeBytes     int64         `json:"probe_bytes"`     // Default 1MB~2MB
	LatencySamples int           `json:"latency_samples"` // Default 3
	Timeout        time.Duration `json:"timeout"`
}

// BenchResult captures telemetry and composite score (0-100) for a single probed route.
type BenchResult struct {
	Route           RouteConfig `json:"route"`
	Reachable       bool        `json:"reachable"`
	StatusCode      int         `json:"status_code"`
	LatencyMedianMs float64     `json:"latency_median_ms"`
	JitterMs        float64     `json:"jitter_ms"`
	ThroughputMBps  float64     `json:"throughput_mbps"`
	SuccessRate     float64     `json:"success_rate"`
	Score           float64     `json:"score"` // 0-100 composite score
	Recommended     bool        `json:"recommended"`
	Error           string      `json:"error,omitempty"`
}

// BenchReport summarizes a multi-route benchmark run and identifies the winning route.
type BenchReport struct {
	TargetURL  string        `json:"target_url"`
	ProbeBytes int64         `json:"probe_bytes"`
	Results    []BenchResult `json:"results"`
	BestRoute  *RouteConfig  `json:"best_route,omitempty"`
	TestedAt   time.Time     `json:"tested_at"`
}

// QuarantinePolicy dictates how hash-mismatched payloads are handled upon red-alert interception.
type QuarantinePolicy string

const (
	// QuarantineIsolate moves the suspect .part file into .cory-quarantine/, sets mode 0400,
	// and writes a companion .forensics.json incident report.
	QuarantineIsolate QuarantinePolicy = "isolate"

	// QuarantineDelete immediately unlinks the suspect .part file from disk.
	QuarantineDelete QuarantinePolicy = "delete"
)

// Download lifecycle phase constants for DownloadProgress.Phase.
const (
	PhaseResolving   = "resolving"
	PhaseBenching    = "benching"
	PhaseDownloading = "downloading"
	PhaseVerifying   = "verifying"
	PhaseCompleted   = "completed"
	PhaseQuarantined = "quarantined"
	PhaseFailed      = "failed"
)

// DownloadOptions configures segmented downloading, route selection, and mandatory verification.
type DownloadOptions struct {
	Input            string                 `json:"input"`
	OutputPath       string                 `json:"output_path,omitempty"`
	OutputDir        string                 `json:"output_dir,omitempty"`
	Concurrency      int                    `json:"concurrency"` // Default 8
	ChunkSize        int64                  `json:"chunk_size"`  // Default 4MB
	Route            *RouteConfig           `json:"route,omitempty"`
	AutoRoute        bool                   `json:"auto_route"`
	ExpectedChecksum *ChecksumSpec          `json:"expected_checksum,omitempty"`
	AllowUnverified  bool                   `json:"allow_unverified"`
	Quarantine       QuarantinePolicy       `json:"quarantine"`
	Resume           bool                   `json:"resume"` // Default true
	ProgressFn       func(DownloadProgress) `json:"-"`
}

// DefaultDownloadOptions returns safe fail-closed DownloadOptions for the given input.
func DefaultDownloadOptions(input string) DownloadOptions {
	return DownloadOptions{
		Input:           input,
		Concurrency:     DefaultConcurrency,
		ChunkSize:       DefaultChunkSize,
		AutoRoute:       true,
		AllowUnverified: false,
		Quarantine:      QuarantineIsolate,
		Resume:          true,
	}
}

// ChunkState tracks byte-range progress for an individual download segment.
type ChunkState struct {
	Index      int   `json:"index"`
	Start      int64 `json:"start"`
	End        int64 `json:"end"` // Inclusive HTTP Range end byte offset
	Downloaded int64 `json:"downloaded"`
	Done       bool  `json:"done"`
}

// DownloadProgress streams real-time transfer and chunk telemetry to CLI, TUI, and Web GUI.
type DownloadProgress struct {
	Phase           string       `json:"phase"` // "resolving" | "benching" | "downloading" | "verifying" | "completed" | "quarantined" | "failed"
	FileName        string       `json:"file_name"`
	DownloadedBytes int64        `json:"downloaded_bytes"`
	TotalBytes      int64        `json:"total_bytes"`
	SpeedMBps       float64      `json:"speed_mbps"`
	ETASeconds      float64      `json:"eta_seconds"`
	RouteUsed       string       `json:"route_used"`
	Chunks          []ChunkState `json:"chunks,omitempty"`
}

// VerifyResult reports cryptographic verification outcome and any quarantine actions taken.
type VerifyResult struct {
	Passed            bool     `json:"passed"`
	Algo              HashAlgo `json:"algo,omitempty"`
	ExpectedHex       string   `json:"expected_hex,omitempty"`
	ActualHex         string   `json:"actual_hex,omitempty"`
	ActualSHA256      string   `json:"actual_sha256"`
	VerifiedSource    string   `json:"verified_source,omitempty"`
	UnverifiedAllowed bool     `json:"unverified_allowed"`
	QuarantinedPath   string   `json:"quarantined_path,omitempty"`
	ForensicsPath     string   `json:"forensics_path,omitempty"`
}

// DownloadResult summarizes the end-to-end resolution, transfer, and verification outcome.
type DownloadResult struct {
	Resolve      ResolveResult `json:"resolve"`
	FinalPath    string        `json:"final_path"`
	BytesWritten int64         `json:"bytes_written"`
	DurationMs   int64         `json:"duration_ms"`
	AvgSpeedMBps float64       `json:"avg_speed_mbps"`
	RouteUsed    string        `json:"route_used"`
	Resumed      bool          `json:"resumed"`
	Verify       VerifyResult  `json:"verify"`
}

// PartMetadata represents the sidecar state persisted in "<file>.part.meta.json" for crash-safe resume.
type PartMetadata struct {
	OriginURL    string        `json:"origin_url"`
	ActualURL    string        `json:"actual_url"`
	FileName     string        `json:"file_name"`
	TotalBytes   int64         `json:"total_bytes"`
	ETag         string        `json:"etag,omitempty"`
	AcceptRanges bool          `json:"accept_ranges"`
	ChunkSize    int64         `json:"chunk_size"`
	Chunks       []ChunkState  `json:"chunks"`
	Checksum     *ChecksumSpec `json:"checksum,omitempty"`
	UpdatedAt    time.Time     `json:"updated_at"`
}

// QuarantineForensics represents the ".forensics.json" evidence record generated on hash mismatch.
type QuarantineForensics struct {
	IncidentAt      time.Time   `json:"incident_at"`
	FileName        string      `json:"file_name"`
	OriginURL       string      `json:"origin_url"`
	DownloadURL     string      `json:"download_url"`
	Route           RouteConfig `json:"route"`
	BytesReceived   int64       `json:"bytes_received"`
	Algo            HashAlgo    `json:"algo"`
	ExpectedHex     string      `json:"expected_hex"`
	ActualHex       string      `json:"actual_hex"`
	ActualSHA256    string      `json:"actual_sha256"`
	ChecksumOrigin  string      `json:"checksum_origin,omitempty"`
	QuarantinedPath string      `json:"quarantined_path"`
}

// Engine is the unified Single-Core facade consumed by CLI, Bubble Tea TUI, and Web GUI/PWA.
type Engine interface {
	Resolve(ctx context.Context, req ResolveRequest) (*ResolveResult, error)
	Bench(ctx context.Context, opts BenchOptions) (*BenchReport, error)
	Download(ctx context.Context, opts DownloadOptions) (*DownloadResult, error)
	VerifyFile(ctx context.Context, filePath string, expected ChecksumSpec) (*VerifyResult, error)
	DetectWARP(ctx context.Context) (string, bool)
}

var sensitiveQueryKeys = map[string]struct{}{
	"password":     {},
	"passwd":       {},
	"pwd":          {},
	"secret":       {},
	"token":        {},
	"access_token": {},
	"auth":         {},
	"key":          {},
	"api_key":      {},
	"apikey":       {},
	"sig":          {},
	"signature":    {},
}

// RedactURL masks userinfo passwords and sensitive query parameters in proxy or target URLs
// with "***", preserving scheme, username, host, port, and non-sensitive path components.
// Even malformed URLs containing unescaped '@' in credentials are safely scrubbed.
func RedactURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}

	u, err := url.Parse(trimmed)
	if err == nil && (u.Scheme != "" || u.Host != "") && u.User != nil {
		username := u.User.Username()
		_, hasPass := u.User.Password()
		return rebuildRedactedParsedURL(u, username, hasPass)
	}
	if err == nil && u.RawQuery != "" {
		return rebuildRedactedParsedURL(u, "", false)
	}

	// Fallback string scrubber for malformed URLs (e.g. unescaped '@' in password or bare user:pass@host:port).
	return redactFallbackString(trimmed)
}

func rebuildRedactedParsedURL(u *url.URL, username string, hasPass bool) string {
	var b strings.Builder
	if u.Scheme != "" {
		b.WriteString(u.Scheme)
		b.WriteString("://")
	}
	if u.User != nil {
		if hasPass {
			if username != "" {
				b.WriteString(url.User(username).String())
			}
			b.WriteString(":***@")
		} else if username != "" {
			b.WriteString(url.User(username).String())
			b.WriteByte('@')
		}
	}
	b.WriteString(u.Host)
	b.WriteString(u.EscapedPath())
	if u.RawQuery != "" {
		b.WriteByte('?')
		b.WriteString(redactRawQuery(u.RawQuery))
	}
	if u.Fragment != "" {
		b.WriteByte('#')
		b.WriteString(u.EscapedFragment())
	}
	return b.String()
}

func redactRawQuery(rawQuery string) string {
	parts := strings.Split(rawQuery, "&")
	for i, part := range parts {
		if part == "" {
			continue
		}
		k, _, hasEq := strings.Cut(part, "=")
		decodedKey, err := url.QueryUnescape(k)
		if err != nil {
			decodedKey = k
		}
		if _, sensitive := sensitiveQueryKeys[strings.ToLower(strings.TrimSpace(decodedKey))]; sensitive {
			if hasEq {
				parts[i] = k + "=***"
			}
		}
	}
	return strings.Join(parts, "&")
}

func redactFallbackString(s string) string {
	scheme := ""
	rest := s
	if idx := strings.Index(s, "://"); idx > 0 {
		scheme = s[:idx+3]
		rest = s[idx+3:]
	}

	// Split authority from path/query/fragment.
	endAuth := len(rest)
	for i := 0; i < len(rest); i++ {
		if rest[i] == '/' || rest[i] == '?' || rest[i] == '#' {
			endAuth = i
			break
		}
	}
	authority := rest[:endAuth]
	tail := rest[endAuth:]

	if qIdx := strings.IndexByte(tail, '?'); qIdx >= 0 {
		prefix := tail[:qIdx+1]
		qAndFrag := tail[qIdx+1:]
		frag := ""
		if fIdx := strings.IndexByte(qAndFrag, '#'); fIdx >= 0 {
			frag = qAndFrag[fIdx:]
			qAndFrag = qAndFrag[:fIdx]
		}
		tail = prefix + redactRawQuery(qAndFrag) + frag
	}

	lastAt := strings.LastIndexByte(authority, '@')
	if lastAt < 0 {
		return scheme + authority + tail
	}

	userinfo := authority[:lastAt]
	hostPort := authority[lastAt+1:]
	if colon := strings.IndexByte(userinfo, ':'); colon >= 0 {
		userinfo = userinfo[:colon] + ":***"
	} else {
		userinfo = "***"
	}
	return scheme + userinfo + "@" + hostPort + tail
}
