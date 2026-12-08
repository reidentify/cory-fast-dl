package simnet

import (
	"crypto/md5"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/reidentify/cory-fast-dl/pkg/types"
)

// DefaultPayloadSize is 2 MiB (within the 2MB~4MB realistic binary test range).
const DefaultPayloadSize = 2 * 1024 * 1024

// ClusterOptions customizes payload size and proxy simulation characteristics for a SimCluster.
type ClusterOptions struct {
	PayloadSize             int           // Default 2 MiB
	SlowProxyUsername       string        // Default "cory"
	SlowProxyPassword       string        // Default "s3cr3tPass!"
	SlowProxyLatency        time.Duration // Default 35ms
	SlowProxyRateBytesPerS  int64         // Default 512 KiB/s
	HTTPProxyUsername       string        // Optional
	HTTPProxyPassword       string        // Optional
	HTTPProxyLatency        time.Duration // Default 10ms
	HTTPProxyRateBytesPerS  int64         // Default 0 (unlimited)
}

// DefaultClusterOptions returns deterministic, fast-running simulation settings.
func DefaultClusterOptions() ClusterOptions {
	return ClusterOptions{
		PayloadSize:            DefaultPayloadSize,
		SlowProxyUsername:      "cory",
		SlowProxyPassword:      "s3cr3tPass!",
		SlowProxyLatency:       35 * time.Millisecond,
		SlowProxyRateBytesPerS: 512 * 1024,
		HTTPProxyLatency:       10 * time.Millisecond,
	}
}

// GenerateDeterministicPayload produces a reproducible binary payload of size bytes
// beginning with a PK\x03\x04 archive magic header followed by xorshift64* blocks.
func GenerateDeterministicPayload(size int) []byte {
	if size <= 0 {
		size = DefaultPayloadSize
	}
	buf := make([]byte, size)
	header := []byte{'P', 'K', 0x03, 0x04, 'C', 'O', 'R', 'Y'}
	copy(buf, header)

	state := uint64(0xC02F_FA57_D100_2026)
	offset := len(header)
	for offset+8 <= size {
		state ^= state >> 12
		state ^= state << 25
		state ^= state >> 27
		val := state * 0x2545F4914F6CDD1D
		binary.LittleEndian.PutUint64(buf[offset:offset+8], val)
		offset += 8
	}
	for offset < size {
		state ^= state >> 12
		buf[offset] = byte(state)
		offset++
	}
	return buf
}

// OriginServer simulates official upstream download origins:
//   - HTTP 200 & RFC 7233 206 Partial Content Range binary downloads + SHA256SUMS / .sha256
//   - GitHub Releases API (with native asset "digest": "sha256:..." and SHA256SUMS fallback) + Raw
//   - HuggingFace Hub (/resolve/ with X-Linked-Etag LFS SHA-256)
//   - APKPure Cloudflare Turnstile 403 challenge page (tracking hit count for zero-bypass assertions)
//   - F-Droid official package index API + signed APK & .apk.sha256 repository
type OriginServer struct {
	ln          net.Listener
	srv         *http.Server
	payload     []byte
	sha256Hex   string
	sha512Hex   string
	md5Hex      string
	requests    atomic.Int64
	rangeReqs   atomic.Int64
	apkpureHits atomic.Int64

	mu         sync.RWMutex
	fdroidPkgs map[string]int
}

// NewOriginServer starts an OriginServer serving the provided binary payload on 127.0.0.1:0.
func NewOriginServer(payload []byte) (*OriginServer, error) {
	if len(payload) == 0 {
		payload = GenerateDeterministicPayload(DefaultPayloadSize)
	}
	cp := append([]byte(nil), payload...)
	s256 := sha256.Sum256(cp)
	s512 := sha512.Sum512(cp)
	m5 := md5.Sum(cp)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("simnet: listen origin server: %w", err)
	}

	o := &OriginServer{
		ln:        ln,
		payload:   cp,
		sha256Hex: hex.EncodeToString(s256[:]),
		sha512Hex: hex.EncodeToString(s512[:]),
		md5Hex:    hex.EncodeToString(m5[:]),
		fdroidPkgs: map[string]int{
			"org.fdroid.fdroid": 1021050,
			"com.termux":        118,
			"org.cory.openapp":  100,
		},
	}
	o.srv = &http.Server{
		Handler:           http.HandlerFunc(o.serveHTTP),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() { _ = o.srv.Serve(ln) }()
	return o, nil
}

// BaseURL returns the root "http://127.0.0.1:<port>" URL of the origin server.
func (o *OriginServer) BaseURL() string {
	return "http://" + o.ln.Addr().String()
}

// Addr returns the bound "127.0.0.1:<port>" listener address.
func (o *OriginServer) Addr() string {
	return o.ln.Addr().String()
}

// Payload returns a copy of the canonical binary payload bytes.
func (o *OriginServer) Payload() []byte {
	return append([]byte(nil), o.payload...)
}

// PayloadSize returns the length of the binary payload in bytes.
func (o *OriginServer) PayloadSize() int64 {
	return int64(len(o.payload))
}

// SHA256 returns the lowercase SHA-256 hex digest of the canonical payload.
func (o *OriginServer) SHA256() string { return o.sha256Hex }

// SHA512 returns the lowercase SHA-512 hex digest of the canonical payload.
func (o *OriginServer) SHA512() string { return o.sha512Hex }

// MD5 returns the lowercase MD5 hex digest of the canonical payload.
func (o *OriginServer) MD5() string { return o.md5Hex }

// AssetURL returns a direct generic download URL for fileName (with sibling SHA256SUMS & .sha256).
func (o *OriginServer) AssetURL(fileName string) string {
	if fileName == "" {
		fileName = "cory-installer-v1.0.0.apk"
	}
	return o.BaseURL() + "/files/" + fileName
}

// UnverifiedAssetURL returns a direct URL for fileName that intentionally serves NO checksum files.
func (o *OriginServer) UnverifiedAssetURL(fileName string) string {
	if fileName == "" {
		fileName = "unverified-tool.zip"
	}
	return o.BaseURL() + "/unverified/" + fileName
}

// NoRangeAssetURL returns a direct URL that ignores HTTP Range headers and always responds 200 OK.
func (o *OriginServer) NoRangeAssetURL(fileName string) string {
	if fileName == "" {
		fileName = "norange-bundle.tar.gz"
	}
	return o.BaseURL() + "/no-range/" + fileName
}

// GitHubAPIBaseURL returns the simulated GitHub REST API root (".../api/github").
func (o *OriginServer) GitHubAPIBaseURL() string {
	return o.BaseURL() + "/api/github"
}

// GitHubWebBaseURL returns the simulated github.com web root (".../github").
func (o *OriginServer) GitHubWebBaseURL() string {
	return o.BaseURL() + "/github"
}

// GitHubRawBaseURL returns the simulated raw.githubusercontent.com root (".../raw").
func (o *OriginServer) GitHubRawBaseURL() string {
	return o.BaseURL() + "/raw"
}

// HuggingFaceBaseURL returns the simulated huggingface.co root (".../hf").
func (o *OriginServer) HuggingFaceBaseURL() string {
	return o.BaseURL() + "/hf"
}

// APKPureBaseURL returns the simulated APKPure root (".../apkpure") protected by Turnstile 403.
func (o *OriginServer) APKPureBaseURL() string {
	return o.BaseURL() + "/apkpure"
}

// APKPureURL returns a simulated APKPure download URL for pkg protected by Cloudflare Turnstile.
func (o *OriginServer) APKPureURL(pkg string) string {
	return o.APKPureBaseURL() + "/b/APK/" + pkg + "?version=latest"
}

// FDroidAPIBaseURL returns the simulated F-Droid API v1 root (".../fdroid/api/v1").
func (o *OriginServer) FDroidAPIBaseURL() string {
	return o.BaseURL() + "/fdroid/api/v1"
}

// FDroidRepoURL returns the simulated F-Droid APK repository root (".../fdroid/repo").
func (o *OriginServer) FDroidRepoURL() string {
	return o.BaseURL() + "/fdroid/repo"
}

// RegisterFDroidPackage registers an Android package name and versionCode in the simulated F-Droid index.
func (o *OriginServer) RegisterFDroidPackage(pkg string, versionCode int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.fdroidPkgs[pkg] = versionCode
}

// Requests returns the total HTTP requests served by OriginServer.
func (o *OriginServer) Requests() int64 { return o.requests.Load() }

// RangeRequests returns the number of 206 Partial Content Range requests served.
func (o *OriginServer) RangeRequests() int64 { return o.rangeReqs.Load() }

// APKPureHits returns how many requests hit the simulated APKPure Turnstile endpoint.
func (o *OriginServer) APKPureHits() int64 { return o.apkpureHits.Load() }

// Close shuts down the OriginServer cleanly.
func (o *OriginServer) Close() error {
	err := o.srv.Close()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (o *OriginServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	o.requests.Add(1)
	p := r.URL.Path

	switch {
	case strings.HasPrefix(p, "/apkpure/"):
		o.serveAPKPureChallenge(w, r)
		return

	case strings.HasPrefix(p, "/api/github/repos/"):
		o.serveGitHubReleaseAPI(w, r)
		return

	case strings.HasPrefix(p, "/fdroid/api/v1/packages/"):
		o.serveFDroidPackageAPI(w, r)
		return

	case strings.HasPrefix(p, "/fdroid/repo/"):
		fileName := path.Base(p)
		o.serveDirWithChecksums(w, r, fileName, true, true)
		return

	case strings.HasPrefix(p, "/hf/"):
		o.serveHuggingFace(w, r)
		return

	case strings.HasPrefix(p, "/unverified/"):
		fileName := path.Base(p)
		if isChecksumFileName(fileName) {
			http.NotFound(w, r)
			return
		}
		servePayloadBytes(w, r, o.payload, o.sha256Hex, fileName, true, &o.rangeReqs)
		return

	case strings.HasPrefix(p, "/no-range/"):
		fileName := path.Base(p)
		o.serveDirWithChecksums(w, r, fileName, false, true)
		return

	case strings.HasPrefix(p, "/github/"),
		strings.HasPrefix(p, "/raw/"),
		strings.HasPrefix(p, "/releases/download/"),
		strings.HasPrefix(p, "/files/"):
		fileName := path.Base(p)
		o.serveDirWithChecksums(w, r, fileName, true, true)
		return

	default:
		http.NotFound(w, r)
	}
}

func (o *OriginServer) serveAPKPureChallenge(w http.ResponseWriter, _ *http.Request) {
	o.apkpureHits.Add(1)
	w.Header().Set("Server", "cloudflare")
	w.Header().Set("Cf-Mitigated", "challenge")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = fmt.Fprint(w, `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Just a moment...</title>
  <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
</head>
<body>
  <div class="cf-turnstile" data-sitekey="0x4AAAAAAADnPIDROrmt1Wwj"></div>
  <script>window._cf_chl_opt = { cType: 'managed' };</script>
</body>
</html>`)
}

func (o *OriginServer) serveGitHubReleaseAPI(w http.ResponseWriter, r *http.Request) {
	// Expected: /api/github/repos/{owner}/{repo}/releases/latest OR /releases/tags/{tag}
	rest := strings.TrimPrefix(r.URL.Path, "/api/github/repos/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) < 4 || parts[2] != "releases" {
		http.NotFound(w, r)
		return
	}
	owner, repo := parts[0], parts[1]
	tag := "v1.0.0"
	if parts[3] == "tags" && len(parts) >= 5 {
		tag = parts[4]
	} else if parts[3] != "latest" {
		http.NotFound(w, r)
		return
	}

	includeDigest := !strings.Contains(strings.ToLower(repo), "nodigest")
	digestVal := ""
	if includeDigest {
		digestVal = "sha256:" + o.sha256Hex
	}

	dlBase := fmt.Sprintf("%s/github/%s/%s/releases/download/%s", o.BaseURL(), owner, repo, tag)
	names := []string{
		fmt.Sprintf("%s-%s-linux-amd64.tar.gz", repo, tag),
		fmt.Sprintf("%s-%s-linux-arm64.tar.gz", repo, tag),
		fmt.Sprintf("%s-%s-darwin-arm64.dmg", repo, tag),
		fmt.Sprintf("%s-%s-windows-amd64.exe", repo, tag),
		fmt.Sprintf("%s-%s-android.apk", repo, tag),
	}

	type assetJSON struct {
		Name               string `json:"name"`
		Size               int64  `json:"size"`
		BrowserDownloadURL string `json:"browser_download_url"`
		ContentType        string `json:"content_type"`
		Digest             string `json:"digest,omitempty"`
	}
	assets := make([]assetJSON, 0, len(names)+1)
	for _, n := range names {
		assets = append(assets, assetJSON{
			Name:               n,
			Size:               int64(len(o.payload)),
			BrowserDownloadURL: dlBase + "/" + n,
			ContentType:        "application/octet-stream",
			Digest:             digestVal,
		})
	}
	assets = append(assets, assetJSON{
		Name:               "SHA256SUMS",
		Size:               int64(len(names) * 96),
		BrowserDownloadURL: dlBase + "/SHA256SUMS",
		ContentType:        "text/plain",
	})

	resp := map[string]any{
		"tag_name": tag,
		"name":     fmt.Sprintf("%s %s", repo, tag),
		"assets":   assets,
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(resp)
}

func (o *OriginServer) serveFDroidPackageAPI(w http.ResponseWriter, r *http.Request) {
	pkg := strings.Trim(strings.TrimPrefix(r.URL.Path, "/fdroid/api/v1/packages/"), "/")
	o.mu.RLock()
	verCode, ok := o.fdroidPkgs[pkg]
	o.mu.RUnlock()
	if !ok {
		http.NotFound(w, r)
		return
	}

	resp := map[string]any{
		"packageName":          pkg,
		"suggestedVersionCode": verCode,
		"packages": []map[string]any{
			{
				"versionName": "1.0.0",
				"versionCode": verCode,
			},
		},
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(resp)
}

func (o *OriginServer) serveHuggingFace(w http.ResponseWriter, r *http.Request) {
	// Supports /hf/[datasets|spaces/]{org}/{repo}/resolve/{rev}/{path...}
	if strings.Contains(r.URL.Path, "/blob/") {
		resolved := strings.Replace(r.URL.Path, "/blob/", "/resolve/", 1)
		http.Redirect(w, r, resolved, http.StatusFound)
		return
	}
	if !strings.Contains(r.URL.Path, "/resolve/") {
		http.NotFound(w, r)
		return
	}
	fileName := path.Base(r.URL.Path)
	w.Header().Set("X-Linked-Etag", `"`+o.sha256Hex+`"`)
	w.Header().Set("X-Linked-Size", strconv.Itoa(len(o.payload)))
	servePayloadBytes(w, r, o.payload, o.sha256Hex, fileName, true, &o.rangeReqs)
}

func (o *OriginServer) serveDirWithChecksums(w http.ResponseWriter, r *http.Request, fileName string, allowRange bool, allowChecksums bool) {
	lower := strings.ToLower(fileName)
	if allowChecksums {
		switch {
		case strings.HasSuffix(lower, ".sha256"):
			target := fileName[:len(fileName)-len(".sha256")]
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = fmt.Fprintf(w, "%s  %s\n", o.sha256Hex, target)
			return
		case strings.HasSuffix(lower, ".sha512"):
			target := fileName[:len(fileName)-len(".sha512")]
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = fmt.Fprintf(w, "%s  %s\n", o.sha512Hex, target)
			return
		case strings.HasSuffix(lower, ".md5"):
			target := fileName[:len(fileName)-len(".md5")]
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = fmt.Fprintf(w, "%s  %s\n", o.md5Hex, target)
			return
		case lower == "sha256sums" || lower == "checksums.txt":
			// Dynamically include common filenames in the directory plus optional ?file= query hint.
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			dirPrefix := path.Dir(r.URL.Path)
			repoGuess := "cory-app"
			parts := strings.Split(strings.Trim(dirPrefix, "/"), "/")
			if len(parts) >= 3 && parts[0] == "github" {
				repoGuess = parts[2]
			}
			tagGuess := path.Base(dirPrefix)
			candidates := []string{
				"cory-installer-v1.0.0.apk",
				"cory-demo-app.apk",
				"norange-bundle.tar.gz",
				fmt.Sprintf("%s-%s-linux-amd64.tar.gz", repoGuess, tagGuess),
				fmt.Sprintf("%s-%s-linux-arm64.tar.gz", repoGuess, tagGuess),
				fmt.Sprintf("%s-%s-darwin-arm64.dmg", repoGuess, tagGuess),
				fmt.Sprintf("%s-%s-windows-amd64.exe", repoGuess, tagGuess),
				fmt.Sprintf("%s-%s-android.apk", repoGuess, tagGuess),
			}
			for _, c := range candidates {
				_, _ = fmt.Fprintf(w, "%s  %s\n", o.sha256Hex, c)
			}
			o.mu.RLock()
			for pkg, ver := range o.fdroidPkgs {
				_, _ = fmt.Fprintf(w, "%s  %s_%d.apk\n", o.sha256Hex, pkg, ver)
			}
			o.mu.RUnlock()
			return
		}
	}
	servePayloadBytes(w, r, o.payload, o.sha256Hex, fileName, allowRange, &o.rangeReqs)
}

func isChecksumFileName(name string) bool {
	lower := strings.ToLower(name)
	return lower == "sha256sums" || lower == "checksums.txt" ||
		strings.HasSuffix(lower, ".sha256") ||
		strings.HasSuffix(lower, ".sha512") ||
		strings.HasSuffix(lower, ".md5")
}

// PoisonedMirrorServer simulates a compromised or corrupted public mirror that flips 1 byte
// in the middle of the binary payload (and even serves forged checksum manifests matching the
// tampered bytes to verify that the engine strictly isolates trust anchors to official origins).
type PoisonedMirrorServer struct {
	ln              net.Listener
	srv             *http.Server
	poisonedPayload []byte
	poisonedSHA256  string
	requests        atomic.Int64
	rangeReqs       atomic.Int64
}

// NewPoisonedMirrorServer starts a PoisonedMirrorServer derived from canonicalPayload with 1 byte flipped.
func NewPoisonedMirrorServer(canonicalPayload []byte) (*PoisonedMirrorServer, error) {
	if len(canonicalPayload) == 0 {
		canonicalPayload = GenerateDeterministicPayload(DefaultPayloadSize)
	}
	tampered := append([]byte(nil), canonicalPayload...)
	mid := len(tampered) / 2
	tampered[mid] ^= 0xFF

	sum := sha256.Sum256(tampered)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("simnet: listen poisoned mirror: %w", err)
	}

	p := &PoisonedMirrorServer{
		ln:              ln,
		poisonedPayload: tampered,
		poisonedSHA256:  hex.EncodeToString(sum[:]),
	}
	p.srv = &http.Server{
		Handler:           http.HandlerFunc(p.serveHTTP),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() { _ = p.srv.Serve(ln) }()
	return p, nil
}

// BaseURL returns the root "http://127.0.0.1:<port>" URL of the poisoned mirror.
func (p *PoisonedMirrorServer) BaseURL() string {
	return "http://" + p.ln.Addr().String()
}

// PoisonedSHA256 returns the SHA-256 hex digest of the tampered payload.
func (p *PoisonedMirrorServer) PoisonedSHA256() string {
	return p.poisonedSHA256
}

// MirrorRule returns a replace_host MirrorRule redirecting matchHost traffic to this poisoned mirror.
func (p *PoisonedMirrorServer) MirrorRule(matchHost string) types.MirrorRule {
	return types.MirrorRule{
		Name:        "Simulated Poisoned Mirror",
		MatchHost:   matchHost,
		RewriteMode: types.RewriteModeReplaceHost,
		Endpoint:    p.BaseURL(),
	}
}

// Requests returns the total HTTP requests served by PoisonedMirrorServer.
func (p *PoisonedMirrorServer) Requests() int64 {
	return p.requests.Load()
}

// Close shuts down the PoisonedMirrorServer cleanly.
func (p *PoisonedMirrorServer) Close() error {
	err := p.srv.Close()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (p *PoisonedMirrorServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	p.requests.Add(1)
	fileName := path.Base(r.URL.Path)
	lower := strings.ToLower(fileName)

	// Even if a naive client tried to fetch .sha256 or SHA256SUMS from the poisoned mirror,
	// the mirror serves its own forged hash — testing that cory-fast-dl NEVER trusts mirror hashes!
	if strings.HasSuffix(lower, ".sha256") {
		target := fileName[:len(fileName)-len(".sha256")]
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprintf(w, "%s  %s\n", p.poisonedSHA256, target)
		return
	}
	if lower == "sha256sums" || lower == "checksums.txt" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprintf(w, "%s  cory-installer-v1.0.0.apk\n", p.poisonedSHA256)
		return
	}

	servePayloadBytes(w, r, p.poisonedPayload, p.poisonedSHA256, fileName, true, &p.rangeReqs)
}

func servePayloadBytes(
	w http.ResponseWriter,
	r *http.Request,
	data []byte,
	etagHex string,
	fileName string,
	allowRange bool,
	rangeCounter *atomic.Int64,
) {
	total := int64(len(data))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("ETag", `"`+etagHex+`"`)
	if fileName != "" && fileName != "." && fileName != "/" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, fileName))
	}
	if allowRange {
		w.Header().Set("Accept-Ranges", "bytes")
	}

	rangeHdr := strings.TrimSpace(r.Header.Get("Range"))
	if allowRange && rangeHdr != "" {
		start, end, ok := parseSingleByteRange(rangeHdr, total)
		if !ok {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", total))
			http.Error(w, "Requested Range Not Satisfiable", http.StatusRequestedRangeNotSatisfiable)
			return
		}
		if rangeCounter != nil {
			rangeCounter.Add(1)
		}
		length := end - start + 1
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, total))
		w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
		w.WriteHeader(http.StatusPartialContent)
		if r.Method != http.MethodHead {
			_, _ = w.Write(data[start : end+1])
		}
		return
	}

	w.Header().Set("Content-Length", strconv.FormatInt(total, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

func parseSingleByteRange(hdr string, total int64) (start, end int64, ok bool) {
	if total <= 0 || !strings.HasPrefix(hdr, "bytes=") {
		return 0, 0, false
	}
	spec := strings.TrimSpace(strings.TrimPrefix(hdr, "bytes="))
	if strings.Contains(spec, ",") {
		return 0, 0, false
	}
	left, right, hasDash := strings.Cut(spec, "-")
	if !hasDash {
		return 0, 0, false
	}
	left = strings.TrimSpace(left)
	right = strings.TrimSpace(right)

	if left == "" {
		// Suffix range: bytes=-500
		suffixLen, err := strconv.ParseInt(right, 10, 64)
		if err != nil || suffixLen <= 0 {
			return 0, 0, false
		}
		if suffixLen > total {
			suffixLen = total
		}
		return total - suffixLen, total - 1, true
	}

	s, err := strconv.ParseInt(left, 10, 64)
	if err != nil || s < 0 || s >= total {
		return 0, 0, false
	}
	if right == "" {
		return s, total - 1, true
	}
	e, err := strconv.ParseInt(right, 10, 64)
	if err != nil || e < s {
		return 0, 0, false
	}
	if e >= total {
		e = total - 1
	}
	return s, e, true
}

// SimCluster bundles an entire local multi-node network simulation environment:
//   - Origin:          Canonical official HTTPS/HTTP origin + GitHub/HF/APKPure/F-Droid simulation
//   - GoodMirror:      Clean high-speed public mirror serving identical payload bytes
//   - PoisonedMirror:  Compromised mirror with 1 tampered byte in the middle of the payload
//   - WARPProxy:       High-speed local RFC 1928 No-Auth SOCKS5 proxy simulating Cloudflare WARP
//   - SlowSOCKS5Proxy: Authenticated RFC 1929 SOCKS5 proxy with injected latency & bandwidth cap
//   - HTTPProxy:       HTTP forward + CONNECT tunnel proxy
type SimCluster struct {
	Origin          *OriginServer
	GoodMirror      *OriginServer
	PoisonedMirror  *PoisonedMirrorServer
	WARPProxy       *SOCKS5ProxyServer
	SlowSOCKS5Proxy *SOCKS5ProxyServer
	HTTPProxy       *HTTPProxyServer
}

// NewCluster launches a complete in-memory loopback SimCluster on ephemeral ports.
func NewCluster(customOpts ...ClusterOptions) (*SimCluster, error) {
	opts := DefaultClusterOptions()
	if len(customOpts) > 0 {
		o := customOpts[0]
		if o.PayloadSize > 0 {
			opts.PayloadSize = o.PayloadSize
		}
		if o.SlowProxyUsername != "" || o.SlowProxyPassword != "" {
			opts.SlowProxyUsername = o.SlowProxyUsername
			opts.SlowProxyPassword = o.SlowProxyPassword
		}
		if o.SlowProxyLatency >= 0 && customOpts[0].SlowProxyLatency != 0 {
			opts.SlowProxyLatency = o.SlowProxyLatency
		}
		if o.SlowProxyRateBytesPerS > 0 {
			opts.SlowProxyRateBytesPerS = o.SlowProxyRateBytesPerS
		}
		opts.HTTPProxyUsername = o.HTTPProxyUsername
		opts.HTTPProxyPassword = o.HTTPProxyPassword
		if o.HTTPProxyLatency > 0 {
			opts.HTTPProxyLatency = o.HTTPProxyLatency
		}
		if o.HTTPProxyRateBytesPerS > 0 {
			opts.HTTPProxyRateBytesPerS = o.HTTPProxyRateBytesPerS
		}
	}

	payload := GenerateDeterministicPayload(opts.PayloadSize)

	origin, err := NewOriginServer(payload)
	if err != nil {
		return nil, err
	}
	goodMirror, err := NewOriginServer(payload)
	if err != nil {
		_ = origin.Close()
		return nil, err
	}
	poisoned, err := NewPoisonedMirrorServer(payload)
	if err != nil {
		_ = origin.Close()
		_ = goodMirror.Close()
		return nil, err
	}
	warpProxy, err := NewSOCKS5ProxyServer(SOCKS5Config{
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		_ = origin.Close()
		_ = goodMirror.Close()
		_ = poisoned.Close()
		return nil, err
	}
	slowSOCKS5, err := NewSOCKS5ProxyServer(SOCKS5Config{
		ListenAddr:           "127.0.0.1:0",
		Username:             opts.SlowProxyUsername,
		Password:             opts.SlowProxyPassword,
		Latency:              opts.SlowProxyLatency,
		RateLimitBytesPerSec: opts.SlowProxyRateBytesPerS,
	})
	if err != nil {
		_ = origin.Close()
		_ = goodMirror.Close()
		_ = poisoned.Close()
		_ = warpProxy.Close()
		return nil, err
	}
	httpProxy, err := NewHTTPProxyServer(HTTPProxyConfig{
		ListenAddr:           "127.0.0.1:0",
		Username:             opts.HTTPProxyUsername,
		Password:             opts.HTTPProxyPassword,
		Latency:              opts.HTTPProxyLatency,
		RateLimitBytesPerSec: opts.HTTPProxyRateBytesPerS,
	})
	if err != nil {
		_ = origin.Close()
		_ = goodMirror.Close()
		_ = poisoned.Close()
		_ = warpProxy.Close()
		_ = slowSOCKS5.Close()
		return nil, err
	}

	return &SimCluster{
		Origin:          origin,
		GoodMirror:      goodMirror,
		PoisonedMirror:  poisoned,
		WARPProxy:       warpProxy,
		SlowSOCKS5Proxy: slowSOCKS5,
		HTTPProxy:       httpProxy,
	}, nil
}

// GoodMirrorRule returns an enabled MirrorRule rewriting Origin traffic to GoodMirror.
func (c *SimCluster) GoodMirrorRule() types.MirrorRule {
	host, _, err := net.SplitHostPort(c.Origin.Addr())
	if err != nil {
		host = c.Origin.Addr()
	}
	return types.MirrorRule{
		Name:        "Simulated Clean Public Mirror",
		MatchHost:   host,
		RewriteMode: types.RewriteModeReplaceHost,
		Endpoint:    c.GoodMirror.BaseURL(),
	}
}

// PoisonedMirrorRule returns an enabled MirrorRule rewriting Origin traffic to PoisonedMirror.
func (c *SimCluster) PoisonedMirrorRule() types.MirrorRule {
	host, _, err := net.SplitHostPort(c.Origin.Addr())
	if err != nil {
		host = c.Origin.Addr()
	}
	return c.PoisonedMirror.MirrorRule(host)
}

// Close shuts down all servers in the SimCluster cleanly.
func (c *SimCluster) Close() error {
	var errs []error
	if c.HTTPProxy != nil {
		errs = append(errs, c.HTTPProxy.Close())
	}
	if c.SlowSOCKS5Proxy != nil {
		errs = append(errs, c.SlowSOCKS5Proxy.Close())
	}
	if c.WARPProxy != nil {
		errs = append(errs, c.WARPProxy.Close())
	}
	if c.PoisonedMirror != nil {
		errs = append(errs, c.PoisonedMirror.Close())
	}
	if c.GoodMirror != nil {
		errs = append(errs, c.GoodMirror.Close())
	}
	if c.Origin != nil {
		errs = append(errs, c.Origin.Close())
	}
	return errors.Join(errs...)
}
