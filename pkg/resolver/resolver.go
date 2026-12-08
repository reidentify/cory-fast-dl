package resolver

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/reidentify/cory-fast-dl/pkg/transport"
	"github.com/reidentify/cory-fast-dl/pkg/types"
	"github.com/reidentify/cory-fast-dl/pkg/verifier"
)

const (
	defaultGitHubAPIBaseURL = "https://api.github.com"
	defaultGitHubWebBaseURL = "https://github.com"
	defaultGitHubRawBaseURL = "https://raw.githubusercontent.com"
	defaultFDroidAPIBaseURL = "https://f-droid.org/api/v1"
	defaultFDroidRepoURL    = "https://f-droid.org/repo"
	defaultAPKPureBaseURL   = "https://d.apkpure.com"
	defaultHuggingFaceURL   = "https://huggingface.co"

	defaultResolveTimeout   = 20 * time.Second
	maxChecksumFileBytes    = 2 * 1024 * 1024 // 2 MiB max for SHA256SUMS / checksums.txt
	maxReleaseAPIBytes      = 8 * 1024 * 1024 // 8 MiB max for GitHub Release JSON
	userAgentHeader         = "cory-fast-dl/1.0"
)

var (
	androidPkgRegex          = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$`)
	bareGitHubShorthandRegex = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(@[A-Za-z0-9_./-]+)?$`)
)

// Options configures upstream base URLs (for production or offline SimCluster injection),
// transport factories, and WARP auto-detection hooks for Resolver.
type Options struct {
	HTTPClient       *http.Client
	ClientFactory    transport.ClientFactory
	GitHubAPIBaseURL string
	GitHubWebBaseURL string
	GitHubRawBaseURL string
	FDroidAPIBaseURL string
	FDroidRepoURL    string
	APKPureBaseURL   string
	HuggingFaceURL   string
	WARPAddr         string
	WARPDetector     func(ctx context.Context) (string, bool)
	Timeout          time.Duration
}

// Resolver resolves shorthand expressions and upstream URLs into verified direct-link matrices.
type Resolver struct {
	opts Options
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

// New constructs a Resolver with production defaults applied to any omitted Options fields.
func New(opts Options) *Resolver {
	opts.GitHubAPIBaseURL = firstNonEmpty(opts.GitHubAPIBaseURL, os.Getenv("CORY_GITHUB_API_URL"), defaultGitHubAPIBaseURL)
	opts.GitHubWebBaseURL = firstNonEmpty(opts.GitHubWebBaseURL, os.Getenv("CORY_GITHUB_WEB_URL"), defaultGitHubWebBaseURL)
	opts.GitHubRawBaseURL = firstNonEmpty(opts.GitHubRawBaseURL, os.Getenv("CORY_GITHUB_RAW_URL"), defaultGitHubRawBaseURL)
	opts.FDroidAPIBaseURL = firstNonEmpty(opts.FDroidAPIBaseURL, os.Getenv("CORY_FDROID_API_URL"), defaultFDroidAPIBaseURL)
	opts.FDroidRepoURL = firstNonEmpty(opts.FDroidRepoURL, os.Getenv("CORY_FDROID_REPO_URL"), defaultFDroidRepoURL)
	opts.APKPureBaseURL = firstNonEmpty(opts.APKPureBaseURL, os.Getenv("CORY_APKPURE_BASE_URL"), defaultAPKPureBaseURL)
	opts.HuggingFaceURL = firstNonEmpty(opts.HuggingFaceURL, os.Getenv("CORY_HUGGINGFACE_URL"), defaultHuggingFaceURL)
	opts.GitHubAPIBaseURL = strings.TrimRight(opts.GitHubAPIBaseURL, "/")
	opts.GitHubWebBaseURL = strings.TrimRight(opts.GitHubWebBaseURL, "/")
	opts.GitHubRawBaseURL = strings.TrimRight(opts.GitHubRawBaseURL, "/")
	opts.FDroidAPIBaseURL = strings.TrimRight(opts.FDroidAPIBaseURL, "/")
	opts.FDroidRepoURL = strings.TrimRight(opts.FDroidRepoURL, "/")
	opts.APKPureBaseURL = strings.TrimRight(opts.APKPureBaseURL, "/")
	opts.HuggingFaceURL = strings.TrimRight(opts.HuggingFaceURL, "/")
	if opts.Timeout <= 0 {
		opts.Timeout = defaultResolveTimeout
	}
	if opts.ClientFactory == nil {
		opts.ClientFactory = transport.NewHTTPClient
	}
	return &Resolver{opts: opts}
}

// Resolve resolves req.Input into a complete ResolveResult containing official metadata,
// trusted upstream ChecksumSpec (when available), compliance warnings, and candidate links.
func (r *Resolver) Resolve(ctx context.Context, req types.ResolveRequest) (*types.ResolveResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	input := strings.TrimSpace(req.Input)
	if input == "" {
		return nil, errors.New("resolver: empty input target")
	}

	client, err := r.clientForRequest(req)
	if err != nil {
		return nil, err
	}

	lower := strings.ToLower(input)
	switch {
	case strings.HasPrefix(lower, "gh://"):
		return r.resolveGitHubShorthand(ctx, client, req, input)

	case strings.HasPrefix(lower, "hf://"):
		return r.resolveHuggingFaceShorthand(ctx, client, req, input)

	case strings.HasPrefix(lower, "apkpure://"):
		pkg := strings.Trim(strings.TrimSpace(input[len("apkpure://"):]), "/")
		if pkg == "" {
			return nil, errors.New("resolver: empty package name in apkpure:// URI")
		}
		probeURL := fmt.Sprintf("%s/b/APK/%s?version=latest", r.opts.APKPureBaseURL, url.PathEscape(pkg))
		return r.resolveAPKPure(ctx, client, req, probeURL, pkg)

	case strings.HasPrefix(lower, "fdroid://"):
		pkg := strings.Trim(strings.TrimSpace(input[len("fdroid://"):]), "/")
		if pkg == "" {
			return nil, errors.New("resolver: empty package name in fdroid:// URI")
		}
		return r.resolveFDroidPackage(ctx, client, req, pkg, nil)
	}

	if !strings.Contains(input, "://") {
		if bareGitHubShorthandRegex.MatchString(input) && !strings.HasPrefix(lower, "github.com/") && !strings.HasPrefix(lower, "huggingface.co/") {
			return r.resolveGitHubShorthand(ctx, client, req, "gh://"+input)
		}
		if isLikelyAndroidPackage(input) {
			return r.resolveFDroidPackage(ctx, client, req, input, nil)
		}
	}

	parsed, err := url.Parse(input)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("resolver: unsupported input %q (expected https:// URL or gh://, hf://, apkpure://, fdroid:// shorthand)", types.RedactURL(input))
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && scheme != "http" {
		return nil, fmt.Errorf("resolver: unsupported URL scheme %q", parsed.Scheme)
	}
	if scheme == "http" && !transport.IsLoopbackHost(parsed.Host) {
		return nil, fmt.Errorf("resolver: insecure plaintext http:// URL %q is blocked (only https:// or loopback http://127.0.0.1 / localhost is allowed)", types.RedactURL(input))
	}

	// Route custom-injected test base URLs as well as real production domains.
	if r.matchesBaseURL(input, r.opts.APKPureBaseURL) || isAPKPureHost(parsed.Host) {
		pkg := extractAndroidPackage(parsed)
		return r.resolveAPKPure(ctx, client, req, input, pkg)
	}

	if r.matchesBaseURL(input, r.opts.HuggingFaceURL) || isHostOrSubdomain(parsed.Host, "huggingface.co") {
		return r.resolveHuggingFaceURL(ctx, client, req, input)
	}

	if r.matchesBaseURL(input, r.opts.GitHubRawBaseURL) || isHostOrSubdomain(parsed.Host, "raw.githubusercontent.com") {
		return r.resolveDirectBinary(ctx, client, req, input, types.SourceGitHubRaw)
	}

	if r.matchesBaseURL(input, r.opts.GitHubWebBaseURL) || isHostOrSubdomain(parsed.Host, "github.com") {
		return r.resolveGitHubWebURL(ctx, client, req, input)
	}

	if r.matchesBaseURL(input, r.opts.FDroidRepoURL) {
		return r.resolveDirectBinary(ctx, client, req, input, types.SourceFDroid)
	}
	if isHostOrSubdomain(parsed.Host, "f-droid.org") {
		if strings.Contains(parsed.Path, "/packages/") {
			if pkg := extractAndroidPackage(parsed); pkg != "" {
				return r.resolveFDroidPackage(ctx, client, req, pkg, nil)
			}
		}
		return r.resolveDirectBinary(ctx, client, req, input, types.SourceFDroid)
	}

	return r.resolveDirectBinary(ctx, client, req, input, types.SourceGenericHTTPS)
}

func (r *Resolver) clientForRequest(req types.ResolveRequest) (*http.Client, error) {
	if r.opts.HTTPClient != nil {
		return r.opts.HTTPClient, nil
	}
	if proxyURL := strings.TrimSpace(req.PreferredProxy); proxyURL != "" {
		return r.opts.ClientFactory(types.RouteConfig{
			ID:       "resolve-proxy",
			Name:     "Resolve via Preferred Proxy",
			Kind:     types.RouteProxy,
			ProxyURL: proxyURL,
		}, r.opts.Timeout)
	}
	return r.opts.ClientFactory(types.RouteConfig{
		ID:   "resolve-direct",
		Name: "Resolve Direct",
		Kind: types.RouteDirect,
	}, r.opts.Timeout)
}

func (r *Resolver) resolveWARPForCandidates(ctx context.Context, req types.ResolveRequest) (addr string, include bool) {
	if r.opts.WARPDetector != nil {
		if detected, ok := r.opts.WARPDetector(ctx); ok && detected != "" {
			return detected, true
		}
	}
	if strings.TrimSpace(r.opts.WARPAddr) != "" && req.UseWARP {
		return r.opts.WARPAddr, true
	}
	if req.UseWARP {
		return r.opts.WARPAddr, true
	}
	return "", false
}

func (r *Resolver) finalizeResult(ctx context.Context, req types.ResolveRequest, res *types.ResolveResult) *types.ResolveResult {
	res.Input = strings.TrimSpace(req.Input)
	res.FileName = sanitizeOutputFileName(res.FileName)
	res.ResolvedAt = time.Now().UTC()
	warpAddr, includeWARP := r.resolveWARPForCandidates(ctx, req)
	res.Candidates = BuildCandidates(
		res.OriginURL,
		res.FileName,
		req.Mirrors,
		req.PreferredProxy,
		warpAddr,
		includeWARP,
	)
	return res
}

func (r *Resolver) matchesBaseURL(rawInput, base string) bool {
	if base == "" {
		return false
	}
	inLower := strings.ToLower(rawInput)
	bLower := strings.ToLower(strings.TrimRight(base, "/"))
	return inLower == bLower || strings.HasPrefix(inLower, bLower+"/")
}

func stripBasePath(rawInput, base string) (string, bool) {
	bTrim := strings.TrimRight(base, "/")
	if len(rawInput) < len(bTrim) {
		return "", false
	}
	if !strings.EqualFold(rawInput[:len(bTrim)], bTrim) {
		return "", false
	}
	rest := rawInput[len(bTrim):]
	if rest != "" && !strings.HasPrefix(rest, "/") {
		return "", false
	}
	return rest, true
}

func isHostOrSubdomain(hostPort, domain string) bool {
	h := strings.ToLower(strings.TrimSpace(hostPort))
	if idx := strings.LastIndexByte(h, ':'); idx > 0 && !strings.Contains(h, "]") {
		h = h[:idx]
	}
	d := strings.ToLower(domain)
	return h == d || strings.HasSuffix(h, "."+d)
}

func isAPKPureHost(hostPort string) bool {
	return isHostOrSubdomain(hostPort, "apkpure.com") || isHostOrSubdomain(hostPort, "apkpure.net")
}

func extractAndroidPackage(u *url.URL) string {
	if u == nil {
		return ""
	}
	if qPkg := strings.TrimSpace(u.Query().Get("package_name")); androidPkgRegex.MatchString(qPkg) {
		return qPkg
	}
	segments := strings.Split(strings.Trim(u.Path, "/"), "/")
	// Scan from right to left (ignoring trailing "download" / "versions") for Java/Android reverse-DNS identifier.
	for i := len(segments) - 1; i >= 0; i-- {
		seg, err := url.PathUnescape(strings.TrimSpace(segments[i]))
		if err != nil {
			seg = strings.TrimSpace(segments[i])
		}
		seg = strings.TrimSuffix(seg, ".apk")
		seg = strings.TrimSuffix(seg, ".xapk")
		if androidPkgRegex.MatchString(seg) {
			return seg
		}
	}
	return ""
}

// ============================================================================
// 1. GitHub Releases & Raw Resolution
// ============================================================================

type ghReleasePayload struct {
	TagName string           `json:"tag_name"`
	Name    string           `json:"name"`
	Assets  []ghAssetPayload `json:"assets"`
}

type ghAssetPayload struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	BrowserDownloadURL string `json:"browser_download_url"`
	ContentType        string `json:"content_type"`
	Digest             string `json:"digest"`
}

func (r *Resolver) resolveGitHubShorthand(ctx context.Context, client *http.Client, req types.ResolveRequest, input string) (*types.ResolveResult, error) {
	spec := strings.Trim(strings.TrimSpace(input[len("gh://"):]), "/")
	tag := ""
	if atIdx := strings.LastIndexByte(spec, '@'); atIdx > 0 {
		tag = strings.TrimSpace(spec[atIdx+1:])
		spec = strings.TrimSpace(spec[:atIdx])
	}
	parts := strings.Split(spec, "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return nil, fmt.Errorf("resolver: invalid GitHub shorthand %q (expected gh://owner/repo or gh://owner/repo@tag)", input)
	}
	owner, repo := parts[0], parts[1]
	if len(parts) >= 5 && parts[2] == "releases" && parts[3] == "tag" {
		tag = strings.Join(parts[4:], "/")
	}
	return r.resolveGitHubReleaseByAPI(ctx, client, req, owner, repo, tag)
}

func (r *Resolver) resolveGitHubWebURL(ctx context.Context, client *http.Client, req types.ResolveRequest, rawURL string) (*types.ResolveResult, error) {
	relPath := ""
	if stripped, ok := stripBasePath(rawURL, r.opts.GitHubWebBaseURL); ok {
		relPath = stripped
	} else {
		u, err := url.Parse(rawURL)
		if err != nil {
			return nil, err
		}
		relPath = u.Path
	}

	// Strip query/fragment from relPath if stripBasePath retained them.
	if qIdx := strings.IndexAny(relPath, "?#"); qIdx >= 0 {
		relPath = relPath[:qIdx]
	}
	parts := strings.Split(strings.Trim(relPath, "/"), "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return nil, fmt.Errorf("resolver: invalid GitHub URL %q", types.RedactURL(rawURL))
	}
	owner := parts[0]
	repo := strings.TrimSuffix(parts[1], ".git")

	// https://github.com/{owner}/{repo}
	if len(parts) == 2 {
		return r.resolveGitHubReleaseByAPI(ctx, client, req, owner, repo, "")
	}

	switch parts[2] {
	case "releases":
		// .../releases or .../releases/latest
		if len(parts) == 3 || (len(parts) == 4 && parts[3] == "latest") {
			return r.resolveGitHubReleaseByAPI(ctx, client, req, owner, repo, "")
		}
		// .../releases/tag/{tag...}
		if len(parts) >= 5 && parts[3] == "tag" {
			tag := strings.Join(parts[4:], "/")
			return r.resolveGitHubReleaseByAPI(ctx, client, req, owner, repo, tag)
		}
		// .../releases/download/{tag}/{file...}
		if len(parts) >= 6 && parts[3] == "download" {
			return r.resolveDirectGitHubReleaseAsset(ctx, client, req, rawURL, owner, repo, parts[4], strings.Join(parts[5:], "/"))
		}
		return nil, fmt.Errorf("resolver: unsupported GitHub releases path in %q", types.RedactURL(rawURL))

	case "blob", "raw":
		if len(parts) < 5 {
			return nil, fmt.Errorf("resolver: incomplete GitHub %s URL %q", parts[2], types.RedactURL(rawURL))
		}
		ref := parts[3]
		filePath := strings.Join(parts[4:], "/")
		rawDirectURL := fmt.Sprintf("%s/%s/%s/%s/%s", r.opts.GitHubRawBaseURL, owner, repo, ref, filePath)
		return r.resolveDirectBinary(ctx, client, req, rawDirectURL, types.SourceGitHubRaw)

	default:
		return r.resolveDirectBinary(ctx, client, req, rawURL, types.SourceGenericHTTPS)
	}
}

func (r *Resolver) resolveGitHubReleaseByAPI(
	ctx context.Context,
	client *http.Client,
	req types.ResolveRequest,
	owner, repo, tag string,
) (*types.ResolveResult, error) {
	var apiURL string
	if tag == "" || strings.EqualFold(tag, "latest") {
		apiURL = fmt.Sprintf("%s/repos/%s/%s/releases/latest", r.opts.GitHubAPIBaseURL, url.PathEscape(owner), url.PathEscape(repo))
	} else {
		apiURL = fmt.Sprintf("%s/repos/%s/%s/releases/tags/%s", r.opts.GitHubAPIBaseURL, url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(tag))
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, fmt.Errorf("resolver: build GitHub API request: %w", err)
	}
	httpReq.Header.Set("Accept", "application/vnd.github+json")
	httpReq.Header.Set("User-Agent", userAgentHeader)

	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("resolver: fetch GitHub release API %s: %w", types.RedactURL(apiURL), err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReleaseAPIBytes))
	if err != nil {
		return nil, fmt.Errorf("resolver: read GitHub release API response: %w", err)
	}

	if cType, matched := DetectBotChallenge(resp.StatusCode, resp.Header, body); matched {
		w := types.BotChallengeWarning{
			Site:          "GitHub",
			TriggerURL:    types.RedactURL(apiURL),
			StatusCode:    resp.StatusCode,
			ChallengeType: cType,
			Message:       "upstream presented human verification challenge; automated bypass is prohibited",
		}
		return nil, &BotChallengeError{Warning: w}
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("resolver: GitHub release API %s returned HTTP %d", types.RedactURL(apiURL), resp.StatusCode)
	}

	var release ghReleasePayload
	if err := json.Unmarshal(body, &release); err != nil {
		return nil, fmt.Errorf("resolver: decode GitHub release JSON: %w", err)
	}
	if len(release.Assets) == 0 {
		return nil, fmt.Errorf("resolver: GitHub release %s/%s (%s) contains no downloadable binary assets", owner, repo, release.TagName)
	}

	selected, err := selectBestGitHubAsset(release.Assets, req.OS, req.Arch, req.AssetFilter)
	if err != nil {
		return nil, err
	}

	var checksum *types.ChecksumSpec
	// Priority 1: Official GitHub Release Asset native "digest" field (e.g. "sha256:...").
	if rawDigest := strings.TrimSpace(selected.Digest); rawDigest != "" {
		if parsedSpec, pErr := types.ParseChecksumFlag(rawDigest); pErr == nil {
			parsedSpec.FromFlag = false
			parsedSpec.TrustedOrigin = true
			parsedSpec.SourceURL = apiURL
			checksum = parsedSpec
		}
	}

	// Priority 2: Official checksum sidecar or SHA256SUMS / checksums.txt in the same release.
	if checksum == nil {
		checksum = r.extractGitHubReleaseSidecarChecksum(ctx, client, release.Assets, selected.Name)
	}

	acceptRanges := true
	fileSize := selected.Size
	etag := ""

	// Best-effort lightweight probe to capture ETag and confirm Accept-Ranges/FileSize.
	if meta, probeErr := r.probeBinaryMetadata(ctx, client, selected.BrowserDownloadURL); probeErr == nil {
		if meta.fileSize > 0 {
			fileSize = meta.fileSize
		}
		acceptRanges = meta.acceptRanges
		etag = meta.etag
	}

	res := &types.ResolveResult{
		Source:       types.SourceGitHubRelease,
		FileName:     selected.Name,
		FileSize:     fileSize,
		AcceptRanges: acceptRanges,
		ETag:         etag,
		OriginURL:    selected.BrowserDownloadURL,
		Checksum:     checksum,
	}
	return r.finalizeResult(ctx, req, res), nil
}

func (r *Resolver) resolveDirectGitHubReleaseAsset(
	ctx context.Context,
	client *http.Client,
	req types.ResolveRequest,
	assetURL, owner, repo, tag, assetName string,
) (*types.ResolveResult, error) {
	res, err := r.resolveDirectBinary(ctx, client, req, assetURL, types.SourceGitHubRelease)
	if err != nil {
		return nil, err
	}
	// If sibling .sha256 / SHA256SUMS wasn't found via direct directory probing, try GitHub Release API for native digest.
	if res.Checksum == nil && owner != "" && repo != "" && tag != "" {
		apiURL := fmt.Sprintf("%s/repos/%s/%s/releases/tags/%s", r.opts.GitHubAPIBaseURL, url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(tag))
		if httpReq, rErr := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil); rErr == nil {
			httpReq.Header.Set("Accept", "application/vnd.github+json")
			httpReq.Header.Set("User-Agent", userAgentHeader)
			if resp, dErr := client.Do(httpReq); dErr == nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, maxReleaseAPIBytes))
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					var release ghReleasePayload
					if json.Unmarshal(body, &release) == nil {
						targetBase := path.Base(assetName)
						for _, a := range release.Assets {
							if strings.EqualFold(a.Name, targetBase) && strings.TrimSpace(a.Digest) != "" {
								if spec, pErr := types.ParseChecksumFlag(a.Digest); pErr == nil {
									spec.FromFlag = false
									spec.TrustedOrigin = true
									spec.SourceURL = apiURL
									res.Checksum = spec
									break
								}
							}
						}
					}
				}
			}
		}
	}
	return res, nil
}

func (r *Resolver) extractGitHubReleaseSidecarChecksum(
	ctx context.Context,
	client *http.Client,
	assets []ghAssetPayload,
	targetAssetName string,
) *types.ChecksumSpec {
	targetLower := strings.ToLower(targetAssetName)

	// Rank candidate checksum assets: exact per-file sidecars first, then common manifests.
	var ordered []ghAssetPayload
	for _, a := range assets {
		n := strings.ToLower(a.Name)
		if n == targetLower+".sha256" || n == targetLower+".sha256sum" || n == targetLower+".sha512" || n == targetLower+".md5" {
			ordered = append(ordered, a)
		}
	}
	for _, a := range assets {
		n := strings.ToLower(a.Name)
		if n == "sha256sums" || n == "sha256sums.txt" || n == "checksums.txt" || n == "shasums256.txt" ||
			strings.Contains(n, "checksum") || strings.Contains(n, "sha256sum") {
			ordered = append(ordered, a)
		}
	}

	for _, cAsset := range ordered {
		if strings.TrimSpace(cAsset.BrowserDownloadURL) == "" {
			continue
		}
		if spec := r.fetchAndParseOfficialChecksum(ctx, client, cAsset.BrowserDownloadURL, "", targetAssetName); spec != nil {
			return spec
		}
	}
	return nil
}

func selectBestGitHubAsset(assets []ghAssetPayload, targetOS, targetArch, assetFilter string) (ghAssetPayload, error) {
	filter := strings.TrimSpace(assetFilter)
	filterLower := strings.ToLower(filter)

	var candidates []ghAssetPayload
	for _, a := range assets {
		if strings.TrimSpace(a.Name) == "" || strings.TrimSpace(a.BrowserDownloadURL) == "" {
			continue
		}
		if filter != "" {
			matchedGlob, _ := filepath.Match(filterLower, strings.ToLower(a.Name))
			if matchedGlob || strings.Contains(strings.ToLower(a.Name), filterLower) {
				candidates = append(candidates, a)
			}
			continue
		}
		if isSidecarMetadataAsset(a.Name) {
			continue
		}
		candidates = append(candidates, a)
	}

	if len(candidates) == 0 {
		if filter != "" {
			return ghAssetPayload{}, fmt.Errorf("resolver: no GitHub release asset matched filter %q", filter)
		}
		return ghAssetPayload{}, errors.New("resolver: no binary assets found in GitHub release (only checksum/signature metadata files present)")
	}

	explicitOS := normalizeOS(targetOS)
	defaultOS := normalizeOS(runtime.GOOS)
	explicitArch := normalizeArch(targetArch)
	defaultArch := normalizeArch(runtime.GOARCH)

	bestIdx := 0
	bestScore := -1_000_000

	for i, a := range candidates {
		score := scoreAssetName(a.Name, explicitOS, defaultOS, explicitArch, defaultArch)
		if score > bestScore {
			bestScore = score
			bestIdx = i
		}
	}
	return candidates[bestIdx], nil
}

func isSidecarMetadataAsset(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "sha256sums" || lower == "sha256sums.txt" || lower == "sha512sums" ||
		lower == "checksums.txt" || lower == "shasums256.txt" || lower == "md5sums" {
		return true
	}
	sidecarSuffixes := []string{
		".sha256", ".sha256sum", ".sha512", ".sha512sum", ".md5",
		".sig", ".asc", ".minisig", ".pem", ".sbom", ".sbom.json", ".intoto.jsonl", ".txt",
	}
	for _, suf := range sidecarSuffixes {
		if strings.HasSuffix(lower, suf) {
			return true
		}
	}
	return false
}

func normalizeOS(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "linux":
		return "linux"
	case "darwin", "macos", "mac", "osx":
		return "darwin"
	case "windows", "win", "win32", "win64":
		return "windows"
	case "android":
		return "android"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func normalizeArch(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "amd64", "x86_64", "x64":
		return "amd64"
	case "arm64", "aarch64", "arm64-v8a":
		return "arm64"
	case "386", "i386", "i686", "x86":
		return "386"
	case "arm", "armv7", "armeabi-v7a", "armhf":
		return "arm"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func scoreAssetName(name, explicitOS, defaultOS, explicitArch, defaultArch string) int {
	lower := strings.ToLower(name)
	score := 0

	osTokens := map[string][]string{
		"linux":   {"linux", ".deb", ".rpm", ".appimage"},
		"darwin":  {"darwin", "macos", "osx", "apple-darwin", ".dmg", ".pkg"},
		"windows": {"windows", "win64", "win32", "-win-", "_win_", ".exe", ".msi"},
		"android": {"android", ".apk"},
	}

	targetOS := explicitOS
	osMatchWeight := 60
	osConflictPenalty := 50
	if targetOS == "" {
		targetOS = defaultOS
		osMatchWeight = 15
		osConflictPenalty = 10
	}

	if targetOS != "" {
		for osKey, tokens := range osTokens {
			matched := false
			for _, tok := range tokens {
				if strings.Contains(lower, tok) {
					matched = true
					break
				}
			}
			if matched {
				if osKey == targetOS {
					score += osMatchWeight
				} else {
					score -= osConflictPenalty
				}
			}
		}
	}

	archTokens := map[string][]string{
		"amd64": {"amd64", "x86_64", "x64", "win64"},
		"arm64": {"arm64", "aarch64", "arm64-v8a"},
		"386":   {"i386", "i686", "386", "win32", "x86."},
		"arm":   {"armv7", "armeabi-v7a", "armhf"},
	}

	targetArch := explicitArch
	archMatchWeight := 45
	archConflictPenalty := 35
	if targetArch == "" {
		targetArch = defaultArch
		archMatchWeight = 12
		archConflictPenalty = 8
	}

	if targetArch != "" {
		for archKey, tokens := range archTokens {
			matched := false
			for _, tok := range tokens {
				if strings.Contains(lower, tok) {
					matched = true
					break
				}
			}
			if matched {
				if archKey == targetArch {
					score += archMatchWeight
				} else {
					score -= archConflictPenalty
				}
			}
		}
		if strings.Contains(lower, "universal") || strings.Contains(lower, "all") || strings.Contains(lower, "noarch") {
			score += 5
		}
	}

	// Bonus for standard installer / archive extensions.
	packageExts := []string{
		".tar.gz", ".tgz", ".tar.xz", ".zip", ".apk", ".exe", ".msi", ".dmg", ".deb", ".appimage", ".rpm", ".pkg",
	}
	for _, ext := range packageExts {
		if strings.HasSuffix(lower, ext) {
			score += 20
			break
		}
	}

	return score
}

// ============================================================================
// 2. APKPure Zero-Bypass Public Probe & Compliant F-Droid Fallback
// ============================================================================

type fdroidPackageResp struct {
	PackageName          string `json:"packageName"`
	SuggestedVersionCode int    `json:"suggestedVersionCode"`
	Packages             []struct {
		VersionName string `json:"versionName"`
		VersionCode int    `json:"versionCode"`
		SHA256      string `json:"sha256,omitempty"`
	} `json:"packages"`
}

func (r *Resolver) resolveAPKPure(
	ctx context.Context,
	client *http.Client,
	req types.ResolveRequest,
	probeURL string,
	pkgName string,
) (*types.ResolveResult, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return nil, fmt.Errorf("resolver: build APKPure probe request: %w", err)
	}
	httpReq.Header.Set("User-Agent", userAgentHeader)
	httpReq.Header.Set("Range", "bytes=0-4095")

	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("resolver: probe APKPure %s: %w", types.RedactURL(probeURL), err)
	}
	sample, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	_ = resp.Body.Close()

	// Compliance Red-Line Check: ZERO bypass attempts on Cloudflare Turnstile / CAPTCHA / 403 gate!
	cType, challenged := DetectBotChallenge(resp.StatusCode, resp.Header, sample)
	if !challenged && (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusServiceUnavailable) {
		cType = types.ChallengeHTTP403
		challenged = true
	}

	if challenged {
		warning := &types.BotChallengeWarning{
			Site:          "APKPure",
			TriggerURL:    types.RedactURL(probeURL),
			StatusCode:    resp.StatusCode,
			ChallengeType: cType,
			Message:       "APKPure requires interactive browser human verification (Cloudflare Turnstile/CAPTCHA); automated bypass is strictly prohibited",
		}

		// Automatic compliant fallback: query F-Droid official open-source repository API.
		if pkgName != "" {
			if fallbackRes, fbErr := r.resolveFDroidPackage(ctx, client, req, pkgName, warning); fbErr == nil && fallbackRes != nil {
				return fallbackRes, nil
			}
		}

		warning.Message = "APKPure requires human verification and package is not available on compliant open-source F-Droid fallback; please download manually in a browser and verify with 'cory-dl verify'"
		return nil, &BotChallengeError{Warning: *warning}
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return nil, fmt.Errorf("resolver: APKPure returned HTTP %d for %s", resp.StatusCode, types.RedactURL(probeURL))
	}

	// If response was a direct unchallenged APK payload:
	finalURL := probeURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	fileName := extractFileName(resp.Header, finalURL)
	if fileName == "download.bin" && pkgName != "" {
		fileName = pkgName + ".apk"
	}
	if !strings.HasSuffix(strings.ToLower(fileName), ".apk") && !strings.HasSuffix(strings.ToLower(fileName), ".xapk") && pkgName != "" {
		fileName = pkgName + ".apk"
	}
	fileSize, acceptRanges := parseSizeAndRange(resp)
	etag := cleanETag(resp.Header.Get("ETag"))

	res := &types.ResolveResult{
		Source:       types.SourceAPKPure,
		FileName:     fileName,
		FileSize:     fileSize,
		AcceptRanges: acceptRanges,
		ETag:         etag,
		OriginURL:    finalURL,
	}
	return r.finalizeResult(ctx, req, res), nil
}

func (r *Resolver) resolveFDroidPackage(
	ctx context.Context,
	client *http.Client,
	req types.ResolveRequest,
	pkgName string,
	challengeWarning *types.BotChallengeWarning,
) (*types.ResolveResult, error) {
	apiURL := fmt.Sprintf("%s/packages/%s", r.opts.FDroidAPIBaseURL, url.PathEscape(pkgName))
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("User-Agent", userAgentHeader)

	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("resolver: query F-Droid API %s: %w", types.RedactURL(apiURL), err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxReleaseAPIBytes))
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("resolver: package %q not found on F-Droid (HTTP %d)", pkgName, resp.StatusCode)
	}

	var pkgInfo fdroidPackageResp
	if err := json.Unmarshal(body, &pkgInfo); err != nil {
		return nil, fmt.Errorf("resolver: decode F-Droid package JSON: %w", err)
	}

	verCode := pkgInfo.SuggestedVersionCode
	apiSHA256 := ""
	if verCode <= 0 && len(pkgInfo.Packages) > 0 {
		for _, p := range pkgInfo.Packages {
			if p.VersionCode > verCode {
				verCode = p.VersionCode
				apiSHA256 = p.SHA256
			}
		}
	} else {
		for _, p := range pkgInfo.Packages {
			if p.VersionCode == verCode && p.SHA256 != "" {
				apiSHA256 = p.SHA256
				break
			}
		}
	}
	if verCode <= 0 {
		return nil, fmt.Errorf("resolver: F-Droid package %q has no published versionCode", pkgName)
	}

	fileName := fmt.Sprintf("%s_%d.apk", pkgName, verCode)
	apkURL := fmt.Sprintf("%s/%s", r.opts.FDroidRepoURL, fileName)

	var fileSize int64
	acceptRanges := true
	etag := ""
	if meta, mErr := r.probeBinaryMetadata(ctx, client, apkURL); mErr == nil {
		fileSize = meta.fileSize
		acceptRanges = meta.acceptRanges
		etag = meta.etag
	}

	var checksum *types.ChecksumSpec
	if isHexLen(apiSHA256, 64) {
		checksum = &types.ChecksumSpec{
			Algo:          types.HashSHA256,
			ExpectedHex:   strings.ToLower(apiSHA256),
			SourceURL:     apiURL,
			TrustedOrigin: true,
		}
	}
	if checksum == nil {
		checksum = r.probeSameOriginChecksums(ctx, client, apkURL, fileName)
	}

	res := &types.ResolveResult{
		Source:       types.SourceFDroid,
		FileName:     fileName,
		FileSize:     fileSize,
		AcceptRanges: acceptRanges,
		ETag:         etag,
		OriginURL:    apkURL,
		Checksum:     checksum,
	}

	if challengeWarning != nil {
		wCopy := *challengeWarning
		wCopy.FallbackSource = "F-Droid"
		wCopy.FallbackURL = apkURL
		res.Challenge = &wCopy
		res.Warnings = append(res.Warnings, wCopy.String())
	}

	return r.finalizeResult(ctx, req, res), nil
}

// ============================================================================
// 3. HuggingFace Resolution (/resolve/ Normalization + X-Linked-Etag LFS SHA-256)
// ============================================================================

func (r *Resolver) resolveHuggingFaceShorthand(
	ctx context.Context,
	client *http.Client,
	req types.ResolveRequest,
	input string,
) (*types.ResolveResult, error) {
	// Formats:
	//   hf://org/repo/path/to/file
	//   hf://org/repo@rev/path/to/file
	//   hf://datasets/org/repo[@rev]/path/to/file
	//   hf://spaces/org/repo[@rev]/path/to/file
	spec := strings.Trim(strings.TrimSpace(input[len("hf://"):]), "/")
	parts := strings.Split(spec, "/")

	prefix := ""
	idx := 0
	if len(parts) >= 4 && (parts[0] == "datasets" || parts[0] == "spaces") {
		prefix = "/" + parts[0]
		idx = 1
	}
	if len(parts)-idx < 3 {
		return nil, fmt.Errorf("resolver: invalid HuggingFace shorthand %q (expected hf://org/repo/path/to/file or hf://org/repo@rev/path/to/file)", input)
	}

	org := parts[idx]
	repoAndRev := parts[idx+1]
	rev := "main"
	repo := repoAndRev
	if atIdx := strings.IndexByte(repoAndRev, '@'); atIdx > 0 {
		repo = repoAndRev[:atIdx]
		if customRev := strings.TrimSpace(repoAndRev[atIdx+1:]); customRev != "" {
			rev = customRev
		}
	}
	filePath := strings.Join(parts[idx+2:], "/")
	if org == "" || repo == "" || filePath == "" {
		return nil, fmt.Errorf("resolver: incomplete HuggingFace shorthand %q", input)
	}

	resolveURL := fmt.Sprintf("%s%s/%s/%s/resolve/%s/%s", r.opts.HuggingFaceURL, prefix, org, repo, rev, filePath)
	return r.resolveHuggingFaceNormalized(ctx, client, req, resolveURL, path.Base(filePath))
}

func (r *Resolver) resolveHuggingFaceURL(
	ctx context.Context,
	client *http.Client,
	req types.ResolveRequest,
	rawURL string,
) (*types.ResolveResult, error) {
	relPath := ""
	if stripped, ok := stripBasePath(rawURL, r.opts.HuggingFaceURL); ok {
		relPath = stripped
	} else {
		u, err := url.Parse(rawURL)
		if err != nil {
			return nil, err
		}
		relPath = u.Path
	}
	if qIdx := strings.IndexAny(relPath, "?#"); qIdx >= 0 {
		relPath = relPath[:qIdx]
	}

	parts := strings.Split(strings.Trim(relPath, "/"), "/")
	prefix := ""
	idx := 0
	if len(parts) >= 5 && (parts[0] == "datasets" || parts[0] == "spaces") {
		prefix = "/" + parts[0]
		idx = 1
	}
	if len(parts)-idx < 5 {
		return nil, fmt.Errorf("resolver: invalid HuggingFace file URL %q", types.RedactURL(rawURL))
	}

	org := parts[idx]
	repo := parts[idx+1]
	mode := parts[idx+2] // "blob" | "resolve" | "raw"
	if mode != "blob" && mode != "resolve" && mode != "raw" {
		return nil, fmt.Errorf("resolver: unsupported HuggingFace URL path segment %q in %q", mode, types.RedactURL(rawURL))
	}
	rev := parts[idx+3]
	filePath := strings.Join(parts[idx+4:], "/")
	normalizedURL := fmt.Sprintf("%s%s/%s/%s/resolve/%s/%s", r.opts.HuggingFaceURL, prefix, org, repo, rev, filePath)
	return r.resolveHuggingFaceNormalized(ctx, client, req, normalizedURL, path.Base(filePath))
}

func (r *Resolver) resolveHuggingFaceNormalized(
	ctx context.Context,
	client *http.Client,
	req types.ResolveRequest,
	normalizedURL string,
	defaultFileName string,
) (*types.ResolveResult, error) {
	// Step 1: Send a non-redirecting HEAD request to the official HuggingFace endpoint so we capture
	// X-Linked-Etag (the 64-hex Git-LFS SHA-256) and X-Linked-Size before any 302 redirect to CDN/S3.
	noRedirectClient := *client
	noRedirectClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	headReq, err := http.NewRequestWithContext(ctx, http.MethodHead, normalizedURL, nil)
	if err != nil {
		return nil, err
	}
	headReq.Header.Set("User-Agent", userAgentHeader)

	resp, err := noRedirectClient.Do(headReq)
	if err != nil {
		return nil, fmt.Errorf("resolver: HEAD HuggingFace %s: %w", types.RedactURL(normalizedURL), err)
	}
	_ = resp.Body.Close()

	if cType, matched := DetectBotChallenge(resp.StatusCode, resp.Header, nil); matched {
		return nil, &BotChallengeError{
			Warning: types.BotChallengeWarning{
				Site:          "HuggingFace",
				TriggerURL:    types.RedactURL(normalizedURL),
				StatusCode:    resp.StatusCode,
				ChallengeType: cType,
				Message:       "HuggingFace presented a human verification challenge; automated bypass is prohibited",
			},
		}
	}

	if resp.StatusCode >= 400 && resp.StatusCode != http.StatusMethodNotAllowed {
		return nil, fmt.Errorf("resolver: HuggingFace %s returned HTTP %d", types.RedactURL(normalizedURL), resp.StatusCode)
	}

	var checksum *types.ChecksumSpec
	linkedETag := cleanETag(resp.Header.Get("X-Linked-Etag"))
	if isHexLen(linkedETag, 64) {
		checksum = &types.ChecksumSpec{
			Algo:          types.HashSHA256,
			ExpectedHex:   strings.ToLower(linkedETag),
			SourceURL:     normalizedURL,
			TrustedOrigin: true,
		}
	}

	var fileSize int64
	if rawLinkedSize := strings.TrimSpace(resp.Header.Get("X-Linked-Size")); rawLinkedSize != "" {
		if sz, pErr := strconv.ParseInt(rawLinkedSize, 10, 64); pErr == nil && sz > 0 {
			fileSize = sz
		}
	}
	if fileSize <= 0 && resp.StatusCode == http.StatusOK && resp.ContentLength > 0 {
		fileSize = resp.ContentLength
	}

	acceptRanges := strings.EqualFold(strings.TrimSpace(resp.Header.Get("Accept-Ranges")), "bytes")
	etag := cleanETag(resp.Header.Get("ETag"))
	if linkedETag != "" && etag == "" {
		etag = linkedETag
	}
	fileName := extractFileName(resp.Header, normalizedURL)
	if fileName == "download.bin" && defaultFileName != "" {
		fileName = defaultFileName
	}

	// If redirected (301/302/307/308) or HEAD didn't reveal size/range support, follow with standard binary probe.
	if fileSize <= 0 || !acceptRanges {
		if meta, mErr := r.probeBinaryMetadata(ctx, client, normalizedURL); mErr == nil {
			if fileSize <= 0 && meta.fileSize > 0 {
				fileSize = meta.fileSize
			}
			if meta.acceptRanges {
				acceptRanges = true
			}
			if etag == "" && meta.etag != "" {
				etag = meta.etag
			}
			if checksum == nil && isHexLen(meta.linkedETag, 64) {
				checksum = &types.ChecksumSpec{
					Algo:          types.HashSHA256,
					ExpectedHex:   strings.ToLower(meta.linkedETag),
					SourceURL:     normalizedURL,
					TrustedOrigin: true,
				}
			}
		}
	}

	res := &types.ResolveResult{
		Source:       types.SourceHuggingFace,
		FileName:     fileName,
		FileSize:     fileSize,
		AcceptRanges: acceptRanges,
		ETag:         etag,
		OriginURL:    normalizedURL,
		Checksum:     checksum,
	}
	return r.finalizeResult(ctx, req, res), nil
}

// ============================================================================
// 4. Generic HTTPS (and Loopback HTTP) Direct Binary Resolution
// ============================================================================

type binaryMeta struct {
	finalURL     string
	fileName     string
	fileSize     int64
	acceptRanges bool
	etag         string
	linkedETag   string
}

func (r *Resolver) resolveDirectBinary(
	ctx context.Context,
	client *http.Client,
	req types.ResolveRequest,
	targetURL string,
	source types.SourceKind,
) (*types.ResolveResult, error) {
	meta, err := r.probeBinaryMetadata(ctx, client, targetURL)
	if err != nil {
		return nil, err
	}

	checksum := r.probeSameOriginChecksums(ctx, client, targetURL, meta.fileName)

	res := &types.ResolveResult{
		Source:       source,
		FileName:     meta.fileName,
		FileSize:     meta.fileSize,
		AcceptRanges: meta.acceptRanges,
		ETag:         meta.etag,
		OriginURL:    targetURL,
		Checksum:     checksum,
	}
	return r.finalizeResult(ctx, req, res), nil
}

func (r *Resolver) probeBinaryMetadata(ctx context.Context, client *http.Client, targetURL string) (*binaryMeta, error) {
	meta := &binaryMeta{
		finalURL: targetURL,
	}

	// Attempt 1: Lightweight HEAD request.
	headReq, err := http.NewRequestWithContext(ctx, http.MethodHead, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("resolver: invalid URL %s: %w", types.RedactURL(targetURL), err)
	}
	headReq.Header.Set("User-Agent", userAgentHeader)

	var headStatus int
	headOK := false
	explicitNoRange := false

	if resp, hErr := client.Do(headReq); hErr == nil {
		_ = resp.Body.Close()
		headStatus = resp.StatusCode
		if cType, matched := DetectBotChallenge(resp.StatusCode, resp.Header, nil); matched {
			return nil, &BotChallengeError{
				Warning: types.BotChallengeWarning{
					Site:          hostLabel(targetURL),
					TriggerURL:    types.RedactURL(targetURL),
					StatusCode:    resp.StatusCode,
					ChallengeType: cType,
					Message:       "target presented human verification challenge; automated bypass is prohibited",
				},
			}
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			headOK = true
			if resp.Request != nil && resp.Request.URL != nil {
				meta.finalURL = resp.Request.URL.String()
			}
			meta.fileName = extractFileName(resp.Header, meta.finalURL)
			if resp.ContentLength > 0 {
				meta.fileSize = resp.ContentLength
			}
			ar := strings.ToLower(strings.TrimSpace(resp.Header.Get("Accept-Ranges")))
			if ar == "bytes" {
				meta.acceptRanges = true
			} else if ar == "none" {
				explicitNoRange = true
			}
			meta.etag = cleanETag(resp.Header.Get("ETag"))
			meta.linkedETag = cleanETag(resp.Header.Get("X-Linked-Etag"))
		}
	} else if errors.Is(hErr, transport.ErrHTTPSDowngrade) {
		return nil, hErr
	}

	// Attempt 2: Range: bytes=0-0 GET probe if HEAD failed, lacked size, or didn't specify Accept-Ranges.
	if !headOK || meta.fileSize <= 0 || (!meta.acceptRanges && !explicitNoRange) {
		rangeReq, rErr := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if rErr != nil {
			return nil, rErr
		}
		rangeReq.Header.Set("User-Agent", userAgentHeader)
		rangeReq.Header.Set("Range", "bytes=0-0")

		resp, gErr := client.Do(rangeReq)
		if gErr != nil {
			if headOK {
				return meta, nil
			}
			return nil, fmt.Errorf("resolver: probe %s: %w", types.RedactURL(targetURL), gErr)
		}
		sample, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		if cType, matched := DetectBotChallenge(resp.StatusCode, resp.Header, sample); matched {
			return nil, &BotChallengeError{
				Warning: types.BotChallengeWarning{
					Site:          hostLabel(targetURL),
					TriggerURL:    types.RedactURL(targetURL),
					StatusCode:    resp.StatusCode,
					ChallengeType: cType,
					Message:       "target presented human verification challenge; automated bypass is prohibited",
				},
			}
		}

		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
			if headOK {
				return meta, nil
			}
			status := resp.StatusCode
			if status == 0 {
				status = headStatus
			}
			return nil, fmt.Errorf("resolver: target %s returned HTTP %d", types.RedactURL(targetURL), status)
		}

		if resp.Request != nil && resp.Request.URL != nil {
			meta.finalURL = resp.Request.URL.String()
		}
		if name := extractFileName(resp.Header, meta.finalURL); meta.fileName == "" || meta.fileName == "download.bin" {
			meta.fileName = name
		}
		sz, ar := parseSizeAndRange(resp)
		if sz > 0 {
			meta.fileSize = sz
		}
		if ar {
			meta.acceptRanges = true
		}
		if meta.etag == "" {
			meta.etag = cleanETag(resp.Header.Get("ETag"))
		}
		if meta.linkedETag == "" {
			meta.linkedETag = cleanETag(resp.Header.Get("X-Linked-Etag"))
		}
	}

	if meta.fileName == "" {
		meta.fileName = extractFileName(nil, targetURL)
	}
	return meta, nil
}

func (r *Resolver) probeSameOriginChecksums(
	ctx context.Context,
	client *http.Client,
	originURL string,
	fileName string,
) *types.ChecksumSpec {
	u, err := url.Parse(originURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil
	}
	originHost := u.Host

	// Strip query/fragment when building sibling checksum URLs.
	cleanBase := *u
	cleanBase.RawQuery = ""
	cleanBase.Fragment = ""

	dirPath := path.Dir(cleanBase.Path)
	if dirPath == "." {
		dirPath = "/"
	}
	if !strings.HasSuffix(dirPath, "/") {
		dirPath += "/"
	}

	sidecar256 := cleanBase.String() + ".sha256"

	sha256SumsURL := cleanBase
	sha256SumsURL.Path = dirPath + "SHA256SUMS"

	checksumsTxtURL := cleanBase
	checksumsTxtURL.Path = dirPath + "checksums.txt"

	candidates := []string{
		sidecar256,
		sha256SumsURL.String(),
		checksumsTxtURL.String(),
	}

	for _, cURL := range candidates {
		if spec := r.fetchAndParseOfficialChecksum(ctx, client, cURL, originHost, fileName); spec != nil {
			return spec
		}
	}
	return nil
}

// fetchAndParseOfficialChecksum fetches a checksum manifest from checksumURL and marks
// TrustedOrigin: true ONLY when requiredOriginHost is empty (trusted API-supplied asset URL)
// or the final response host matches requiredOriginHost (preventing redirect-to-mirror spoofing).
func (r *Resolver) fetchAndParseOfficialChecksum(
	ctx context.Context,
	client *http.Client,
	checksumURL string,
	requiredOriginHost string,
	targetFileName string,
) *types.ChecksumSpec {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", userAgentHeader)

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil
	}
	// Verify provenance: if requiredOriginHost was specified, reject cross-host redirects to untrusted domains,
	// while permitting official first-party blob CDNs (e.g. github.com -> *.githubusercontent.com).
	if requiredOriginHost != "" && resp.Request != nil && resp.Request.URL != nil {
		if !isTrustedChecksumRedirectHost(requiredOriginHost, resp.Request.URL.Host) {
			return nil
		}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxChecksumFileBytes))
	if err != nil || len(body) == 0 {
		return nil
	}
	if _, challenged := DetectBotChallenge(resp.StatusCode, resp.Header, body); challenged {
		return nil
	}

	spec, ok := verifier.ParseChecksumManifest(string(body), targetFileName)
	if !ok || spec == nil {
		return nil
	}
	spec.SourceURL = checksumURL
	spec.TrustedOrigin = true
	spec.FromFlag = false
	if !spec.IsTrusted() {
		return nil
	}
	return spec
}

func isTrustedChecksumRedirectHost(originHost, finalHost string) bool {
	if strings.EqualFold(finalHost, originHost) {
		return true
	}
	if isHostOrSubdomain(originHost, "github.com") && isHostOrSubdomain(finalHost, "githubusercontent.com") {
		return true
	}
	if isHostOrSubdomain(originHost, "huggingface.co") && (isHostOrSubdomain(finalHost, "hf.co") || isHostOrSubdomain(finalHost, "huggingface.co")) {
		return true
	}
	return false
}

func isLikelyAndroidPackage(s string) bool {
	if !androidPkgRegex.MatchString(s) {
		return false
	}
	lower := strings.ToLower(s)
	for _, webTLD := range []string{".com", ".org", ".net", ".io", ".dev", ".cn", ".edu", ".gov", ".co"} {
		if strings.HasSuffix(lower, webTLD) {
			return false
		}
	}
	if strings.Count(lower, ".") >= 2 {
		return true
	}
	for _, rdns := range []string{"com.", "org.", "net.", "io.", "app.", "dev.", "de.", "me.", "eu.", "ch.", "uk.", "fr."} {
		if strings.HasPrefix(lower, rdns) {
			return true
		}
	}
	return false
}

func parseSizeAndRange(resp *http.Response) (size int64, acceptRanges bool) {
	if resp == nil {
		return 0, false
	}
	if strings.EqualFold(strings.TrimSpace(resp.Header.Get("Accept-Ranges")), "bytes") {
		acceptRanges = true
	}
	if resp.StatusCode == http.StatusPartialContent {
		acceptRanges = true
		// Parse Content-Range: bytes 0-0/123456
		cr := strings.TrimSpace(resp.Header.Get("Content-Range"))
		if slashIdx := strings.LastIndexByte(cr, '/'); slashIdx >= 0 {
			totalStr := strings.TrimSpace(cr[slashIdx+1:])
			if totalStr != "*" {
				if total, err := strconv.ParseInt(totalStr, 10, 64); err == nil && total > 0 {
					return total, true
				}
			}
		}
	}
	if resp.StatusCode == http.StatusOK && resp.ContentLength > 0 {
		size = resp.ContentLength
	}
	return size, acceptRanges
}

func extractFileName(hdr http.Header, rawURL string) string {
	if hdr != nil {
		if cd := strings.TrimSpace(hdr.Get("Content-Disposition")); cd != "" {
			if _, params, err := mime.ParseMediaType(cd); err == nil {
				for _, key := range []string{"filename*", "filename"} {
					if val := strings.TrimSpace(params[key]); val != "" {
						val = strings.TrimPrefix(val, "UTF-8''")
						val = strings.TrimPrefix(val, "utf-8''")
						if unescaped, uErr := url.PathUnescape(val); uErr == nil && unescaped != "" {
							val = unescaped
						}
						return sanitizeOutputFileName(val)
					}
				}
			}
		}
	}
	if u, err := url.Parse(rawURL); err == nil && u.Path != "" {
		base := path.Base(strings.TrimRight(u.Path, "/"))
		if unescaped, uErr := url.PathUnescape(base); uErr == nil && unescaped != "" {
			base = unescaped
		}
		if base != "" && base != "." && base != "/" {
			return sanitizeOutputFileName(base)
		}
	}
	return "download.bin"
}

func cleanETag(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "W/")
	s = strings.TrimPrefix(s, "w/")
	s = strings.Trim(s, `"`)
	return strings.TrimSpace(s)
}

func isHexLen(s string, wantLen int) bool {
	if len(s) != wantLen {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func hostLabel(rawURL string) string {
	if u, err := url.Parse(rawURL); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return "target"
}
