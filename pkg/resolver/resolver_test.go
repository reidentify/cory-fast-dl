package resolver_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/reidentify/cory-fast-dl/pkg/resolver"
	"github.com/reidentify/cory-fast-dl/pkg/simnet"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

func TestDetectBotChallenge_AllSignatures(t *testing.T) {
	t.Parallel()

	hdrCF := http.Header{}
	hdrCF.Set("Cf-Mitigated", "challenge")
	if cType, ok := resolver.DetectBotChallenge(http.StatusForbidden, hdrCF, nil); !ok || cType != types.ChallengeCloudflareTurnstile {
		t.Fatalf("expected Cf-Mitigated challenge match, got type=%q ok=%v", cType, ok)
	}

	samples := []struct {
		name     string
		status   int
		body     string
		wantType string
		wantOK   bool
	}{
		{
			name:     "Cloudflare Turnstile script URL",
			status:   403,
			body:     `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>`,
			wantType: types.ChallengeCloudflareTurnstile,
			wantOK:   true,
		},
		{
			name:     "Cloudflare Just a moment title",
			status:   503,
			body:     `<html><head><title>Just a moment...</title></head><body>window._cf_chl_opt={};</body></html>`,
			wantType: types.ChallengeCloudflareTurnstile,
			wantOK:   true,
		},
		{
			name:     "Attention Required Cloudflare",
			status:   403,
			body:     `<html><title>Attention Required! | Cloudflare</title></html>`,
			wantType: types.ChallengeCloudflareTurnstile,
			wantOK:   true,
		},
		{
			name:     "Google reCAPTCHA widget",
			status:   200,
			body:     `<div class="g-recaptcha" data-sitekey="abc"></div>`,
			wantType: types.ChallengeCaptcha,
			wantOK:   true,
		},
		{
			name:     "hCaptcha widget",
			status:   403,
			body:     `<div class="h-captcha" data-sitekey="xyz"></div><script src="https://js.hcaptcha.com/1/api.js"></script>`,
			wantType: types.ChallengeCaptcha,
			wantOK:   true,
		},
		{
			name:     "Normal APK binary header",
			status:   206,
			body:     "PK\x03\x04\x14\x00\x08\x00\x08\x00AndroidManifest.xml",
			wantType: "",
			wantOK:   false,
		},
		{
			name:     "Normal GitHub 404 JSON",
			status:   404,
			body:     `{"message":"Not Found"}`,
			wantType: "",
			wantOK:   false,
		},
	}

	for _, tc := range samples {
		t.Run(tc.name, func(t *testing.T) {
			gotType, gotOK := resolver.DetectBotChallenge(tc.status, nil, []byte(tc.body))
			if gotOK != tc.wantOK || gotType != tc.wantType {
				t.Fatalf("got (%q, %v), want (%q, %v)", gotType, gotOK, tc.wantType, tc.wantOK)
			}
		})
	}
}

func newTestResolver(cluster *simnet.SimCluster) *resolver.Resolver {
	return resolver.New(resolver.Options{
		GitHubAPIBaseURL: cluster.Origin.GitHubAPIBaseURL(),
		GitHubWebBaseURL: cluster.Origin.GitHubWebBaseURL(),
		GitHubRawBaseURL: cluster.Origin.GitHubRawBaseURL(),
		FDroidAPIBaseURL: cluster.Origin.FDroidAPIBaseURL(),
		FDroidRepoURL:    cluster.Origin.FDroidRepoURL(),
		APKPureBaseURL:   cluster.Origin.APKPureBaseURL(),
		HuggingFaceURL:   cluster.Origin.HuggingFaceBaseURL(),
		WARPAddr:         cluster.WARPProxy.Addr(),
	})
}

func TestResolve_GitHubReleasesNativeDigestSidecarAndRaw(t *testing.T) {
	t.Parallel()

	cluster, err := simnet.NewCluster(simnet.ClusterOptions{PayloadSize: 128 * 1024})
	if err != nil {
		t.Fatalf("NewCluster: %v", err)
	}
	defer func() { _ = cluster.Close() }()

	res := newTestResolver(cluster)
	ctx := context.Background()

	// 1. GitHub shorthand with native asset "digest": "sha256:..." and explicit OS/Arch selection
	got, err := res.Resolve(ctx, types.ResolveRequest{
		Input: "gh://cory/fasttool",
		OS:    "darwin",
		Arch:  "arm64",
	})
	if err != nil {
		t.Fatalf("Resolve gh://cory/fasttool: %v", err)
	}
	if got.Source != types.SourceGitHubRelease {
		t.Fatalf("expected SourceGitHubRelease, got %s", got.Source)
	}
	if !strings.Contains(got.FileName, "darwin-arm64.dmg") {
		t.Fatalf("expected darwin-arm64.dmg asset, got %q", got.FileName)
	}
	if got.Checksum == nil || !got.Checksum.IsTrusted() || got.Checksum.ExpectedHex != cluster.Origin.SHA256() {
		t.Fatalf("expected trusted native digest %s, got %+v", cluster.Origin.SHA256(), got.Checksum)
	}

	// 2. GitHub repo WITHOUT native digest field -> must auto-fetch SHA256SUMS from same release!
	noDigestRes, err := res.Resolve(ctx, types.ResolveRequest{
		Input: "gh://cory/nodigest-app@v2.0.0",
		OS:    "linux",
		Arch:  "amd64",
	})
	if err != nil {
		t.Fatalf("Resolve gh://cory/nodigest-app@v2.0.0: %v", err)
	}
	if noDigestRes.Checksum == nil || !noDigestRes.Checksum.IsTrusted() || noDigestRes.Checksum.ExpectedHex != cluster.Origin.SHA256() {
		t.Fatalf("expected SHA256SUMS fallback checksum %s, got %+v", cluster.Origin.SHA256(), noDigestRes.Checksum)
	}

	// 3. GitHub /blob/ URL -> automatically normalized to Raw direct link
	blobURL := cluster.Origin.GitHubWebBaseURL() + "/cory/repo/blob/main/scripts/install.zip"
	rawRes, err := res.Resolve(ctx, types.ResolveRequest{Input: blobURL})
	if err != nil {
		t.Fatalf("Resolve GitHub blob URL: %v", err)
	}
	if rawRes.Source != types.SourceGitHubRaw {
		t.Fatalf("expected SourceGitHubRaw, got %s", rawRes.Source)
	}
	if !strings.HasPrefix(rawRes.OriginURL, cluster.Origin.GitHubRawBaseURL()+"/") {
		t.Fatalf("expected normalized raw URL, got %q", rawRes.OriginURL)
	}
}

func TestResolve_APKPureZeroBypassAndCompliantFDroidFallback(t *testing.T) {
	t.Parallel()

	cluster, err := simnet.NewCluster(simnet.ClusterOptions{PayloadSize: 128 * 1024})
	if err != nil {
		t.Fatalf("NewCluster: %v", err)
	}
	defer func() { _ = cluster.Close() }()

	res := newTestResolver(cluster)
	ctx := context.Background()

	// 1. Open-source package on APKPure -> hits Cloudflare Turnstile ONCE, zero bypass, auto-falls back to F-Droid!
	fbRes, err := res.Resolve(ctx, types.ResolveRequest{
		Input:   "apkpure://org.fdroid.fdroid",
		Mirrors: []types.MirrorRule{cluster.GoodMirrorRule()},
	})
	if err != nil {
		t.Fatalf("expected compliant F-Droid fallback to succeed, got: %v", err)
	}
	if cluster.Origin.APKPureHits() != 1 {
		t.Fatalf("expected exact 1 compliant hit to APKPure (zero bypass/retry), got %d", cluster.Origin.APKPureHits())
	}
	if fbRes.Source != types.SourceFDroid {
		t.Fatalf("expected SourceFDroid after fallback, got %s", fbRes.Source)
	}
	if fbRes.Challenge == nil || fbRes.Challenge.FallbackSource != "F-Droid" || fbRes.Challenge.FallbackURL == "" {
		t.Fatalf("expected populated BotChallengeWarning with F-Droid fallback, got %+v", fbRes.Challenge)
	}
	if fbRes.Checksum == nil || !fbRes.Checksum.IsTrusted() || fbRes.Checksum.ExpectedHex != cluster.Origin.SHA256() {
		t.Fatalf("expected official F-Droid SHA-256 checksum, got %+v", fbRes.Checksum)
	}

	// 2. Closed-source commercial package NOT on F-Droid -> returns ErrHumanVerificationRequired (Exit Code 2)
	_, err = res.Resolve(ctx, types.ResolveRequest{
		Input: "apkpure://com.closed.commercialapp",
	})
	if !errors.Is(err, types.ErrHumanVerificationRequired) {
		t.Fatalf("expected ErrHumanVerificationRequired, got %v", err)
	}
	if types.ExitCodeForError(err) != types.ExitHumanChallenge {
		t.Fatalf("expected ExitHumanChallenge (%d), got %d", types.ExitHumanChallenge, types.ExitCodeForError(err))
	}
	if cluster.Origin.APKPureHits() != 2 {
		t.Fatalf("expected total 2 single-probe APKPure hits across 2 Resolve calls, got %d", cluster.Origin.APKPureHits())
	}
}

func TestResolve_HuggingFaceLFSAndCandidateMatrixRedaction(t *testing.T) {
	t.Parallel()

	cluster, err := simnet.NewCluster(simnet.ClusterOptions{PayloadSize: 128 * 1024})
	if err != nil {
		t.Fatalf("NewCluster: %v", err)
	}
	defer func() { _ = cluster.Close() }()

	res := newTestResolver(cluster)
	ctx := context.Background()

	secretPass := "MySuperSecretProxyPass888"
	got, err := res.Resolve(ctx, types.ResolveRequest{
		Input:          "hf://Qwen/Qwen3-0.6B@main/model.safetensors",
		PreferredProxy: "socks5://cory:" + secretPass + "@" + cluster.WARPProxy.Addr(),
		UseWARP:        true,
		Mirrors:        []types.MirrorRule{cluster.GoodMirrorRule()},
	})
	if err != nil {
		t.Fatalf("Resolve HuggingFace shorthand: %v", err)
	}
	if got.Source != types.SourceHuggingFace {
		t.Fatalf("expected SourceHuggingFace, got %s", got.Source)
	}
	if !strings.Contains(got.OriginURL, "/resolve/main/model.safetensors") {
		t.Fatalf("expected normalized /resolve/ URL, got %q", got.OriginURL)
	}
	if got.Checksum == nil || !got.Checksum.IsTrusted() || got.Checksum.ExpectedHex != cluster.Origin.SHA256() {
		t.Fatalf("expected LFS X-Linked-Etag SHA-256 %s, got %+v", cluster.Origin.SHA256(), got.Checksum)
	}

	// Candidate matrix must include origin, mirror (NeedsUpstreamHash=true), proxy (redacted!), and warp.
	foundKinds := map[string]types.LinkCandidate{}
	for _, c := range got.Candidates {
		foundKinds[c.Kind] = c
		if strings.Contains(c.ViaProxy, secretPass) || strings.Contains(c.Aria2Cmd, secretPass) || strings.Contains(c.CurlCmd, secretPass) {
			t.Fatalf("candidate %s leaked raw proxy password: %+v", c.Kind, c)
		}
	}
	for _, wantKind := range []string{types.CandidateOrigin, types.CandidateMirror, types.CandidateProxy, types.CandidateWARP} {
		if _, ok := foundKinds[wantKind]; !ok {
			t.Fatalf("missing expected candidate kind %q in %+v", wantKind, got.Candidates)
		}
	}
	if !foundKinds[types.CandidateMirror].NeedsUpstreamHash {
		t.Fatal("expected mirror candidate to require upstream hash verification (NeedsUpstreamHash=true)")
	}

	// Plaintext non-loopback HTTP input must be blocked.
	if _, err := res.Resolve(ctx, types.ResolveRequest{Input: "http://example.com/insecure.apk"}); err == nil {
		t.Fatal("expected non-loopback plaintext http:// input to be rejected")
	}
}
