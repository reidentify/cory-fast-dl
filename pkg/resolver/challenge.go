// Package resolver implements multi-source direct-link resolution (GitHub Releases/Raw,
// HuggingFace, APKPure with compliant F-Droid fallback, and Generic HTTPS), zero-bypass
// anti-bot challenge detection, and official upstream checksum extraction.
package resolver

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/reidentify/cory-fast-dl/pkg/types"
)

const maxChallengeInspectBytes = 64 * 1024

// BotChallengeError wraps types.ErrHumanVerificationRequired with structured BotChallengeWarning details.
type BotChallengeError struct {
	Warning types.BotChallengeWarning
}

func (e *BotChallengeError) Error() string {
	return fmt.Sprintf("%s: %s", types.ErrHumanVerificationRequired.Error(), e.Warning.String())
}

func (e *BotChallengeError) Unwrap() error {
	return types.ErrHumanVerificationRequired
}

// DetectBotChallenge inspects an HTTP status code, headers, and a bounded body sample for
// Cloudflare Turnstile / managed challenges, reCAPTCHA, hCaptcha, and anti-bot WAF gates.
//
// Compliance invariant: Callers MUST immediately halt automated requests to the challenged
// origin upon matched == true; automated challenge solving or bypass is strictly prohibited.
func DetectBotChallenge(statusCode int, headers http.Header, bodySample []byte) (challengeType string, matched bool) {
	if headers != nil {
		cfMitigated := strings.ToLower(strings.TrimSpace(headers.Get("Cf-Mitigated")))
		if strings.Contains(cfMitigated, "challenge") {
			return types.ChallengeCloudflareTurnstile, true
		}
	}

	sample := bodySample
	if len(sample) > maxChallengeInspectBytes {
		sample = sample[:maxChallengeInspectBytes]
	}
	lowerBody := strings.ToLower(string(sample))

	if lowerBody != "" {
		// 1. Explicit Cloudflare Turnstile & Managed Challenge signatures.
		turnstileMarkers := []string{
			"challenges.cloudflare.com/turnstile",
			"cf-turnstile",
			"_cf_chl_opt",
			"<title>just a moment...</title>",
			"attention required! | cloudflare",
			"/cdn-cgi/challenge-platform/",
			"__cf_chl_tk",
		}
		for _, marker := range turnstileMarkers {
			if strings.Contains(lowerBody, marker) {
				return types.ChallengeCloudflareTurnstile, true
			}
		}

		// 2. Explicit reCAPTCHA / hCaptcha signatures.
		captchaMarkers := []string{
			"g-recaptcha",
			"hcaptcha",
			"h-captcha",
			"www.google.com/recaptcha/api.js",
		}
		for _, marker := range captchaMarkers {
			if strings.Contains(lowerBody, marker) {
				return types.ChallengeCaptcha, true
			}
		}
	}

	// 3. HTTP 403 / 503 WAF human-verification HTML gate.
	if (statusCode == http.StatusForbidden || statusCode == http.StatusServiceUnavailable) && lowerBody != "" {
		isHTML := strings.Contains(lowerBody, "<html") || strings.Contains(lowerBody, "<!doctype html")
		if isHTML {
			wafChallengePhrases := []string{
				"verify you are human",
				"checking your browser",
				"enable javascript and cookies to continue",
				"complete the security check",
				"bot verification",
			}
			for _, phrase := range wafChallengePhrases {
				if strings.Contains(lowerBody, phrase) {
					if headers != nil && strings.Contains(strings.ToLower(headers.Get("Server")), "cloudflare") {
						return types.ChallengeCloudflareTurnstile, true
					}
					return types.ChallengeHTTP403, true
				}
			}
		}
	}

	return "", false
}
