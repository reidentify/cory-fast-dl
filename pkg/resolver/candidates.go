package resolver

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/reidentify/cory-fast-dl/pkg/config"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

// BuildCandidates constructs the ready-to-copy direct-link candidate matrix (origin, enabled
// mirrors, configured proxy, and Cloudflare WARP) with redacted aria2c and curl commands.
func BuildCandidates(
	originURL string,
	fileName string,
	mirrors []types.MirrorRule,
	preferredProxy string,
	warpAddr string,
	includeWARP bool,
) []types.LinkCandidate {
	safeFile := sanitizeOutputFileName(fileName)
	redactedOrigin := types.RedactURL(originURL)

	candidates := make([]types.LinkCandidate, 0, 2+len(mirrors))

	// 1. Canonical official origin candidate.
	candidates = append(candidates, types.LinkCandidate{
		Kind:              types.CandidateOrigin,
		Name:              "Official Origin (Direct)",
		URL:               originURL,
		NeedsUpstreamHash: false,
		Aria2Cmd:          formatAria2Cmd(redactedOrigin, safeFile, ""),
		CurlCmd:           formatCurlCmd(redactedOrigin, safeFile, ""),
	})

	// 2. Enabled public/user mirrors matching originURL's host.
	seenMirrorURLs := make(map[string]struct{}, len(mirrors))
	for _, m := range mirrors {
		if !m.IsEnabled() {
			continue
		}
		rewritten, ok := m.RewriteURL(originURL)
		if !ok || rewritten == "" || rewritten == originURL {
			continue
		}
		if _, dup := seenMirrorURLs[rewritten]; dup {
			continue
		}
		seenMirrorURLs[rewritten] = struct{}{}

		redactedMirror := types.RedactURL(rewritten)
		label := strings.TrimSpace(m.Name)
		if label == "" {
			label = "Public Mirror"
		}
		candidates = append(candidates, types.LinkCandidate{
			Kind:              types.CandidateMirror,
			Name:              label,
			URL:               rewritten,
			NeedsUpstreamHash: true,
			Aria2Cmd:          formatAria2Cmd(redactedMirror, safeFile, ""),
			CurlCmd:           formatCurlCmd(redactedMirror, safeFile, ""),
		})
	}

	// 3. Configured user proxy candidate (credentials redacted in ViaProxy and shell commands).
	if rawProxy := strings.TrimSpace(preferredProxy); rawProxy != "" {
		redactedProxy := types.RedactURL(rawProxy)
		candidates = append(candidates, types.LinkCandidate{
			Kind:              types.CandidateProxy,
			Name:              "Origin via Configured Proxy",
			URL:               originURL,
			ViaProxy:          redactedProxy,
			NeedsUpstreamHash: false,
			Aria2Cmd:          formatAria2Cmd(redactedOrigin, safeFile, redactedProxy),
			CurlCmd:           formatCurlCmd(redactedOrigin, safeFile, redactedProxy),
		})
	}

	// 4. Cloudflare WARP local SOCKS5 candidate.
	if includeWARP {
		normWARP := config.NormalizeWARPAddr(warpAddr)
		if normWARP == "" {
			defaults := config.DefaultWARPCandidateAddrs()
			if len(defaults) > 0 {
				normWARP = defaults[0]
			}
		}
		if normWARP != "" {
			warpSocks := types.RedactURL(config.WARPSocksURL(normWARP))
			candidates = append(candidates, types.LinkCandidate{
				Kind:              types.CandidateWARP,
				Name:              fmt.Sprintf("Origin via Cloudflare WARP (%s)", normWARP),
				URL:               originURL,
				ViaProxy:          warpSocks,
				NeedsUpstreamHash: false,
				Aria2Cmd:          formatAria2Cmd(redactedOrigin, safeFile, warpSocks),
				CurlCmd:           formatCurlCmd(redactedOrigin, safeFile, warpSocks),
			})
		}
	}

	return candidates
}

func sanitizeOutputFileName(name string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "download.bin"
	}
	base := filepath.Base(strings.ReplaceAll(trimmed, `\`, `/`))
	if base == "" || base == "." || base == ".." || base == "/" || base == string(filepath.Separator) {
		return "download.bin"
	}
	return base
}

func escapeDoubleQuotedShell(s string) string {
	replacer := strings.NewReplacer(
		`\`, `\\`,
		`"`, `\"`,
		`$`, `\$`,
		"`", "\\`",
	)
	return replacer.Replace(s)
}

func formatAria2Cmd(redactedURL, safeFile, redactedProxy string) string {
	qFile := escapeDoubleQuotedShell(safeFile)
	qURL := escapeDoubleQuotedShell(redactedURL)
	if redactedProxy != "" {
		qProxy := escapeDoubleQuotedShell(redactedProxy)
		return fmt.Sprintf(`aria2c -x 8 -s 8 --all-proxy="%s" -o "%s" "%s"`, qProxy, qFile, qURL)
	}
	return fmt.Sprintf(`aria2c -x 8 -s 8 -o "%s" "%s"`, qFile, qURL)
}

func formatCurlCmd(redactedURL, safeFile, redactedProxy string) string {
	qFile := escapeDoubleQuotedShell(safeFile)
	qURL := escapeDoubleQuotedShell(redactedURL)
	if redactedProxy != "" {
		qProxy := escapeDoubleQuotedShell(redactedProxy)
		return fmt.Sprintf(`curl -fL --proxy "%s" -o "%s" "%s"`, qProxy, qFile, qURL)
	}
	return fmt.Sprintf(`curl -fL -o "%s" "%s"`, qFile, qURL)
}
