// Package cli implements the zero-fluff, script-friendly command-line shell
// for cory-fast-dl ("Single-Core Multi-Shell").
package cli

import (
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mattn/go-isatty"
	"github.com/mattn/go-runewidth"

	"github.com/reidentify/cory-fast-dl/pkg/config"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

// ansiStyler formats terminal output with optional ANSI colors while strictly
// honoring NO_COLOR, --no-color, and --json modes.
type ansiStyler struct {
	enabled bool
}

func newStyler(noColorFlag, jsonMode bool) ansiStyler {
	if noColorFlag || jsonMode {
		return ansiStyler{enabled: false}
	}
	if _, exists := os.LookupEnv("NO_COLOR"); exists && os.Getenv("NO_COLOR") != "" {
		return ansiStyler{enabled: false}
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("TERM")), "dumb") {
		return ansiStyler{enabled: false}
	}
	return ansiStyler{enabled: true}
}

func (s ansiStyler) green(text string) string {
	if !s.enabled {
		return text
	}
	return "\x1b[32;1m" + text + "\x1b[0m"
}

func (s ansiStyler) red(text string) string {
	if !s.enabled {
		return text
	}
	return "\x1b[31;1m" + text + "\x1b[0m"
}

func (s ansiStyler) amber(text string) string {
	if !s.enabled {
		return text
	}
	return "\x1b[33;1m" + text + "\x1b[0m"
}

func (s ansiStyler) cyan(text string) string {
	if !s.enabled {
		return text
	}
	return "\x1b[36;1m" + text + "\x1b[0m"
}

func (s ansiStyler) dim(text string) string {
	if !s.enabled {
		return text
	}
	return "\x1b[2m" + text + "\x1b[0m"
}

func (s ansiStyler) bold(text string) string {
	if !s.enabled {
		return text
	}
	return "\x1b[1m" + text + "\x1b[0m"
}

// isTerminalWriter reports whether w is backed by an interactive terminal fd.
func isTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || f == nil {
		return false
	}
	fd := f.Fd()
	return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
}

// multiStringFlag collects repeatable and comma-separated string flag values
// (e.g. --proxy socks5://a --proxy http://b,http://c).
type multiStringFlag struct {
	values []string
}

func (m *multiStringFlag) String() string {
	return strings.Join(m.values, ",")
}

func (m *multiStringFlag) Set(raw string) error {
	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			m.values = append(m.values, trimmed)
		}
	}
	return nil
}

type boolFlag interface {
	flag.Value
	IsBoolFlag() bool
}

// parseInterspersed allows flags and positional arguments in any order
// (e.g. "cory-dl resolve https://... --json --copy mirror") using stdlib flag.FlagSet.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var flagsPart []string
	var posPart []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posPart = append(posPart, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			posPart = append(posPart, arg)
			continue
		}

		trimmed := strings.TrimLeft(arg, "-")
		if strings.Contains(trimmed, "=") {
			flagsPart = append(flagsPart, arg)
			continue
		}

		f := fs.Lookup(trimmed)
		if f == nil {
			// Let FlagSet.Parse report the unknown flag cleanly.
			flagsPart = append(flagsPart, arg)
			continue
		}
		if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
			flagsPart = append(flagsPart, arg)
			continue
		}

		flagsPart = append(flagsPart, arg)
		if i+1 < len(args) {
			i++
			flagsPart = append(flagsPart, args[i])
		}
	}

	reordered := append(flagsPart, posPart...)
	if err := fs.Parse(reordered); err != nil {
		return nil, err
	}
	return fs.Args(), nil
}

// parseChecksumFlags validates mutually-exclusive checksum flags (--checksum, --sha256, --sha512, --md5).
func parseChecksumFlags(checksumRaw, sha256Hex, sha512Hex, md5Hex string) (*types.ChecksumSpec, error) {
	provided := 0
	var expr string
	if strings.TrimSpace(checksumRaw) != "" {
		provided++
		expr = strings.TrimSpace(checksumRaw)
	}
	if strings.TrimSpace(sha256Hex) != "" {
		provided++
		expr = "sha256:" + strings.TrimSpace(sha256Hex)
	}
	if strings.TrimSpace(sha512Hex) != "" {
		provided++
		expr = "sha512:" + strings.TrimSpace(sha512Hex)
	}
	if strings.TrimSpace(md5Hex) != "" {
		provided++
		expr = "md5:" + strings.TrimSpace(md5Hex)
	}
	if provided == 0 {
		return nil, nil
	}
	if provided > 1 {
		return nil, fmt.Errorf("conflicting checksum flags: specify only one of --checksum, --sha256, --sha512, or --md5")
	}
	return types.ParseChecksumFlag(expr)
}

// parseByteSize parses raw integer bytes or human-readable sizes (e.g. "4194304", "4MB", "4MiB", "512KB").
func parseByteSize(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("empty byte size")
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n <= 0 {
			return 0, fmt.Errorf("byte size must be positive, got %d", n)
		}
		return n, nil
	}

	upper := strings.ToUpper(s)
	type unitSpec struct {
		suffix string
		mult   int64
	}
	units := []unitSpec{
		{"GIB", 1024 * 1024 * 1024},
		{"GB", 1024 * 1024 * 1024},
		{"G", 1024 * 1024 * 1024},
		{"MIB", 1024 * 1024},
		{"MB", 1024 * 1024},
		{"M", 1024 * 1024},
		{"KIB", 1024},
		{"KB", 1024},
		{"K", 1024},
		{"B", 1},
	}
	for _, u := range units {
		if strings.HasSuffix(upper, u.suffix) {
			numPart := strings.TrimSpace(upper[:len(upper)-len(u.suffix)])
			val, err := strconv.ParseFloat(numPart, 64)
			if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val <= 0 {
				return 0, fmt.Errorf("invalid byte size %q", raw)
			}
			scaled := val * float64(u.mult)
			if math.IsNaN(scaled) || math.IsInf(scaled, 0) || scaled < 1 || scaled >= float64(1<<62) {
				return 0, fmt.Errorf("byte size out of range %q", raw)
			}
			return int64(scaled), nil
		}
	}
	return 0, fmt.Errorf("invalid byte size %q (examples: 4194304, 4MB, 1MiB)", raw)
}

// parseDurationOrSeconds accepts Go duration strings ("15s", "500ms") or integer seconds ("15").
func parseDurationOrSeconds(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("empty duration")
	}
	if secs, err := strconv.Atoi(s); err == nil {
		if secs <= 0 {
			return 0, fmt.Errorf("timeout must be > 0, got %d", secs)
		}
		return time.Duration(secs) * time.Second, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid timeout %q (examples: 15s, 30)", raw)
	}
	return d, nil
}

func formatBytesHuman(b int64) string {
	if b < 0 {
		return "unknown"
	}
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
	)
	switch {
	case b >= gib:
		return fmt.Sprintf("%.2f GiB", float64(b)/float64(gib))
	case b >= mib:
		return fmt.Sprintf("%.2f MiB", float64(b)/float64(mib))
	case b >= kib:
		return fmt.Sprintf("%.1f KiB", float64(b)/float64(kib))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func formatSecondsETA(sec float64) string {
	if sec <= 0 || sec > 86400*7 {
		return "--:--"
	}
	total := int(sec + 0.5)
	m := total / 60
	s := total % 60
	return fmt.Sprintf("%02d:%02d", m, s)
}

func padCell(s string, width int) string {
	if width <= 0 {
		return ""
	}
	w := runewidth.StringWidth(s)
	if w > width {
		if width <= 3 {
			return runewidth.Truncate(s, width, "")
		}
		return runewidth.Truncate(s, width, "...")
	}
	if w < width {
		return s + strings.Repeat(" ", width-w)
	}
	return s
}

func redactResolveResult(res *types.ResolveResult) *types.ResolveResult {
	if res == nil {
		return nil
	}
	cp := *res
	cp.Input = types.RedactURL(res.Input)
	cp.OriginURL = types.RedactURL(res.OriginURL)
	if len(res.Candidates) > 0 {
		cp.Candidates = make([]types.LinkCandidate, len(res.Candidates))
		for i, c := range res.Candidates {
			c.URL = types.RedactURL(c.URL)
			c.ViaProxy = types.RedactURL(c.ViaProxy)
			cp.Candidates[i] = c
		}
	}
	return &cp
}

func redactDownloadResult(res *types.DownloadResult) *types.DownloadResult {
	if res == nil {
		return nil
	}
	cp := *res
	if rr := redactResolveResult(&cp.Resolve); rr != nil {
		cp.Resolve = *rr
	}
	cp.RouteUsed = types.RedactURL(cp.RouteUsed)
	return &cp
}

func algoDisplayName(algo types.HashAlgo) string {
	switch algo {
	case types.HashSHA512:
		return "SHA-512"
	case types.HashMD5:
		return "MD5"
	case types.HashSHA256, "":
		return "SHA-256"
	default:
		return strings.ToUpper(string(algo))
	}
}

// buildBenchRoutes assembles Direct, deduplicated user Proxies, Cloudflare WARP, and matching ActiveMirrors.
func buildBenchRoutes(
	cfg *config.Config,
	targetURL string,
	noDirect bool,
	cliProxies []string,
	forceWARP bool,
	warpAddrFlag string,
	detectedWARPAddr string,
	detectedWARPOnline bool,
) []types.RouteConfig {
	routes := make([]types.RouteConfig, 0, 8)

	if !noDirect {
		routes = append(routes, types.RouteConfig{
			ID:   "direct",
			Name: "Direct",
			Kind: types.RouteDirect,
		})
	}

	// Collect user proxies from repeatable/comma --proxy flags, or fall back to configured ProxyURL.
	proxies := make([]string, 0, len(cliProxies)+1)
	seenProxies := make(map[string]struct{})
	addProxy := func(raw string) {
		p := strings.TrimSpace(raw)
		if p == "" {
			return
		}
		if _, ok := seenProxies[p]; !ok {
			seenProxies[p] = struct{}{}
			proxies = append(proxies, p)
		}
	}
	if len(cliProxies) > 0 {
		for _, p := range cliProxies {
			addProxy(p)
		}
	} else if strings.TrimSpace(cfg.ProxyURL) != "" {
		addProxy(cfg.ProxyURL)
	}

	for i, rawProxy := range proxies {
		redacted := types.RedactURL(rawProxy)
		name := fmt.Sprintf("Custom Proxy (%s)", redacted)
		id := "proxy"
		if len(proxies) > 1 {
			name = fmt.Sprintf("Proxy #%d (%s)", i+1, redacted)
			id = fmt.Sprintf("proxy-%d", i+1)
		}
		routes = append(routes, types.RouteConfig{
			ID:       id,
			Name:     name,
			Kind:     types.RouteProxy,
			ProxyURL: rawProxy,
		})
	}

	// Cloudflare WARP channel.
	wantWARP := forceWARP || strings.TrimSpace(warpAddrFlag) != "" || (cfg.UseWARP && detectedWARPOnline)
	if wantWARP {
		addr := config.NormalizeWARPAddr(warpAddrFlag)
		if addr == "" {
			addr = config.NormalizeWARPAddr(detectedWARPAddr)
		}
		if addr == "" {
			if addrs := cfg.EffectiveWARPAddrs(); len(addrs) > 0 {
				addr = addrs[0]
			}
		}
		if addr != "" {
			routes = append(routes, types.RouteConfig{
				ID:       "warp",
				Name:     fmt.Sprintf("Cloudflare WARP (%s)", addr),
				Kind:     types.RouteWARP,
				ProxyURL: config.WARPSocksURL(addr),
			})
		}
	}

	// Active public/user mirrors matching targetURL's host.
	for i, m := range cfg.ActiveMirrors() {
		if rewritten, ok := m.RewriteURL(targetURL); ok {
			routes = append(routes, types.RouteConfig{
				ID:                fmt.Sprintf("mirror-%d", i+1),
				Name:              m.Name,
				Kind:              types.RouteMirror,
				MirrorPrefix:      m.Endpoint,
				TargetURLOverride: rewritten,
			})
		}
	}

	return routes
}
