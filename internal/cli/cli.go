package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/reidentify/cory-fast-dl/internal/tui"
	"github.com/reidentify/cory-fast-dl/internal/version"
	"github.com/reidentify/cory-fast-dl/pkg/config"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

// GUIOptions configures the local Zero-CDN Web GUI/PWA server entrypoint.
type GUIOptions struct {
	ListenAddr string
	Headless   bool
	AuthToken  string
	ConfigPath string
}

// Deps injects decoupled Engine, clipboard, Web GUI, and selftest dependencies into the CLI shell.
type Deps struct {
	NewEngine     func(cfg *config.Config) types.Engine
	CopyClipboard func(text string) error
	RunGUI        func(ctx context.Context, cfg *config.Config, eng types.Engine, opts GUIOptions) error
	RunSelftest   func(ctx context.Context, out io.Writer, jsonOut bool) error
}

type execEnv struct {
	ctx        context.Context
	deps       Deps
	stdout     io.Writer
	stderr     io.Writer
	configPath string
	noColor    bool
}

// Execute runs the cory-fast-dl command-line interface and returns a deterministic
// process exit code (0/1/2/3/4) mapped via types.ExitCodeForError.
func Execute(ctx context.Context, args []string, deps Deps, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}

	args = stripOptionalProgramName(args)
	globalNoColor, globalCfgPath, rest, showHelp, showVer, parseErr := extractLeadingGlobals(args)
	if parseErr != nil {
		st := newStyler(globalNoColor, false)
		fmt.Fprintf(stderr, "%s %v\n", st.red("[ERROR]"), parseErr)
		return types.ExitGeneralErr
	}

	env := &execEnv{
		ctx:        ctx,
		deps:       deps,
		stdout:     stdout,
		stderr:     stderr,
		configPath: globalCfgPath,
		noColor:    globalNoColor,
	}

	if showVer {
		return env.cmdVersion(nil)
	}
	if showHelp || len(rest) == 0 {
		env.printUsage()
		return types.ExitOK
	}

	subcmd := strings.ToLower(strings.TrimSpace(rest[0]))
	subArgs := rest[1:]

	switch subcmd {
	case "resolve":
		return env.cmdResolve(subArgs)
	case "download", "dl", "get":
		return env.cmdDownload(subArgs)
	case "bench":
		return env.cmdBench(subArgs)
	case "verify":
		return env.cmdVerify(subArgs)
	case "tui":
		return env.cmdTUI(subArgs)
	case "gui":
		return env.cmdGUI(subArgs)
	case "config":
		return env.cmdConfig(subArgs)
	case "selftest":
		return env.cmdSelftest(subArgs)
	case "version":
		return env.cmdVersion(subArgs)
	case "help":
		env.printUsage()
		return types.ExitOK
	default:
		st := newStyler(env.noColor, false)
		fmt.Fprintf(stderr, "%s unknown command %q (run 'cory-dl help' for usage)\n", st.red("[ERROR]"), rest[0])
		return types.ExitGeneralErr
	}
}

func isKnownSubcommand(tok string) bool {
	switch strings.ToLower(strings.TrimSpace(tok)) {
	case "resolve", "download", "dl", "get", "bench", "verify", "tui", "gui", "config", "selftest", "version", "help":
		return true
	default:
		return false
	}
}

func stripOptionalProgramName(args []string) []string {
	if len(args) == 0 {
		return nil
	}
	first := strings.TrimSpace(args[0])
	if first == "" || strings.HasPrefix(first, "-") || isKnownSubcommand(first) {
		return args
	}
	base := strings.ToLower(filepath.Base(first))
	if strings.ContainsAny(first, `/\`) ||
		strings.Contains(base, "cory") ||
		strings.HasSuffix(base, ".exe") ||
		strings.HasSuffix(base, ".test") {
		return args[1:]
	}
	return args
}

func extractLeadingGlobals(args []string) (noColor bool, cfgPath string, rest []string, showHelp bool, showVer bool, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			return noColor, cfgPath, args[i:], false, false, nil
		}
		switch {
		case a == "--no-color":
			noColor = true
		case a == "-h" || a == "--help":
			return noColor, cfgPath, nil, true, false, nil
		case a == "-v" || a == "--version":
			return noColor, cfgPath, nil, false, true, nil
		case a == "--config":
			if i+1 >= len(args) {
				return noColor, cfgPath, nil, false, false, errors.New("missing value for --config")
			}
			i++
			cfgPath = args[i]
		case strings.HasPrefix(a, "--config="):
			cfgPath = strings.TrimPrefix(a, "--config=")
		default:
			return noColor, cfgPath, nil, false, false, fmt.Errorf("unknown global flag %q", a)
		}
	}
	return noColor, cfgPath, nil, false, false, nil
}

func (e *execEnv) resolveConfigPath(override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		return strings.TrimSpace(override), nil
	}
	if strings.TrimSpace(e.configPath) != "" {
		return strings.TrimSpace(e.configPath), nil
	}
	return config.DefaultConfigPath()
}

func (e *execEnv) loadConfig(override string) (*config.Config, string, error) {
	p, err := e.resolveConfigPath(override)
	if err != nil {
		cfg := config.DefaultConfig()
		cfg.ApplyEnvOverrides()
		return cfg, "", nil
	}
	cfg, err := config.LoadFrom(p)
	if err != nil {
		return nil, p, err
	}
	return cfg, p, nil
}

func (e *execEnv) buildEngine(cfg *config.Config) (types.Engine, error) {
	if e.deps.NewEngine == nil {
		return nil, errors.New("engine factory (Deps.NewEngine) is not configured")
	}
	eng := e.deps.NewEngine(cfg)
	if eng == nil {
		return nil, errors.New("Deps.NewEngine returned nil engine")
	}
	return eng, nil
}

func (e *execEnv) writeJSON(v any) error {
	enc := json.NewEncoder(e.stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func (e *execEnv) reportError(st ansiStyler, err error) int {
	code := types.ExitCodeForError(err)
	switch code {
	case types.ExitHumanChallenge:
		fmt.Fprintf(e.stderr, "%s %v\n", st.amber("[CHALLENGE]"), err)
	case types.ExitHashMismatch:
		fmt.Fprintf(e.stderr, "%s %v\n", st.red("[BLOCKED] HASH MISMATCH:"), err)
	case types.ExitUnverifiedBlocked:
		fmt.Fprintf(e.stderr, "%s %v\n", st.red("[BLOCKED] UNVERIFIED PAYLOAD:"), err)
	default:
		fmt.Fprintf(e.stderr, "%s %v\n", st.red("[ERROR]"), err)
	}
	return code
}

// ---------------------------------------------------------------------------
// 1. resolve <url>
// ---------------------------------------------------------------------------

func (e *execEnv) cmdResolve(args []string) int {
	fs := flag.NewFlagSet("resolve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		targetOS    string
		targetArch  string
		assetFilter string
		proxyURL    string
		useWARP     bool
		copyTarget  string
		jsonOut     bool
		noColor     bool
		cfgOverride string
		showHelp    bool
	)

	fs.StringVar(&targetOS, "os", "", "Target operating system filter (linux, darwin, windows, android)")
	fs.StringVar(&targetArch, "arch", "", "Target architecture filter (amd64, arm64)")
	fs.StringVar(&assetFilter, "asset", "", "Release asset filename filter or glob substring")
	fs.StringVar(&proxyURL, "proxy", "", "Preferred HTTP/HTTPS/SOCKS5 proxy URL")
	fs.BoolVar(&useWARP, "warp", false, "Include local Cloudflare WARP SOCKS5 candidate")
	fs.StringVar(&copyTarget, "copy", "", "Copy direct link or command: origin|mirror|proxy|warp|aria2|curl")
	fs.BoolVar(&jsonOut, "json", false, "Emit machine-readable JSON")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI colors")
	fs.StringVar(&cfgOverride, "config", "", "Custom config file path")
	fs.BoolVar(&showHelp, "help", false, "Show help")
	fs.BoolVar(&showHelp, "h", false, "Show help")

	pos, err := parseInterspersed(fs, args)
	st := newStyler(e.noColor || noColor, jsonOut)
	if err != nil {
		return e.reportError(st, err)
	}
	if showHelp {
		fmt.Fprintln(e.stdout, "Usage: cory-dl resolve <url> [--os <os>] [--arch <arch>] [--asset <pat>] [--proxy <url>] [--warp] [--copy <origin|mirror|proxy|warp|aria2|curl>] [--json]")
		return types.ExitOK
	}
	if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
		return e.reportError(st, errors.New("resolve requires <url> argument"))
	}

	visited := visitedFlagNames(fs)
	if copyTarget != "" {
		if !isValidCopyMode(copyTarget) {
			return e.reportError(st, fmt.Errorf("invalid --copy value %q (expected: origin|mirror|proxy|warp|aria2|curl)", copyTarget))
		}
	}

	cfg, _, err := e.loadConfig(cfgOverride)
	if err != nil {
		return e.reportError(st, err)
	}
	eng, err := e.buildEngine(cfg)
	if err != nil {
		return e.reportError(st, err)
	}

	prefProxy := cfg.ProxyURL
	if visited["proxy"] {
		prefProxy = proxyURL
	}
	effWARP := cfg.UseWARP
	if visited["warp"] {
		effWARP = useWARP
	}

	req := types.ResolveRequest{
		Input:          strings.TrimSpace(pos[0]),
		OS:             strings.TrimSpace(targetOS),
		Arch:           strings.TrimSpace(targetArch),
		AssetFilter:    strings.TrimSpace(assetFilter),
		PreferredProxy: prefProxy,
		UseWARP:        effWARP,
		Mirrors:        cfg.Mirrors,
	}

	res, err := eng.Resolve(e.ctx, req)
	if err != nil {
		return e.reportError(st, err)
	}
	if res == nil {
		return e.reportError(st, errors.New("resolver returned empty result"))
	}

	safeRes := redactResolveResult(res)

	// Optional clipboard copy before or alongside rendering.
	var copyNotice string
	if copyTarget != "" {
		mode := strings.ToLower(strings.TrimSpace(copyTarget))
		textToCopy, desc, selErr := selectCopyPayload(safeRes, mode)
		if selErr != nil {
			return e.reportError(st, selErr)
		}
		if e.deps.CopyClipboard == nil {
			return e.reportError(st, errors.New("clipboard integration is not available"))
		}
		if cpErr := e.deps.CopyClipboard(textToCopy); cpErr != nil {
			return e.reportError(st, fmt.Errorf("copy to clipboard failed: %w", cpErr))
		}
		copyNotice = fmt.Sprintf("[COPIED] 已复制 %s 到剪贴板", desc)
	}
	if jsonOut {
		if copyNotice != "" {
			fmt.Fprintln(e.stderr, copyNotice)
		}
		if err := e.writeJSON(safeRes); err != nil {
			return e.reportError(st, err)
		}
		return types.ExitOK
	}

	// Human-friendly aligned output.
	if safeRes.Challenge != nil {
		fmt.Fprintf(e.stdout, "%s %s\n", st.amber("[COMPLIANCE]"), safeRes.Challenge.String())
	}
	for _, w := range safeRes.Warnings {
		fmt.Fprintf(e.stdout, "%s %s\n", st.amber("[WARN]"), w)
	}

	sizeDisplay := "unknown"
	if safeRes.FileSize > 0 {
		sizeDisplay = fmt.Sprintf("%s (%d bytes)", formatBytesHuman(safeRes.FileSize), safeRes.FileSize)
	}
	rangeDisplay := "no"
	if safeRes.AcceptRanges {
		rangeDisplay = st.green("yes (multi-chunk)")
	}

	fmt.Fprintf(e.stdout, "File         : %s\n", st.bold(safeRes.FileName))
	fmt.Fprintf(e.stdout, "Source       : %s\n", safeRes.Source)
	fmt.Fprintf(e.stdout, "Size         : %s\n", sizeDisplay)
	fmt.Fprintf(e.stdout, "Accept-Ranges: %s\n", rangeDisplay)
	fmt.Fprintf(e.stdout, "Origin URL   : %s\n", safeRes.OriginURL)

	if safeRes.Checksum != nil && safeRes.Checksum.IsTrusted() {
		anchorOrigin := "official origin"
		if safeRes.Checksum.FromFlag {
			anchorOrigin = "explicit flag"
		}
		fmt.Fprintf(e.stdout, "Trust Anchor : %s\n",
			st.green(fmt.Sprintf("%s:%s (%s)", safeRes.Checksum.Algo, safeRes.Checksum.NormalizedHex(), anchorOrigin)))
	} else {
		fmt.Fprintf(e.stdout, "Trust Anchor : %s\n", st.amber("none (unverified - mandatory policy blocks download unless hash supplied)"))
	}

	fmt.Fprintln(e.stdout)
	fmt.Fprintf(e.stdout, "%-8s  %-30s  %-48s  %s\n", "KIND", "CHANNEL", "DIRECT URL", "NOTES")
	fmt.Fprintln(e.stdout, strings.Repeat("-", 104))
	for _, c := range safeRes.Candidates {
		notes := make([]string, 0, 2)
		if c.ViaProxy != "" {
			notes = append(notes, "via "+c.ViaProxy)
		}
		if c.NeedsUpstreamHash {
			notes = append(notes, "verified-against-origin")
		}
		fmt.Fprintf(e.stdout, "%-8s  %-30s  %-48s  %s\n",
			strings.ToUpper(c.Kind),
			padCell(c.Name, 30),
			c.URL,
			strings.Join(notes, ", "),
		)
	}

	if copyNotice != "" {
		fmt.Fprintln(e.stdout)
		fmt.Fprintln(e.stdout, st.green(copyNotice))
	}

	return types.ExitOK
}

func isValidCopyMode(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "origin", "mirror", "proxy", "warp", "aria2", "curl":
		return true
	default:
		return false
	}
}

func selectCopyPayload(res *types.ResolveResult, mode string) (string, string, error) {
	switch mode {
	case "origin", "mirror", "proxy", "warp":
		for _, c := range res.Candidates {
			if strings.EqualFold(c.Kind, mode) && strings.TrimSpace(c.URL) != "" {
				return c.URL, fmt.Sprintf("%s 直链 (%s)", mode, c.Name), nil
			}
		}
		if mode == "origin" && strings.TrimSpace(res.OriginURL) != "" {
			return res.OriginURL, "origin 原始直链", nil
		}
		return "", "", fmt.Errorf("no %q candidate available for %s", mode, res.Input)

	case "aria2":
		for _, c := range res.Candidates {
			if strings.TrimSpace(c.Aria2Cmd) != "" {
				return c.Aria2Cmd, fmt.Sprintf("aria2 命令 (%s)", c.Kind), nil
			}
		}
		target := res.OriginURL
		if len(res.Candidates) > 0 && res.Candidates[0].URL != "" {
			target = res.Candidates[0].URL
		}
		if target == "" {
			return "", "", errors.New("no URL available to build aria2 command")
		}
		cmd := fmt.Sprintf("aria2c -x16 -s16 -k1M %q", types.RedactURL(target))
		if res.FileName != "" {
			cmd = fmt.Sprintf("aria2c -x16 -s16 -k1M -o %q %q", res.FileName, types.RedactURL(target))
		}
		return cmd, "aria2 命令", nil

	case "curl":
		for _, c := range res.Candidates {
			if strings.TrimSpace(c.CurlCmd) != "" {
				return c.CurlCmd, fmt.Sprintf("curl 命令 (%s)", c.Kind), nil
			}
		}
		target := res.OriginURL
		if len(res.Candidates) > 0 && res.Candidates[0].URL != "" {
			target = res.Candidates[0].URL
		}
		if target == "" {
			return "", "", errors.New("no URL available to build curl command")
		}
		cmd := fmt.Sprintf("curl -fLO %q", types.RedactURL(target))
		if res.FileName != "" {
			cmd = fmt.Sprintf("curl -fL -o %q %q", res.FileName, types.RedactURL(target))
		}
		return cmd, "curl 命令", nil

	default:
		return "", "", fmt.Errorf("unsupported --copy target %q", mode)
	}
}

// ---------------------------------------------------------------------------
// 2. download (aliases: dl, get) <url>
// ---------------------------------------------------------------------------

func (e *execEnv) cmdDownload(args []string) int {
	fs := flag.NewFlagSet("download", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		outputPath      string
		outputDir       string
		concurrency     int
		chunkSizeRaw    string
		proxyURL        string
		useWARP         bool
		useDirect       bool
		useMirror       bool
		autoRoute       bool
		sha256Hex       string
		sha512Hex       string
		md5Hex          string
		checksumRaw     string
		allowUnverified bool
		quarantineRaw   string
		noResume        bool
		jsonOut         bool
		noColor         bool
		cfgOverride     string
		showHelp        bool
	)

	fs.StringVar(&outputPath, "o", "", "Output file path")
	fs.StringVar(&outputPath, "output", "", "Output file path")
	fs.StringVar(&outputDir, "d", "", "Output directory")
	fs.StringVar(&outputDir, "dir", "", "Output directory")
	fs.IntVar(&concurrency, "c", 0, "Number of concurrent Range workers")
	fs.IntVar(&concurrency, "concurrency", 0, "Number of concurrent Range workers")
	fs.StringVar(&chunkSizeRaw, "chunk-size", "", "Segment chunk size in bytes or unit (e.g. 4MB)")
	fs.StringVar(&proxyURL, "proxy", "", "Download through HTTP/HTTPS/SOCKS5 proxy URL")
	fs.BoolVar(&useWARP, "warp", false, "Download through local Cloudflare WARP SOCKS5")
	fs.BoolVar(&useDirect, "direct", false, "Force direct connection without proxy or mirror")
	fs.BoolVar(&useMirror, "mirror", false, "Force download through configured active mirror")
	fs.BoolVar(&autoRoute, "auto-route", true, "Automatically benchmark and pick fastest route")
	fs.StringVar(&sha256Hex, "sha256", "", "Expected SHA-256 hex digest")
	fs.StringVar(&sha512Hex, "sha512", "", "Expected SHA-512 hex digest")
	fs.StringVar(&md5Hex, "md5", "", "Expected MD5 hex digest")
	fs.StringVar(&checksumRaw, "checksum", "", "Expected checksum in algo:hex format")
	fs.BoolVar(&allowUnverified, "allow-unverified", false, "Allow saving files when no trusted checksum exists")
	fs.StringVar(&quarantineRaw, "quarantine", "", "Hash mismatch quarantine action: isolate|delete")
	fs.BoolVar(&noResume, "no-resume", false, "Disable .part crash-safe resume")
	fs.BoolVar(&jsonOut, "json", false, "Emit machine-readable JSON")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI colors")
	fs.StringVar(&cfgOverride, "config", "", "Custom config file path")
	fs.BoolVar(&showHelp, "help", false, "Show help")
	fs.BoolVar(&showHelp, "h", false, "Show help")

	pos, err := parseInterspersed(fs, args)
	st := newStyler(e.noColor || noColor, jsonOut)
	if err != nil {
		return e.reportError(st, err)
	}
	if showHelp {
		fmt.Fprintln(e.stdout, "Usage: cory-dl download <url> [-o <file>] [-d <dir>] [-c <n>] [--chunk-size <bytes>] [--proxy <url>|--warp|--direct|--mirror|--auto-route] [--sha256 <hex>|--checksum <algo:hex>] [--allow-unverified] [--quarantine <isolate|delete>] [--no-resume] [--json]")
		return types.ExitOK
	}
	if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
		return e.reportError(st, errors.New("download requires <url> argument"))
	}

	checksumSpec, err := parseChecksumFlags(checksumRaw, sha256Hex, sha512Hex, md5Hex)
	if err != nil {
		return e.reportError(st, err)
	}

	cfg, _, err := e.loadConfig(cfgOverride)
	if err != nil {
		return e.reportError(st, err)
	}
	eng, err := e.buildEngine(cfg)
	if err != nil {
		return e.reportError(st, err)
	}

	visited := visitedFlagNames(fs)
	opts := types.DefaultDownloadOptions(strings.TrimSpace(pos[0]))
	opts.OutputPath = strings.TrimSpace(outputPath)
	opts.OutputDir = cfg.DownloadDir
	if strings.TrimSpace(outputDir) != "" {
		opts.OutputDir = strings.TrimSpace(outputDir)
	}

	opts.Concurrency = cfg.Concurrency
	if visited["c"] || visited["concurrency"] {
		if concurrency <= 0 {
			return e.reportError(st, fmt.Errorf("concurrency must be > 0, got %d", concurrency))
		}
		opts.Concurrency = concurrency
	}

	opts.ChunkSize = cfg.ChunkSize
	if visited["chunk-size"] {
		cs, csErr := parseByteSize(chunkSizeRaw)
		if csErr != nil {
			return e.reportError(st, fmt.Errorf("invalid --chunk-size: %w", csErr))
		}
		opts.ChunkSize = cs
	}

	opts.AutoRoute = cfg.AutoRoute
	if visited["auto-route"] {
		opts.AutoRoute = autoRoute
	}

	opts.AllowUnverified = cfg.AllowUnverified
	if visited["allow-unverified"] {
		opts.AllowUnverified = allowUnverified
	}

	opts.Quarantine = cfg.Quarantine
	if visited["quarantine"] {
		switch types.QuarantinePolicy(strings.ToLower(strings.TrimSpace(quarantineRaw))) {
		case types.QuarantineIsolate:
			opts.Quarantine = types.QuarantineIsolate
		case types.QuarantineDelete:
			opts.Quarantine = types.QuarantineDelete
		default:
			return e.reportError(st, fmt.Errorf("invalid --quarantine policy %q (expected: isolate|delete)", quarantineRaw))
		}
	}

	opts.Resume = cfg.Resume
	if noResume {
		opts.Resume = false
	}
	opts.ExpectedChecksum = checksumSpec

	// Explicit transport channel selection (--direct / --proxy / --warp / --mirror).
	explicitRoutes := 0
	if useDirect {
		explicitRoutes++
	}
	if visited["proxy"] && strings.TrimSpace(proxyURL) != "" {
		explicitRoutes++
	}
	if useWARP {
		explicitRoutes++
	}
	if useMirror {
		explicitRoutes++
	}
	if explicitRoutes > 1 {
		return e.reportError(st, errors.New("conflicting route flags: specify at most one of --direct, --proxy, --warp, or --mirror"))
	}

	switch {
	case useDirect:
		opts.Route = &types.RouteConfig{
			ID:   "direct",
			Name: "Direct",
			Kind: types.RouteDirect,
		}
		if !visited["auto-route"] {
			opts.AutoRoute = false
		}
	case useMirror:
		opts.Route = &types.RouteConfig{
			ID:   "mirror",
			Name: "Configured Mirror",
			Kind: types.RouteMirror,
		}
		if !visited["auto-route"] {
			opts.AutoRoute = false
		}
	case visited["proxy"] && strings.TrimSpace(proxyURL) != "":
		rawP := strings.TrimSpace(proxyURL)
		opts.Route = &types.RouteConfig{
			ID:       "proxy",
			Name:     "Custom Proxy (" + types.RedactURL(rawP) + ")",
			Kind:     types.RouteProxy,
			ProxyURL: rawP,
		}
		if !visited["auto-route"] {
			opts.AutoRoute = false
		}
	case useWARP:
		addr, ok := eng.DetectWARP(e.ctx)
		if !ok || addr == "" {
			if addrs := cfg.EffectiveWARPAddrs(); len(addrs) > 0 {
				addr = addrs[0]
			}
		}
		opts.Route = &types.RouteConfig{
			ID:       "warp",
			Name:     "Cloudflare WARP (" + addr + ")",
			Kind:     types.RouteWARP,
			ProxyURL: config.WARPSocksURL(addr),
		}
		if !visited["auto-route"] {
			opts.AutoRoute = false
		}
	}

	// Single-line live progress ONLY on interactive TTY and never in --json or piped logs.
	ttyProgress := isTerminalWriter(e.stdout) && !jsonOut
	var progMu sync.Mutex
	drewProgress := false
	if ttyProgress {
		opts.ProgressFn = func(p types.DownloadProgress) {
			progMu.Lock()
			defer progMu.Unlock()
			var pct float64
			if p.TotalBytes > 0 {
				pct = float64(p.DownloadedBytes) * 100 / float64(p.TotalBytes)
				if pct > 100 {
					pct = 100
				}
			}
			phase := strings.ToUpper(strings.TrimSpace(p.Phase))
			if phase == "" {
				phase = "DL"
			}
			line := fmt.Sprintf("\r\033[K[%s] %5.1f%%  %s / %s  %.2f MB/s  ETA %s",
				phase,
				pct,
				formatBytesHuman(p.DownloadedBytes),
				formatBytesHuman(p.TotalBytes),
				p.SpeedMBps,
				formatSecondsETA(p.ETASeconds),
			)
			_, _ = io.WriteString(e.stdout, line)
			drewProgress = true
		}
	}

	res, dlErr := eng.Download(e.ctx, opts)
	if ttyProgress {
		progMu.Lock()
		if drewProgress {
			_, _ = io.WriteString(e.stdout, "\r\033[K")
		}
		progMu.Unlock()
	}

	if dlErr != nil {
		code := types.ExitCodeForError(dlErr)
		if errors.Is(dlErr, types.ErrHashMismatch) {
			qPath := types.QuarantineDirName + "/"
			if res != nil && strings.TrimSpace(res.Verify.QuarantinedPath) != "" {
				qPath = res.Verify.QuarantinedPath
			} else if opts.Quarantine == types.QuarantineDelete {
				qPath = "(deleted per quarantine=delete)"
			}

			if jsonOut {
				payload := map[string]any{
					"status":           "blocked",
					"exit_code":        code,
					"error":            dlErr.Error(),
					"quarantined_path": qPath,
				}
				if res != nil {
					payload["verify"] = res.Verify
				}
				_ = e.writeJSON(payload)
			}

			msg := fmt.Sprintf("[BLOCKED] HASH MISMATCH -> Quarantined to %s", qPath)
			fmt.Fprintln(e.stderr, st.red(msg))
			if res != nil && (res.Verify.ExpectedHex != "" || res.Verify.ActualHex != "") {
				fmt.Fprintf(e.stderr, "  Expected (%s): %s\n  Actual   (%s): %s\n",
					algoDisplayName(res.Verify.Algo), res.Verify.ExpectedHex,
					algoDisplayName(res.Verify.Algo), res.Verify.ActualHex)
			}
			return code
		}
		return e.reportError(st, dlErr)
	}

	if res == nil {
		return e.reportError(st, errors.New("download returned nil result"))
	}

	safeRes := redactDownloadResult(res)
	if jsonOut {
		if err := e.writeJSON(safeRes); err != nil {
			return e.reportError(st, err)
		}
		return types.ExitOK
	}

	if safeRes.Verify.UnverifiedAllowed && !safeRes.Verify.Passed {
		fmt.Fprintf(e.stdout, "%s -> %s (SHA-256: %s)\n",
			st.amber("[WARN] Unverified payload saved (--allow-unverified)"),
			safeRes.FinalPath,
			safeRes.Verify.ActualSHA256,
		)
		return types.ExitOK
	}

	algoLabel := algoDisplayName(safeRes.Verify.Algo)
	passBanner := st.green(fmt.Sprintf("[PASS] %s Verified", algoLabel))
	digest := safeRes.Verify.ActualHex
	if digest == "" {
		digest = safeRes.Verify.ActualSHA256
	}
	fmt.Fprintf(e.stdout, "%s -> %s\n", passBanner, safeRes.FinalPath)
	fmt.Fprintf(e.stdout, "  Digest : %s\n  Channel: %s  |  Size: %s  |  Avg Speed: %.2f MB/s\n",
		digest,
		safeRes.RouteUsed,
		formatBytesHuman(safeRes.BytesWritten),
		safeRes.AvgSpeedMBps,
	)
	return types.ExitOK
}

// ---------------------------------------------------------------------------
// 3. bench <url>
// ---------------------------------------------------------------------------

func (e *execEnv) cmdBench(args []string) int {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		proxies       multiStringFlag
		useWARP       bool
		warpAddr      string
		noDirect      bool
		probeBytesRaw string
		samples       int
		timeoutRaw    string
		jsonOut       bool
		noColor       bool
		cfgOverride   string
		showHelp      bool
	)

	fs.Var(&proxies, "proxy", "Proxy URL to benchmark (repeatable or comma-separated)")
	fs.BoolVar(&useWARP, "warp", false, "Include Cloudflare WARP SOCKS5 channel")
	fs.StringVar(&warpAddr, "warp-addr", "", "Explicit Cloudflare WARP host:port endpoint")
	fs.BoolVar(&noDirect, "no-direct", false, "Exclude Direct connection from benchmark")
	fs.StringVar(&probeBytesRaw, "probe-bytes", "", "Range probe payload size (e.g. 1MB)")
	fs.IntVar(&samples, "samples", 0, "Number of latency samples per route")
	fs.StringVar(&timeoutRaw, "timeout", "", "Per-route benchmark timeout (e.g. 15s)")
	fs.BoolVar(&jsonOut, "json", false, "Emit machine-readable JSON")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI colors")
	fs.StringVar(&cfgOverride, "config", "", "Custom config file path")
	fs.BoolVar(&showHelp, "help", false, "Show help")
	fs.BoolVar(&showHelp, "h", false, "Show help")

	pos, err := parseInterspersed(fs, args)
	st := newStyler(e.noColor || noColor, jsonOut)
	if err != nil {
		return e.reportError(st, err)
	}
	if showHelp {
		fmt.Fprintln(e.stdout, "Usage: cory-dl bench <url> [--proxy <url>...] [--warp] [--warp-addr <host:port>] [--no-direct] [--probe-bytes <size>] [--samples <n>] [--timeout <dur>] [--json]")
		return types.ExitOK
	}
	if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
		return e.reportError(st, errors.New("bench requires <url> argument"))
	}

	cfg, _, err := e.loadConfig(cfgOverride)
	if err != nil {
		return e.reportError(st, err)
	}
	eng, err := e.buildEngine(cfg)
	if err != nil {
		return e.reportError(st, err)
	}

	visited := visitedFlagNames(fs)
	probeBytes := cfg.BenchProbeBytes
	if visited["probe-bytes"] {
		pb, pbErr := parseByteSize(probeBytesRaw)
		if pbErr != nil {
			return e.reportError(st, fmt.Errorf("invalid --probe-bytes: %w", pbErr))
		}
		probeBytes = pb
	}

	latSamples := cfg.BenchLatencySamples
	if visited["samples"] {
		if samples <= 0 {
			return e.reportError(st, fmt.Errorf("--samples must be > 0, got %d", samples))
		}
		latSamples = samples
	}

	timeout := cfg.BenchTimeout()
	if visited["timeout"] {
		dur, durErr := parseDurationOrSeconds(timeoutRaw)
		if durErr != nil {
			return e.reportError(st, fmt.Errorf("invalid --timeout: %w", durErr))
		}
		timeout = dur
	}

	targetURL := strings.TrimSpace(pos[0])
	detAddr, detOnline := eng.DetectWARP(e.ctx)
	routes := buildBenchRoutes(cfg, targetURL, noDirect, proxies.values, useWARP, warpAddr, detAddr, detOnline)
	if len(routes) == 0 {
		return e.reportError(st, errors.New("no routes selected for benchmarking (check --no-direct / --proxy / --warp)"))
	}

	rep, err := eng.Bench(e.ctx, types.BenchOptions{
		TargetURL:      targetURL,
		Routes:         routes,
		ProbeBytes:     probeBytes,
		LatencySamples: latSamples,
		Timeout:        timeout,
	})
	if err != nil {
		return e.reportError(st, err)
	}
	if rep == nil {
		return e.reportError(st, errors.New("bench returned nil report"))
	}

	// Scrub target URL and route display names before output (RouteConfig.MarshalJSON also auto-redacts ProxyURL).
	safeRep := *rep
	safeRep.TargetURL = types.RedactURL(rep.TargetURL)
	if rep.BestRoute != nil {
		br := rep.BestRoute.Redacted()
		br.Name = types.RedactURL(br.Name)
		safeRep.BestRoute = &br
	}
	safeRep.Results = make([]types.BenchResult, len(rep.Results))
	for i, r := range rep.Results {
		r.Route = r.Route.Redacted()
		r.Route.Name = types.RedactURL(r.Route.Name)
		safeRep.Results[i] = r
	}

	if jsonOut {
		if err := e.writeJSON(&safeRep); err != nil {
			return e.reportError(st, err)
		}
		return types.ExitOK
	}

	// Sort copy by Reachable desc, Recommended desc, Score desc for ranked table presentation.
	ranked := make([]types.BenchResult, len(safeRep.Results))
	copy(ranked, safeRep.Results)
	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].Reachable != ranked[j].Reachable {
			return ranked[i].Reachable
		}
		if ranked[i].Recommended != ranked[j].Recommended {
			return ranked[i].Recommended
		}
		return ranked[i].Score > ranked[j].Score
	})

	fmt.Fprintf(e.stdout, "Benchmark Target: %s  (probe: %s)\n\n", safeRep.TargetURL, formatBytesHuman(safeRep.ProbeBytes))
	fmt.Fprintf(e.stdout, "%-4s  %-32s  %-8s  %-10s  %-10s  %-12s  %-6s  %s\n",
		"RANK", "ROUTE", "KIND", "LATENCY", "JITTER", "SPEED", "SCORE", "STATUS")
	fmt.Fprintln(e.stdout, strings.Repeat("-", 104))

	bestID := ""
	if safeRep.BestRoute != nil {
		bestID = safeRep.BestRoute.ID
	}

	var winningRoute *types.RouteConfig
	for idx, r := range ranked {
		isBest := r.Recommended || (bestID != "" && r.Route.ID == bestID && r.Reachable)
		if isBest && winningRoute == nil {
			cp := r.Route
			winningRoute = &cp
		}

		lat, jit, spd, sc, status := "-", "-", "-", "0.0", "UNREACHABLE"
		if r.Reachable {
			lat = fmt.Sprintf("%.1f ms", r.LatencyMedianMs)
			jit = fmt.Sprintf("±%.1f ms", r.JitterMs)
			spd = fmt.Sprintf("%.2f MB/s", r.ThroughputMBps)
			sc = fmt.Sprintf("%.1f", r.Score)
			if isBest {
				status = "[RECOMMENDED]"
			} else {
				status = "OK"
			}
		} else if r.Error != "" {
			status = "FAIL: " + r.Error
		}

		line := fmt.Sprintf("#%-3d  %-32s  %-8s  %-10s  %-10s  %-12s  %-6s  %s",
			idx+1,
			padCell(r.Route.Name, 32),
			padCell(string(r.Route.Kind), 8),
			padCell(lat, 10),
			padCell(jit, 10),
			padCell(spd, 12),
			padCell(sc, 6),
			status,
		)
		if isBest {
			fmt.Fprintln(e.stdout, st.green(line))
		} else if !r.Reachable {
			fmt.Fprintln(e.stdout, st.red(line))
		} else {
			fmt.Fprintln(e.stdout, line)
		}
	}

	if winningRoute == nil && safeRep.BestRoute != nil {
		winningRoute = safeRep.BestRoute
	}
	if winningRoute != nil {
		fmt.Fprintln(e.stdout)
		fmt.Fprintf(e.stdout, "Recommended Route  : %s\n", st.green(winningRoute.Name))
		fmt.Fprintf(e.stdout, "Recommended Command: %s\n", st.cyan(buildRecommendedDownloadCommand(*winningRoute, safeRep.TargetURL)))
	}

	return types.ExitOK
}

func buildRecommendedDownloadCommand(route types.RouteConfig, redactedTargetURL string) string {
	switch route.Kind {
	case types.RouteDirect:
		return fmt.Sprintf("cory-dl download --direct %q", redactedTargetURL)
	case types.RouteWARP:
		return fmt.Sprintf("cory-dl download --warp %q", redactedTargetURL)
	case types.RouteProxy:
		return fmt.Sprintf("cory-dl download --proxy %q %q", route.RedactedProxyURL(), redactedTargetURL)
	case types.RouteMirror:
		return fmt.Sprintf("cory-dl download %q", redactedTargetURL)
	default:
		return fmt.Sprintf("cory-dl download %q", redactedTargetURL)
	}
}

// ---------------------------------------------------------------------------
// 4. verify <file>
// ---------------------------------------------------------------------------

func (e *execEnv) cmdVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		checksumRaw string
		sha256Hex   string
		sha512Hex   string
		md5Hex      string
		jsonOut     bool
		noColor     bool
		cfgOverride string
		showHelp    bool
	)

	fs.StringVar(&checksumRaw, "checksum", "", "Expected checksum in algo:hex format")
	fs.StringVar(&sha256Hex, "sha256", "", "Expected SHA-256 hex digest")
	fs.StringVar(&sha512Hex, "sha512", "", "Expected SHA-512 hex digest")
	fs.StringVar(&md5Hex, "md5", "", "Expected MD5 hex digest")
	fs.BoolVar(&jsonOut, "json", false, "Emit machine-readable JSON")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI colors")
	fs.StringVar(&cfgOverride, "config", "", "Custom config file path")
	fs.BoolVar(&showHelp, "help", false, "Show help")
	fs.BoolVar(&showHelp, "h", false, "Show help")

	pos, err := parseInterspersed(fs, args)
	st := newStyler(e.noColor || noColor, jsonOut)
	if err != nil {
		return e.reportError(st, err)
	}
	if showHelp {
		fmt.Fprintln(e.stdout, "Usage: cory-dl verify <file> (--sha256 <hex> | --sha512 <hex> | --md5 <hex> | --checksum <algo:hex>) [--json]")
		return types.ExitOK
	}
	if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
		return e.reportError(st, errors.New("verify requires <file> argument"))
	}

	spec, err := parseChecksumFlags(checksumRaw, sha256Hex, sha512Hex, md5Hex)
	if err != nil {
		return e.reportError(st, err)
	}
	if spec == nil {
		return e.reportError(st, errors.New("verify requires an expected digest (--sha256, --sha512, --md5, or --checksum)"))
	}

	cfg, _, err := e.loadConfig(cfgOverride)
	if err != nil {
		return e.reportError(st, err)
	}
	eng, err := e.buildEngine(cfg)
	if err != nil {
		return e.reportError(st, err)
	}

	filePath := strings.TrimSpace(pos[0])
	res, verifyErr := eng.VerifyFile(e.ctx, filePath, *spec)
	if verifyErr == nil && res != nil && !res.Passed {
		verifyErr = types.ErrHashMismatch
	}

	if jsonOut && res != nil {
		_ = e.writeJSON(res)
	}

	if verifyErr != nil {
		if !jsonOut && errors.Is(verifyErr, types.ErrHashMismatch) {
			fmt.Fprintf(e.stderr, "%s %s\n", st.red("[BLOCKED] HASH MISMATCH"), filePath)
			if res != nil {
				fmt.Fprintf(e.stderr, "  Expected (%s): %s\n  Actual   (%s): %s\n",
					algoDisplayName(spec.Algo), spec.NormalizedHex(),
					algoDisplayName(spec.Algo), res.ActualHex)
			}
			return types.ExitCodeForError(verifyErr)
		}
		if jsonOut {
			return types.ExitCodeForError(verifyErr)
		}
		return e.reportError(st, verifyErr)
	}

	if !jsonOut {
		digest := spec.NormalizedHex()
		if res != nil && res.ActualHex != "" {
			digest = res.ActualHex
		}
		fmt.Fprintf(e.stdout, "%s %s (%s)\n",
			st.green(fmt.Sprintf("[PASS] %s Verified", algoDisplayName(spec.Algo))),
			filePath,
			digest,
		)
	}
	return types.ExitOK
}

// ---------------------------------------------------------------------------
// 5. tui [--url <url>]
// ---------------------------------------------------------------------------

func (e *execEnv) cmdTUI(args []string) int {
	fs := flag.NewFlagSet("tui", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		initialURL  string
		cfgOverride string
		showHelp    bool
	)
	fs.StringVar(&initialURL, "url", "", "Optional initial URL to load in TUI")
	fs.StringVar(&cfgOverride, "config", "", "Custom config file path")
	fs.BoolVar(&showHelp, "help", false, "Show help")
	fs.BoolVar(&showHelp, "h", false, "Show help")

	pos, err := parseInterspersed(fs, args)
	st := newStyler(e.noColor, false)
	if err != nil {
		return e.reportError(st, err)
	}
	if showHelp {
		fmt.Fprintln(e.stdout, "Usage: cory-dl tui [--url <url>]")
		return types.ExitOK
	}
	if initialURL == "" && len(pos) > 0 {
		initialURL = strings.TrimSpace(pos[0])
	}

	cfg, _, err := e.loadConfig(cfgOverride)
	if err != nil {
		return e.reportError(st, err)
	}
	eng, err := e.buildEngine(cfg)
	if err != nil {
		return e.reportError(st, err)
	}

	if err := tui.Run(e.ctx, cfg, eng, e.deps.CopyClipboard, initialURL); err != nil {
		return e.reportError(st, err)
	}
	return types.ExitOK
}

// ---------------------------------------------------------------------------
// 6. gui [--listen 127.0.0.1:18990] [--headless] [--token <str>]
// ---------------------------------------------------------------------------

func (e *execEnv) cmdGUI(args []string) int {
	fs := flag.NewFlagSet("gui", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		listenAddr  string
		headless    bool
		authToken   string
		cfgOverride string
		showHelp    bool
	)
	fs.StringVar(&listenAddr, "listen", "", "Local HTTP listen address (default 127.0.0.1:18990)")
	fs.BoolVar(&headless, "headless", false, "Do not attempt to auto-open system browser")
	fs.StringVar(&authToken, "token", "", "Optional bearer/session authentication token")
	fs.StringVar(&cfgOverride, "config", "", "Custom config file path")
	fs.BoolVar(&showHelp, "help", false, "Show help")
	fs.BoolVar(&showHelp, "h", false, "Show help")

	_, err := parseInterspersed(fs, args)
	st := newStyler(e.noColor, false)
	if err != nil {
		return e.reportError(st, err)
	}
	if showHelp {
		fmt.Fprintln(e.stdout, "Usage: cory-dl gui [--listen 127.0.0.1:18990] [--headless] [--token <str>]")
		return types.ExitOK
	}

	cfg, cfgPath, err := e.loadConfig(cfgOverride)
	if err != nil {
		return e.reportError(st, err)
	}
	eng, err := e.buildEngine(cfg)
	if err != nil {
		return e.reportError(st, err)
	}
	if e.deps.RunGUI == nil {
		return e.reportError(st, errors.New("Web GUI runner (Deps.RunGUI) is not configured"))
	}

	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		addr = cfg.GUIListenAddr
	}
	if addr == "" {
		addr = config.DefaultGUIListenAddr
	}

	opts := GUIOptions{
		ListenAddr: addr,
		Headless:   headless,
		AuthToken:  authToken,
		ConfigPath: cfgPath,
	}
	if err := e.deps.RunGUI(e.ctx, cfg, eng, opts); err != nil {
		return e.reportError(st, err)
	}
	return types.ExitOK
}

// ---------------------------------------------------------------------------
// 7. config [show|path|set-proxy <url>|set-warp <addr>|enable-mirror <name> <endpoint>|reset] [--json]
// ---------------------------------------------------------------------------

func (e *execEnv) cmdConfig(args []string) int {
	fs := flag.NewFlagSet("config", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		jsonOut     bool
		noColor     bool
		cfgOverride string
		showHelp    bool
	)
	fs.BoolVar(&jsonOut, "json", false, "Emit machine-readable JSON")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI colors")
	fs.StringVar(&cfgOverride, "config", "", "Custom config file path")
	fs.BoolVar(&showHelp, "help", false, "Show help")
	fs.BoolVar(&showHelp, "h", false, "Show help")

	pos, err := parseInterspersed(fs, args)
	st := newStyler(e.noColor || noColor, jsonOut)
	if err != nil {
		return e.reportError(st, err)
	}
	if showHelp {
		fmt.Fprintln(e.stdout, "Usage: cory-dl config [show | path | set-proxy <url> | set-warp <addr> | enable-mirror <name> <endpoint> | reset] [--json]")
		return types.ExitOK
	}

	action := "show"
	var actionArgs []string
	if len(pos) > 0 {
		action = strings.ToLower(strings.TrimSpace(pos[0]))
		actionArgs = pos[1:]
	}

	cfgPath, pathErr := e.resolveConfigPath(cfgOverride)

	switch action {
	case "path":
		if pathErr != nil {
			return e.reportError(st, pathErr)
		}
		if jsonOut {
			_ = e.writeJSON(map[string]string{"path": cfgPath})
		} else {
			fmt.Fprintln(e.stdout, cfgPath)
		}
		return types.ExitOK

	case "show":
		cfg, _, err := e.loadConfig(cfgOverride)
		if err != nil {
			return e.reportError(st, err)
		}
		redacted := cfg.Redacted()
		if jsonOut {
			if err := e.writeJSON(redacted); err != nil {
				return e.reportError(st, err)
			}
			return types.ExitOK
		}
		e.printRedactedConfig(st, cfgPath, redacted)
		return types.ExitOK

	case "set-proxy":
		if len(actionArgs) < 1 {
			return e.reportError(st, errors.New("usage: cory-dl config set-proxy <proxy_url|none>"))
		}
		if pathErr != nil {
			return e.reportError(st, pathErr)
		}
		cfg, _, err := e.loadConfig(cfgOverride)
		if err != nil {
			return e.reportError(st, err)
		}
		rawVal := strings.TrimSpace(actionArgs[0])
		switch strings.ToLower(rawVal) {
		case "", "none", "off", "clear", "disable":
			cfg.ProxyURL = ""
		default:
			cfg.ProxyURL = rawVal
		}
		if err := config.SaveTo(cfgPath, cfg); err != nil {
			return e.reportError(st, err)
		}
		redactedProxy := cfg.RedactedProxyURL()
		if jsonOut {
			_ = e.writeJSON(map[string]any{
				"updated":   "proxy_url",
				"proxy_url": redactedProxy,
				"path":      cfgPath,
			})
		} else {
			display := redactedProxy
			if display == "" {
				display = "(cleared)"
			}
			fmt.Fprintf(e.stdout, "%s proxy_url = %s\n", st.green("[SAVED]"), display)
		}
		return types.ExitOK

	case "set-warp":
		if len(actionArgs) < 1 {
			return e.reportError(st, errors.New("usage: cory-dl config set-warp <host:port|off>"))
		}
		if pathErr != nil {
			return e.reportError(st, pathErr)
		}
		cfg, _, err := e.loadConfig(cfgOverride)
		if err != nil {
			return e.reportError(st, err)
		}
		rawAddr := strings.TrimSpace(actionArgs[0])
		switch strings.ToLower(rawAddr) {
		case "off", "disable", "false", "none":
			cfg.UseWARP = false
		default:
			norm := config.NormalizeWARPAddr(rawAddr)
			if norm == "" {
				return e.reportError(st, errors.New("invalid WARP address"))
			}
			cfg.WARPAddr = norm
			cfg.UseWARP = true
		}
		cfg.Normalize()
		if err := config.SaveTo(cfgPath, cfg); err != nil {
			return e.reportError(st, err)
		}
		if jsonOut {
			_ = e.writeJSON(map[string]any{
				"updated":   "warp",
				"use_warp":  cfg.UseWARP,
				"warp_addr": cfg.WARPAddr,
				"path":      cfgPath,
			})
		} else {
			fmt.Fprintf(e.stdout, "%s use_warp=%v warp_addr=%s\n", st.green("[SAVED]"), cfg.UseWARP, cfg.WARPAddr)
		}
		return types.ExitOK

	case "enable-mirror":
		if len(actionArgs) < 2 {
			return e.reportError(st, errors.New("usage: cory-dl config enable-mirror <name> <endpoint>"))
		}
		if pathErr != nil {
			return e.reportError(st, pathErr)
		}
		nameQuery := strings.TrimSpace(actionArgs[0])
		endpoint := strings.TrimSpace(actionArgs[1])
		if nameQuery == "" || endpoint == "" {
			return e.reportError(st, errors.New("mirror name and endpoint must be non-empty"))
		}
		if !strings.HasPrefix(strings.ToLower(endpoint), "http://") && !strings.HasPrefix(strings.ToLower(endpoint), "https://") {
			return e.reportError(st, fmt.Errorf("mirror endpoint %q must start with http:// or https://", types.RedactURL(endpoint)))
		}

		cfg, _, err := e.loadConfig(cfgOverride)
		if err != nil {
			return e.reportError(st, err)
		}

		matchedIdx := -1
		for i, m := range cfg.Mirrors {
			if strings.EqualFold(m.Name, nameQuery) || strings.EqualFold(m.MatchHost, nameQuery) {
				matchedIdx = i
				break
			}
		}
		if matchedIdx < 0 {
			lowerQ := strings.ToLower(nameQuery)
			for i, m := range cfg.Mirrors {
				if strings.Contains(strings.ToLower(m.Name), lowerQ) {
					matchedIdx = i
					break
				}
			}
		}

		var appliedRule config.MirrorRule
		if matchedIdx >= 0 {
			cfg.Mirrors[matchedIdx].Endpoint = endpoint
			cfg.Mirrors[matchedIdx].Disabled = false
			appliedRule = cfg.Mirrors[matchedIdx]
		} else {
			matchHost := "github.com"
			if strings.Contains(nameQuery, ".") {
				matchHost = strings.ToLower(nameQuery)
			}
			newRule := config.MirrorRule{
				Name:        nameQuery,
				MatchHost:   matchHost,
				RewriteMode: config.RewriteModePrefix,
				Endpoint:    endpoint,
				Disabled:    false,
			}
			cfg.Mirrors = append(cfg.Mirrors, newRule)
			appliedRule = newRule
		}

		if err := config.SaveTo(cfgPath, cfg); err != nil {
			return e.reportError(st, err)
		}

		appliedRule.Endpoint = types.RedactURL(appliedRule.Endpoint)
		if jsonOut {
			_ = e.writeJSON(map[string]any{
				"updated": "mirror",
				"mirror":  appliedRule,
				"path":    cfgPath,
			})
		} else {
			fmt.Fprintf(e.stdout, "%s enabled mirror %q (%s -> %s)\n",
				st.green("[SAVED]"), appliedRule.Name, appliedRule.MatchHost, appliedRule.Endpoint)
		}
		return types.ExitOK

	case "reset":
		if pathErr != nil {
			return e.reportError(st, pathErr)
		}
		fresh := config.DefaultConfig()
		if err := config.SaveTo(cfgPath, fresh); err != nil {
			return e.reportError(st, err)
		}
		redacted := fresh.Redacted()
		if jsonOut {
			_ = e.writeJSON(redacted)
		} else {
			fmt.Fprintf(e.stdout, "%s configuration reset to defaults (%s)\n", st.green("[RESET]"), cfgPath)
		}
		return types.ExitOK

	default:
		return e.reportError(st, fmt.Errorf("unknown config subcommand %q (expected: show|path|set-proxy|set-warp|enable-mirror|reset)", action))
	}
}

func (e *execEnv) printRedactedConfig(st ansiStyler, cfgPath string, redacted *config.Config) {
	proxyStr := redacted.ProxyURL
	if proxyStr == "" {
		proxyStr = "(none)"
	}
	warpAddr := redacted.WARPAddr
	if warpAddr == "" {
		warpAddr = "(auto: " + strings.Join(redacted.WARPCandidateAddrs, ", ") + ")"
	}
	fmt.Fprintf(e.stdout, "Config File     : %s\n", cfgPath)
	fmt.Fprintf(e.stdout, "Custom Proxy    : %s\n", proxyStr)
	fmt.Fprintf(e.stdout, "Cloudflare WARP : use_warp=%v  addr=%s\n", redacted.UseWARP, warpAddr)
	fmt.Fprintf(e.stdout, "Download Engine : concurrency=%d  chunk_size=%s  auto_route=%v  resume=%v\n",
		redacted.Concurrency, formatBytesHuman(redacted.ChunkSize), redacted.AutoRoute, redacted.Resume)
	fmt.Fprintf(e.stdout, "Integrity Shield: allow_unverified=%v  quarantine=%s\n",
		redacted.AllowUnverified, redacted.Quarantine)
	fmt.Fprintf(e.stdout, "GUI Listen Addr : %s\n", redacted.GUIListenAddr)
	fmt.Fprintln(e.stdout, "\nMirror Rules:")
	for _, m := range redacted.Mirrors {
		state := st.green("ACTIVE")
		if !m.IsEnabled() {
			state = st.dim("DISABLED")
		}
		ep := m.Endpoint
		if ep == "" {
			ep = "(empty template)"
		}
		fmt.Fprintf(e.stdout, "  [%s] %-42s  host=%-15s  mode=%-12s  endpoint=%s\n",
			state, padCell(m.Name, 42), m.MatchHost, m.RewriteMode, ep)
	}
}

// ---------------------------------------------------------------------------
// 8. selftest [--json]
// ---------------------------------------------------------------------------

func (e *execEnv) cmdSelftest(args []string) int {
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		jsonOut  bool
		noColor  bool
		showHelp bool
	)
	fs.BoolVar(&jsonOut, "json", false, "Emit machine-readable JSON")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI colors")
	fs.BoolVar(&showHelp, "help", false, "Show help")
	fs.BoolVar(&showHelp, "h", false, "Show help")

	_, err := parseInterspersed(fs, args)
	st := newStyler(e.noColor || noColor, jsonOut)
	if err != nil {
		return e.reportError(st, err)
	}
	if showHelp {
		fmt.Fprintln(e.stdout, "Usage: cory-dl selftest [--json]")
		return types.ExitOK
	}
	if e.deps.RunSelftest == nil {
		return e.reportError(st, errors.New("selftest runner (Deps.RunSelftest) is not configured"))
	}
	if err := e.deps.RunSelftest(e.ctx, e.stdout, jsonOut); err != nil {
		return e.reportError(st, err)
	}
	return types.ExitOK
}

// ---------------------------------------------------------------------------
// 9. version & help
// ---------------------------------------------------------------------------

func (e *execEnv) cmdVersion(args []string) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var jsonOut bool
	fs.BoolVar(&jsonOut, "json", false, "Emit machine-readable JSON")
	_, err := parseInterspersed(fs, args)
	if err != nil {
		st := newStyler(e.noColor, false)
		return e.reportError(st, err)
	}

	if jsonOut {
		_ = e.writeJSON(map[string]string{
			"version":    version.Version,
			"commit":     version.Commit,
			"build_date": version.BuildDate,
			"summary":    version.Summary(),
		})
		return types.ExitOK
	}
	fmt.Fprintln(e.stdout, version.Summary())
	return types.ExitOK
}

func (e *execEnv) printUsage() {
	st := newStyler(e.noColor, false)
	fmt.Fprintf(e.stdout, "%s — Multi-Route Segmented Downloader with Mandatory Anti-Poisoning Shield\n\n",
		st.bold(version.Summary()))
	fmt.Fprintln(e.stdout, "Usage:")
	fmt.Fprintln(e.stdout, "  cory-dl <command> [flags]")
	fmt.Fprintln(e.stdout)
	fmt.Fprintln(e.stdout, "Commands:")
	fmt.Fprintln(e.stdout, "  resolve <url>      Resolve direct/mirror/proxy/WARP links & official hash anchors")
	fmt.Fprintln(e.stdout, "  download <url>     Segmented multi-route download with mandatory hash verification (aliases: dl, get)")
	fmt.Fprintln(e.stdout, "  bench <url>        Benchmark latency, jitter & throughput across Direct, Proxy, WARP & Mirrors")
	fmt.Fprintln(e.stdout, "  verify <file>      Verify local package integrity against SHA-256 / SHA-512 / MD5")
	fmt.Fprintln(e.stdout, "  tui [--url <url>]  Launch interactive Bubble Tea terminal dashboard")
	fmt.Fprintln(e.stdout, "  gui [--listen ...] Launch local Zero-CDN Web GUI & PWA server (127.0.0.1:18990)")
	fmt.Fprintln(e.stdout, "  config [action]    Inspect or update proxy, WARP, and transparent mirror rules")
	fmt.Fprintln(e.stdout, "  selftest [--json]  Run closed-loop local simulation & anti-poisoning self-test")
	fmt.Fprintln(e.stdout, "  version            Show build version metadata")
	fmt.Fprintln(e.stdout, "  help               Show this usage summary")
	fmt.Fprintln(e.stdout)
	fmt.Fprintln(e.stdout, "Exit Codes:")
	fmt.Fprintln(e.stdout, "  0  Success & cryptographic checksum verified")
	fmt.Fprintln(e.stdout, "  1  General runtime or argument error")
	fmt.Fprintln(e.stdout, "  2  Human verification challenge detected (zero-bypass compliance)")
	fmt.Fprintln(e.stdout, "  3  Cryptographic hash mismatch intercepted & quarantined (.cory-quarantine)")
	fmt.Fprintln(e.stdout, "  4  Blocked by mandatory verification policy (missing trusted checksum)")
}

func visitedFlagNames(fs *flag.FlagSet) map[string]bool {
	m := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		m[f.Name] = true
	})
	return m
}
