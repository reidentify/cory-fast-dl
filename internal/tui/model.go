package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/charmbracelet/bubbles/progress"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-isatty"

	"github.com/reidentify/cory-fast-dl/internal/version"
	"github.com/reidentify/cory-fast-dl/pkg/config"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

// Tab identifies one of the four primary panels in the TUI navigation bar.
type Tab int

const (
	TabResolve Tab = iota
	TabBench
	TabDownload
	TabConfig
)

var tabTitles = []string{
	"[1] 直链解析 (Resolve)",
	"[2] 多线测速 (Bench)",
	"[3] 分片下载与校验盾 (Download & Verify)",
	"[4] 通道与安全配置 (Config)",
}

// Messages emitted by asynchronous Engine operations into Bubble Tea's Update loop.
type (
	resolveDoneMsg struct {
		result *types.ResolveResult
		err    error
	}

	benchDoneMsg struct {
		report *types.BenchReport
		err    error
	}

	warpStatusMsg struct {
		addr   string
		online bool
	}

	downloadStreamEventMsg struct {
		ch   <-chan tea.Msg
		next tea.Msg
		open bool
	}

	// DownloadProgressMsg carries streaming chunk and speed telemetry into Model.Update.
	DownloadProgressMsg struct {
		Progress types.DownloadProgress
	}

	// DownloadDoneMsg carries the terminal outcome of an Engine.Download invocation.
	DownloadDoneMsg struct {
		Result *types.DownloadResult
		Err    error
	}

	clipboardResultMsg struct {
		label string
		err   error
	}
)

// Compile-time interface check.
var _ tea.Model = (*Model)(nil)

// Model implements the interactive Bubble Tea state machine for cory-fast-dl.
type Model struct {
	ctx    context.Context
	cfg    *config.Config
	eng    types.Engine
	copyFn func(string) error

	styles uiStyles
	width  int
	height int

	activeTab    Tab
	editingInput bool

	urlInput     textinput.Model
	spinner      spinner.Model
	overallProg  progress.Model
	statusNotice string
	statusIsErr  bool

	// Panel [1]: Resolve state
	resolving     bool
	resolveRes    *types.ResolveResult
	resolveErr    error
	selectedCand  int

	// Panel [2]: Bench state
	benching      bool
	benchReport   *types.BenchReport
	benchErr      error
	selectedBench int

	// Panel [3]: Download & Verify state
	downloading  bool
	dlProgress   *types.DownloadProgress
	dlResult     *types.DownloadResult
	dlErr        error

	// Panel [4]: Config & WARP state
	warpChecked bool
	warpOnline  bool
	warpAddr    string
}

// NewModel constructs an initialized TUI Model decoupled via types.Engine and copyFn.
func NewModel(cfg *config.Config, eng types.Engine, copyFn func(string) error, initialURL string) *Model {
	if cfg == nil {
		cfg = config.DefaultConfig()
	} else {
		cfg = cfg.Clone()
	}
	cfg.Normalize()

	ti := textinput.New()
	ti.Placeholder = "输入 GitHub / HuggingFace / F-Droid / APKPure / HTTPS 链接..."
	ti.Prompt = "URL > "
	ti.CharLimit = 2048
	ti.Width = 72

	trimmedURL := strings.TrimSpace(initialURL)
	editing := true
	if trimmedURL != "" {
		ti.SetValue(trimmedURL)
		ti.Blur()
		editing = false
	} else {
		ti.Focus()
	}

	sp := spinner.New()
	sp.Spinner = spinner.MiniDot
	sp.Style = lipgloss.NewStyle().Foreground(colorAccent)

	prog := progress.New(
		progress.WithSolidFill("#3B82F6"),
		progress.WithWidth(48),
		progress.WithoutPercentage(),
	)

	return &Model{
		ctx:          context.Background(),
		cfg:          cfg,
		eng:          eng,
		copyFn:       copyFn,
		styles:       defaultStyles(),
		width:        100,
		height:       30,
		activeTab:    TabResolve,
		editingInput: editing,
		urlInput:     ti,
		spinner:      sp,
		overallProg:  prog,
	}
}

func isInteractiveFile(f *os.File) bool {
	if f == nil {
		return false
	}
	fd := f.Fd()
	return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
}

// Run launches the interactive full-screen Bubble Tea program until the user quits or ctx cancels.
func Run(ctx context.Context, cfg *config.Config, eng types.Engine, copyFn func(string) error, initialURL string) error {
	if !isInteractiveFile(os.Stdin) || !isInteractiveFile(os.Stdout) {
		return errors.New("tui requires an interactive TTY terminal (stdin/stdout is not a terminal)")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	m := NewModel(cfg, eng, copyFn, initialURL)
	m.ctx = ctx

	p := tea.NewProgram(m, tea.WithAltScreen(), tea.WithContext(ctx))
	_, err := p.Run()
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, tea.ErrProgramKilled) {
		return err
	}
	return nil
}

// ActiveTab returns the currently displayed navigation tab.
func (m *Model) ActiveTab() Tab {
	return m.activeTab
}

// Init kicks off spinner ticks, background WARP detection, and optional initial URL resolution.
func (m *Model) Init() tea.Cmd {
	cmds := []tea.Cmd{
		m.spinner.Tick,
		m.detectWARPCmd(),
	}
	if u := m.currentURL(); u != "" && m.eng != nil {
		m.resolving = true
		cmds = append(cmds, m.resolveCmd(u))
	}
	return tea.Batch(cmds...)
}

// Update advances the TUI state machine in response to keyboard, window, and Engine messages.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
			inW := msg.Width - 16
			if inW < 24 {
				inW = 24
			}
			m.urlInput.Width = inW
			barW := msg.Width - 36
			if barW < 20 {
				barW = 20
			}
			if barW > 64 {
				barW = 64
			}
			m.overallProg.Width = barW
		}
		if msg.Height > 0 {
			m.height = msg.Height
		}
		return m, nil

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd

	case warpStatusMsg:
		m.warpChecked = true
		m.warpAddr = msg.addr
		m.warpOnline = msg.online
		return m, nil

	case resolveDoneMsg:
		m.resolving = false
		m.resolveRes = msg.result
		m.resolveErr = msg.err
		m.selectedCand = 0
		if msg.err != nil {
			m.setNotice(fmt.Sprintf("解析失败: %v", msg.err), true)
		} else if msg.result != nil {
			m.setNotice(fmt.Sprintf("解析完成: %s (%d 条候选通道)", msg.result.FileName, len(msg.result.Candidates)), false)
		}
		return m, nil

	case benchDoneMsg:
		m.benching = false
		m.benchReport = msg.report
		m.benchErr = msg.err
		m.selectedBench = 0
		if msg.err != nil {
			m.setNotice(fmt.Sprintf("测速失败: %v", msg.err), true)
		} else if msg.report != nil && msg.report.BestRoute != nil {
			m.setNotice(fmt.Sprintf("测速完成: 推荐通道 %s", msg.report.BestRoute.Name), false)
		} else {
			m.setNotice("测速完成", false)
		}
		return m, nil

	case downloadStreamEventMsg:
		if !msg.open {
			return m, nil
		}
		_, followCmd := m.Update(msg.next)
		if _, isDone := msg.next.(DownloadDoneMsg); isDone {
			return m, followCmd
		}
		return m, tea.Batch(followCmd, waitForStreamEvent(msg.ch))

	case DownloadProgressMsg:
		p := msg.Progress
		if len(p.Chunks) > 0 {
			chunksCopy := make([]types.ChunkState, len(p.Chunks))
			copy(chunksCopy, p.Chunks)
			p.Chunks = chunksCopy
		}
		m.dlProgress = &p
		return m, nil

	case DownloadDoneMsg:
		m.downloading = false
		m.dlResult = msg.Result
		m.dlErr = msg.Err
		if msg.Err != nil {
			if errors.Is(msg.Err, types.ErrHashMismatch) {
				m.setNotice("严重安全警报: 哈希校验失配，已触发防投毒拦截！", true)
			} else {
				m.setNotice(fmt.Sprintf("下载中止: %v", msg.Err), true)
			}
		} else if msg.Result != nil {
			m.setNotice(fmt.Sprintf("下载并校验成功: %s", msg.Result.FinalPath), false)
		}
		return m, nil

	case clipboardResultMsg:
		if msg.err != nil {
			m.setNotice(fmt.Sprintf("复制失败: %v", msg.err), true)
		} else {
			m.setNotice(fmt.Sprintf("已复制到剪贴板: %s", msg.label), false)
		}
		return m, nil

	case tea.KeyMsg:
		return m.handleKeyMsg(msg)
	}

	if m.editingInput && m.activeTab == TabResolve {
		var cmd tea.Cmd
		m.urlInput, cmd = m.urlInput.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m *Model) handleKeyMsg(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()

	// Universal quit & panel cycling keys work in every mode.
	switch key {
	case "ctrl+c":
		return m, tea.Quit
	case "tab":
		m.blurInput()
		next := (m.activeTab + 1) % 4
		return m, m.switchTab(next)
	case "shift+tab":
		m.blurInput()
		prev := (m.activeTab + 3) % 4
		return m, m.switchTab(prev)
	case "esc":
		if m.editingInput {
			m.blurInput()
			m.setNotice("已退出输入模式 (按 1-4 切换面板，按 / 重新编辑 URL)", false)
			return m, nil
		}
		m.statusNotice = ""
		return m, nil
	}

	// When actively typing in the Resolve URL input box, forward regular characters to textinput.
	if m.editingInput && m.activeTab == TabResolve {
		if key == "enter" {
			u := m.currentURL()
			if u == "" {
				m.setNotice("请输入有效的下载链接", true)
				return m, nil
			}
			m.blurInput()
			m.resolving = true
			m.resolveErr = nil
			m.setNotice("正在解析直链矩阵与官方哈希锚点...", false)
			return m, m.resolveCmd(u)
		}
		var cmd tea.Cmd
		m.urlInput, cmd = m.urlInput.Update(msg)
		return m, cmd
	}

	// Global navigation shortcuts when not editing text input.
	switch key {
	case "q":
		return m, tea.Quit
	case "1":
		return m, m.switchTab(TabResolve)
	case "2":
		return m, m.switchTab(TabBench)
	case "3":
		return m, m.switchTab(TabDownload)
	case "4":
		return m, m.switchTab(TabConfig)
	}

	switch m.activeTab {
	case TabResolve:
		return m.handleResolveKeys(key)
	case TabBench:
		return m.handleBenchKeys(key)
	case TabDownload:
		return m.handleDownloadKeys(key)
	case TabConfig:
		return m.handleConfigKeys(key)
	default:
		return m, nil
	}
}

func (m *Model) switchTab(t Tab) tea.Cmd {
	m.activeTab = t
	if t != TabResolve {
		m.blurInput()
	}
	if t == TabConfig && !m.warpChecked {
		return m.detectWARPCmd()
	}
	return nil
}

func (m *Model) focusInput() tea.Cmd {
	m.editingInput = true
	return m.urlInput.Focus()
}

func (m *Model) blurInput() {
	m.editingInput = false
	m.urlInput.Blur()
}

func (m *Model) handleResolveKeys(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "/", "e", "i":
		cmd := m.focusInput()
		m.setNotice("编辑 URL，按 Enter 解析，Esc 返回导航", false)
		return m, cmd

	case "enter", "r":
		u := m.currentURL()
		if u == "" {
			cmd := m.focusInput()
			return m, cmd
		}
		if m.resolving {
			return m, nil
		}
		m.resolving = true
		m.resolveErr = nil
		m.setNotice("正在解析直链矩阵与官方哈希锚点...", false)
		return m, m.resolveCmd(u)

	case "up", "k":
		if m.resolveRes != nil && m.selectedCand > 0 {
			m.selectedCand--
		}
		return m, nil

	case "down", "j":
		if m.resolveRes != nil && m.selectedCand < len(m.resolveRes.Candidates)-1 {
			m.selectedCand++
		}
		return m, nil

	case "c":
		cand, ok := m.currentCandidate()
		if !ok {
			if m.resolveRes != nil && m.resolveRes.OriginURL != "" {
				return m, m.copyTextCmd("原始直链 [origin]", m.resolveRes.OriginURL)
			}
			m.setNotice("暂无可复制的候选直链，请先解析 URL", true)
			return m, nil
		}
		return m, m.copyTextCmd(fmt.Sprintf("%s 直链 [%s]", cand.Name, cand.Kind), cand.URL)

	case "a":
		cand, ok := m.currentCandidate()
		if !ok {
			m.setNotice("暂无可复制的 Aria2 命令，请先解析 URL", true)
			return m, nil
		}
		fileName := ""
		if m.resolveRes != nil {
			fileName = m.resolveRes.FileName
		}
		aria2 := cand.Aria2Cmd
		if strings.TrimSpace(aria2) == "" {
			aria2 = buildFallbackAria2Cmd(cand, fileName)
		}
		return m, m.copyTextCmd(fmt.Sprintf("Aria2 命令 [%s]", cand.Kind), aria2)

	case "b":
		u := m.targetOriginOrInputURL()
		if u == "" {
			m.setNotice("请先输入或解析目标 URL", true)
			return m, nil
		}
		m.activeTab = TabBench
		if m.benching {
			return m, nil
		}
		m.benching = true
		m.benchErr = nil
		m.setNotice("正在并发实测多通道延迟与吞吐量...", false)
		return m, m.benchCmd(u)

	case "d":
		u := m.targetOriginOrInputURL()
		if u == "" {
			m.setNotice("请先输入或解析目标 URL", true)
			return m, nil
		}
		var route *types.RouteConfig
		if cand, ok := m.currentCandidate(); ok {
			r := m.routeFromCandidate(cand)
			route = &r
		}
		m.activeTab = TabDownload
		return m, m.triggerDownload(u, route)
	}
	return m, nil
}

func (m *Model) handleBenchKeys(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "enter", "r", "b":
		u := m.targetOriginOrInputURL()
		if u == "" {
			m.setNotice("请先在 [1] 面板输入目标 URL", true)
			return m, nil
		}
		if m.benching {
			return m, nil
		}
		m.benching = true
		m.benchErr = nil
		m.setNotice("正在并发实测多通道延迟与吞吐量...", false)
		return m, m.benchCmd(u)

	case "up", "k":
		if m.benchReport != nil && m.selectedBench > 0 {
			m.selectedBench--
		}
		return m, nil

	case "down", "j":
		if m.benchReport != nil && m.selectedBench < len(m.benchReport.Results)-1 {
			m.selectedBench++
		}
		return m, nil

	case "d":
		u := m.targetOriginOrInputURL()
		if u == "" {
			m.setNotice("请先在 [1] 面板输入目标 URL", true)
			return m, nil
		}
		var route *types.RouteConfig
		if m.benchReport != nil {
			if m.selectedBench >= 0 && m.selectedBench < len(m.benchReport.Results) && m.benchReport.Results[m.selectedBench].Reachable {
				r := m.benchReport.Results[m.selectedBench].Route
				route = &r
			} else if m.benchReport.BestRoute != nil {
				r := *m.benchReport.BestRoute
				route = &r
			}
		}
		m.activeTab = TabDownload
		return m, m.triggerDownload(u, route)
	}
	return m, nil
}

func (m *Model) handleDownloadKeys(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "enter", "r", "d":
		if m.downloading {
			return m, nil
		}
		u := m.targetOriginOrInputURL()
		if u == "" {
			m.setNotice("请先在 [1] 面板输入目标 URL", true)
			return m, nil
		}
		var route *types.RouteConfig
		if m.benchReport != nil && m.benchReport.BestRoute != nil {
			r := *m.benchReport.BestRoute
			route = &r
		}
		return m, m.triggerDownload(u, route)
	}
	return m, nil
}

func (m *Model) handleConfigKeys(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "r", "enter":
		m.setNotice("正在刷新 Cloudflare WARP 本地通道探测状态...", false)
		return m, m.detectWARPCmd()
	}
	return m, nil
}

func (m *Model) currentURL() string {
	return strings.TrimSpace(m.urlInput.Value())
}

func (m *Model) targetOriginOrInputURL() string {
	if m.resolveRes != nil && strings.TrimSpace(m.resolveRes.OriginURL) != "" {
		return strings.TrimSpace(m.resolveRes.OriginURL)
	}
	return m.currentURL()
}

func (m *Model) currentCandidate() (types.LinkCandidate, bool) {
	if m.resolveRes == nil || len(m.resolveRes.Candidates) == 0 {
		return types.LinkCandidate{}, false
	}
	idx := m.selectedCand
	if idx < 0 || idx >= len(m.resolveRes.Candidates) {
		idx = 0
	}
	return m.resolveRes.Candidates[idx], true
}

func (m *Model) setNotice(msg string, isErr bool) {
	m.statusNotice = msg
	m.statusIsErr = isErr
}

func (m *Model) routeFromCandidate(c types.LinkCandidate) types.RouteConfig {
	switch c.Kind {
	case types.CandidateMirror:
		return types.RouteConfig{
			ID:                "mirror",
			Name:              c.Name,
			Kind:              types.RouteMirror,
			TargetURLOverride: c.URL,
		}
	case types.CandidateProxy:
		rawProxy := m.cfg.ProxyURL
		if strings.TrimSpace(rawProxy) == "" {
			rawProxy = c.ViaProxy
		}
		return types.RouteConfig{
			ID:       "proxy",
			Name:     c.Name,
			Kind:     types.RouteProxy,
			ProxyURL: rawProxy,
		}
	case types.CandidateWARP:
		addr := m.warpAddr
		if addr == "" {
			addrs := m.cfg.EffectiveWARPAddrs()
			if len(addrs) > 0 {
				addr = addrs[0]
			}
		}
		return types.RouteConfig{
			ID:       "warp",
			Name:     c.Name,
			Kind:     types.RouteWARP,
			ProxyURL: config.WARPSocksURL(addr),
		}
	default:
		return types.RouteConfig{
			ID:                "direct",
			Name:              c.Name,
			Kind:              types.RouteDirect,
			TargetURLOverride: c.URL,
		}
	}
}

// Engine command builders.

func (m *Model) detectWARPCmd() tea.Cmd {
	eng := m.eng
	ctx := m.ctx
	return func() tea.Msg {
		if eng == nil {
			return warpStatusMsg{online: false}
		}
		addr, ok := eng.DetectWARP(ctx)
		return warpStatusMsg{addr: addr, online: ok}
	}
}

func (m *Model) resolveCmd(rawURL string) tea.Cmd {
	eng := m.eng
	ctx := m.ctx
	cfg := m.cfg.Clone()
	return func() tea.Msg {
		if eng == nil {
			return resolveDoneMsg{err: errors.New("engine is not initialized")}
		}
		req := types.ResolveRequest{
			Input:          rawURL,
			PreferredProxy: cfg.ProxyURL,
			UseWARP:        cfg.UseWARP,
			Mirrors:        cfg.Mirrors,
		}
		res, err := eng.Resolve(ctx, req)
		return resolveDoneMsg{result: res, err: err}
	}
}

func (m *Model) benchCmd(targetURL string) tea.Cmd {
	eng := m.eng
	ctx := m.ctx
	cfg := m.cfg.Clone()
	knownWARPAddr := m.warpAddr
	knownWARPOnline := m.warpOnline
	warpChecked := m.warpChecked
	return func() tea.Msg {
		if eng == nil {
			return benchDoneMsg{err: errors.New("engine is not initialized")}
		}
		warpAddr := knownWARPAddr
		warpOK := knownWARPOnline
		if !warpChecked {
			warpAddr, warpOK = eng.DetectWARP(ctx)
		}
		routes := buildBenchRoutesForTUI(cfg, targetURL, warpAddr, warpOK)
		opts := types.BenchOptions{
			TargetURL:      targetURL,
			Routes:         routes,
			ProbeBytes:     cfg.BenchProbeBytes,
			LatencySamples: cfg.BenchLatencySamples,
			Timeout:        cfg.BenchTimeout(),
		}
		rep, err := eng.Bench(ctx, opts)
		return benchDoneMsg{report: rep, err: err}
	}
}

func buildBenchRoutesForTUI(cfg *config.Config, targetURL, warpAddr string, warpOnline bool) []types.RouteConfig {
	routes := make([]types.RouteConfig, 0, 6)
	routes = append(routes, types.RouteConfig{
		ID:   "direct",
		Name: "Direct",
		Kind: types.RouteDirect,
	})
	if strings.TrimSpace(cfg.ProxyURL) != "" {
		routes = append(routes, types.RouteConfig{
			ID:       "custom-proxy",
			Name:     "Custom Proxy (" + cfg.RedactedProxyURL() + ")",
			Kind:     types.RouteProxy,
			ProxyURL: cfg.ProxyURL,
		})
	}
	if cfg.UseWARP || warpOnline {
		addr := warpAddr
		if addr == "" {
			if addrs := cfg.EffectiveWARPAddrs(); len(addrs) > 0 {
				addr = addrs[0]
			}
		}
		if addr != "" {
			routes = append(routes, types.RouteConfig{
				ID:       "cloudflare-warp",
				Name:     "Cloudflare WARP (" + addr + ")",
				Kind:     types.RouteWARP,
				ProxyURL: config.WARPSocksURL(addr),
			})
		}
	}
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

func (m *Model) triggerDownload(targetURL string, explicitRoute *types.RouteConfig) tea.Cmd {
	if m.downloading {
		return nil
	}
	m.downloading = true
	m.dlErr = nil
	m.dlResult = nil
	m.dlProgress = &types.DownloadProgress{
		Phase: types.PhaseResolving,
	}
	m.setNotice("已启动并发分片下载与实时完整性校验...", false)

	opts := types.DefaultDownloadOptions(targetURL)
	opts.Concurrency = m.cfg.Concurrency
	opts.ChunkSize = m.cfg.ChunkSize
	opts.OutputDir = m.cfg.DownloadDir
	opts.AutoRoute = m.cfg.AutoRoute
	opts.AllowUnverified = m.cfg.AllowUnverified
	opts.Quarantine = m.cfg.Quarantine
	opts.Resume = m.cfg.Resume

	if explicitRoute != nil {
		cp := *explicitRoute
		opts.Route = &cp
		opts.AutoRoute = false
	}
	if m.resolveRes != nil && m.resolveRes.Checksum != nil && m.resolveRes.Checksum.IsTrusted() {
		cs := *m.resolveRes.Checksum
		opts.ExpectedChecksum = &cs
	}

	eng := m.eng
	ctx := m.ctx
	ch := make(chan tea.Msg, 128)

	go func() {
		defer close(ch)
		if eng == nil {
			ch <- DownloadDoneMsg{Err: errors.New("engine is not initialized")}
			return
		}
		opts.ProgressFn = func(p types.DownloadProgress) {
			if len(p.Chunks) > 0 {
				cp := make([]types.ChunkState, len(p.Chunks))
				copy(cp, p.Chunks)
				p.Chunks = cp
			}
			select {
			case ch <- DownloadProgressMsg{Progress: p}:
			default:
				// Never block download workers if UI consumer lags on burst updates;
				// final states and subsequent ticks still flow through.
			}
		}
		res, err := eng.Download(ctx, opts)
		ch <- DownloadDoneMsg{Result: res, Err: err}
	}()

	return waitForStreamEvent(ch)
}

func waitForStreamEvent(ch <-chan tea.Msg) tea.Cmd {
	return func() tea.Msg {
		msg, ok := <-ch
		return downloadStreamEventMsg{
			ch:   ch,
			next: msg,
			open: ok,
		}
	}
}

func (m *Model) copyTextCmd(label, content string) tea.Cmd {
	fn := m.copyFn
	return func() tea.Msg {
		if fn == nil {
			return clipboardResultMsg{label: label, err: errors.New("当前环境未注入剪贴板支持")}
		}
		err := fn(content)
		return clipboardResultMsg{label: label, err: err}
	}
}

func buildFallbackAria2Cmd(c types.LinkCandidate, fileName string) string {
	parts := []string{"aria2c", "-x16", "-s16", "-k1M"}
	if strings.TrimSpace(c.ViaProxy) != "" {
		parts = append(parts, fmt.Sprintf("--all-proxy=%q", types.RedactURL(c.ViaProxy)))
	}
	if strings.TrimSpace(fileName) != "" {
		parts = append(parts, fmt.Sprintf("-o %q", fileName))
	}
	parts = append(parts, fmt.Sprintf("%q", c.URL))
	return strings.Join(parts, " ")
}

// View renders the complete adaptive TUI layout.
func (m *Model) View() string {
	var b strings.Builder

	// Top header + tab navigation bar.
	b.WriteString(m.renderNavBar())
	b.WriteString("\n\n")

	// Main active panel body.
	var panelContent string
	switch m.activeTab {
	case TabResolve:
		panelContent = m.renderResolvePanel()
	case TabBench:
		panelContent = m.renderBenchPanel()
	case TabDownload:
		panelContent = m.renderDownloadPanel()
	case TabConfig:
		panelContent = m.renderConfigPanel()
	}

	boxWidth := m.width - 4
	if boxWidth < 72 {
		boxWidth = 72
	}
	if contentWidth := lipgloss.Width(panelContent) + 4; contentWidth > boxWidth {
		boxWidth = contentWidth
	}
	b.WriteString(m.styles.panelBox.Width(boxWidth).Render(panelContent))
	b.WriteString("\n")

	// Status notification line + concise keymap footer.
	b.WriteString(m.renderFooter())
	return b.String()
}

func (m *Model) renderNavBar() string {
	title := m.styles.appTitle.Render("CORY-FAST-DL v" + version.Version)
	tabs := make([]string, 0, len(tabTitles))
	for i, label := range tabTitles {
		if Tab(i) == m.activeTab {
			tabs = append(tabs, m.styles.tabActive.Render(label))
		} else {
			tabs = append(tabs, m.styles.tabInactive.Render(label))
		}
	}
	return title + strings.Join(tabs, " ")
}

func (m *Model) renderResolvePanel() string {
	var b strings.Builder

	modeHint := m.styles.muted.Render("[导航态: / 编辑URL · Enter 解析 · c 复制直链 · a 复制Aria2 · b 测速 · d 下载]")
	if m.editingInput {
		modeHint = m.styles.accent.Render("[输入态: Enter 解析 · Esc 退出输入 · Tab 切换面板]")
	}
	b.WriteString(m.styles.sectionHeader.Render("直链矩阵与信任锚点解析") + "  " + modeHint + "\n")
	b.WriteString(m.urlInput.View() + "\n")

	if m.resolving {
		b.WriteString("\n" + m.spinner.View() + " " + m.styles.accent.Render("正在向官方源解析直链矩阵与校验摘要...") + "\n")
		return b.String()
	}

	if m.resolveErr != nil {
		b.WriteString("\n")
		if errors.Is(m.resolveErr, types.ErrHumanVerificationRequired) {
			b.WriteString(m.styles.warnBanner.Render(
				"COMPLIANCE NOTICE · HUMAN VERIFICATION REQUIRED\n"+
					m.resolveErr.Error()+"\n"+
					"零绕过合规策略：请通过本地浏览器完成验证下载后使用 cory-dl verify 核验哈希。",
			) + "\n")
		} else {
			b.WriteString(m.styles.alertBanner.Render("RESOLVE ERROR\n"+m.resolveErr.Error()) + "\n")
		}
		return b.String()
	}

	res := m.resolveRes
	if res == nil {
		b.WriteString("\n" + m.styles.muted.Render("支持 GitHub Release/Raw、HuggingFace (LFS SHA-256)、F-Droid、APKPure 合规回退与通用 HTTPS 直链。") + "\n")
		return b.String()
	}

	// Zero-bypass bot-challenge compliance fallback banner (Amber).
	if res.Challenge != nil {
		var cb strings.Builder
		cb.WriteString(fmt.Sprintf("COMPLIANCE FALLBACK · [%s] %s", res.Challenge.Site, res.Challenge.ChallengeType))
		if res.Challenge.StatusCode > 0 {
			cb.WriteString(fmt.Sprintf(" (HTTP %d)", res.Challenge.StatusCode))
		}
		cb.WriteString("\n" + res.Challenge.Message)
		if res.Challenge.FallbackURL != "" {
			cb.WriteString(fmt.Sprintf("\n已自动切换合规开放源 -> %s (%s)", res.Challenge.FallbackSource, res.Challenge.FallbackURL))
		}
		b.WriteString("\n" + m.styles.warnBanner.Render(cb.String()) + "\n")
	}

	for _, w := range res.Warnings {
		b.WriteString(m.styles.warnText.Render("WARN: "+w) + "\n")
	}

	// Resource metadata summary.
	b.WriteString("\n")
	rangeBadge := m.styles.warnText.Render("NO (单流传输)")
	if res.AcceptRanges {
		rangeBadge = m.styles.passText.Render("YES (支持多线程 Range 分片)")
	}
	sizeStr := "Unknown"
	if res.FileSize > 0 {
		sizeStr = fmt.Sprintf("%s (%d B)", formatBytes(res.FileSize), res.FileSize)
	}
	b.WriteString(fmt.Sprintf("%s %s    %s %s    %s %s    %s %s\n",
		m.styles.label.Render("文件:"), m.styles.value.Render(res.FileName),
		m.styles.label.Render("来源:"), m.styles.value.Render(string(res.Source)),
		m.styles.label.Render("大小:"), m.styles.value.Render(sizeStr),
		m.styles.label.Render("Range:"), rangeBadge,
	))

	// Official checksum anchor.
	if res.Checksum != nil && res.Checksum.IsTrusted() {
		provenance := "Official Origin"
		if res.Checksum.FromFlag {
			provenance = "User Flag"
		}
		b.WriteString(fmt.Sprintf("%s %s\n",
			m.styles.label.Render("官方校验摘要:"),
			m.styles.passText.Render(fmt.Sprintf("TRUSTED · %s:%s (%s)",
				strings.ToUpper(string(res.Checksum.Algo)), res.Checksum.NormalizedHex(), provenance)),
		))
	} else {
		b.WriteString(fmt.Sprintf("%s %s\n",
			m.styles.label.Render("官方校验摘要:"),
			m.styles.warnText.Render("UNVERIFIED · 未提取到官方校验摘要 (默认安全策略将拦截无校验落盘)"),
		))
	}

	// Candidate links matrix.
	b.WriteString("\n" + m.styles.sectionHeader.Render("候选直链列表 (上下键选择 · c 复制直链 · a 复制Aria2 · d 启动下载)") + "\n")
	if len(res.Candidates) == 0 {
		b.WriteString(m.styles.muted.Render("  (无候选直链)") + "\n")
		return b.String()
	}

	for i, c := range res.Candidates {
		cursor := "  "
		if i == m.selectedCand {
			cursor = "▸ "
		}
		kindTag := fmt.Sprintf("[%-6s]", strings.ToUpper(c.Kind))
		noteParts := make([]string, 0, 2)
		if strings.TrimSpace(c.ViaProxy) != "" {
			noteParts = append(noteParts, "via "+types.RedactURL(c.ViaProxy))
		}
		if c.NeedsUpstreamHash {
			noteParts = append(noteParts, "锁定官方哈希校验")
		}
		note := ""
		if len(noteParts) > 0 {
			note = " (" + strings.Join(noteParts, " · ") + ")"
		}
		line := fmt.Sprintf("%s%s %-28s %s%s",
			cursor,
			kindTag,
			padRight(c.Name, 28),
			types.RedactURL(c.URL),
			note,
		)
		if i == m.selectedCand {
			b.WriteString(m.styles.selectedRow.Render(line) + "\n")
		} else {
			b.WriteString(m.styles.normalRow.Render(line) + "\n")
		}
	}

	if cand, ok := m.currentCandidate(); ok {
		aria2 := cand.Aria2Cmd
		if strings.TrimSpace(aria2) == "" {
			aria2 = buildFallbackAria2Cmd(cand, res.FileName)
		}
		b.WriteString("\n" + m.styles.label.Render("Aria2 预览: ") + m.styles.muted.Render(aria2) + "\n")
	}

	return b.String()
}

func (m *Model) renderBenchPanel() string {
	var b strings.Builder

	target := m.targetOriginOrInputURL()
	if target == "" {
		target = "(未设置，请先在 [1] 面板输入 URL)"
	}

	b.WriteString(m.styles.sectionHeader.Render("多线并发测速雷达 (Direct / Proxy / Cloudflare WARP / Mirrors)") + "\n")
	b.WriteString(fmt.Sprintf("%s %s\n", m.styles.label.Render("测速目标:"), m.styles.value.Render(types.RedactURL(target))))

	if m.benching {
		b.WriteString("\n" + m.spinner.View() + " " + m.styles.accent.Render("正在并发探测各线路延迟、抖动与 Range 吞吐量...") + "\n")
		return b.String()
	}

	if m.benchErr != nil {
		b.WriteString("\n" + m.styles.alertBanner.Render("BENCH ERROR\n"+m.benchErr.Error()) + "\n")
		return b.String()
	}

	if m.benchReport == nil {
		b.WriteString("\n" + m.styles.muted.Render("按 Enter 或 b 一键并发实测所有可用通道；测速完成后按 d 直接使用最快合规线路下载。") + "\n")
		return b.String()
	}

	b.WriteString(fmt.Sprintf("%s %s    %s %d 条\n\n",
		m.styles.label.Render("采样块大小:"), m.styles.value.Render(formatBytes(m.benchReport.ProbeBytes)),
		m.styles.label.Render("实测通道:"), len(m.benchReport.Results),
	))

	header := fmt.Sprintf("  %-28s %-8s %-10s %-10s %-12s %-7s %s",
		"ROUTE", "KIND", "LATENCY", "JITTER", "THROUGHPUT", "SCORE", "VERDICT")
	b.WriteString(m.styles.muted.Render(header) + "\n")
	b.WriteString(m.styles.muted.Render(strings.Repeat("─", 92)) + "\n")

	bestID := ""
	if m.benchReport.BestRoute != nil {
		bestID = m.benchReport.BestRoute.ID
	}

	for i, r := range m.benchReport.Results {
		cursor := "  "
		if i == m.selectedBench {
			cursor = "▸ "
		}
		isRec := r.Recommended || (bestID != "" && r.Route.ID == bestID && r.Reachable)

		var latStr, jitStr, spdStr, scoreStr, verdict string
		if r.Reachable {
			latStr = fmt.Sprintf("%.1f ms", r.LatencyMedianMs)
			jitStr = fmt.Sprintf("±%.1f ms", r.JitterMs)
			spdStr = fmt.Sprintf("%.2f MB/s", r.ThroughputMBps)
			scoreStr = fmt.Sprintf("%5.1f", r.Score)
			if isRec {
				verdict = "[RECOMMENDED]"
			} else {
				verdict = "OK"
			}
		} else {
			latStr = "-"
			jitStr = "-"
			spdStr = "-"
			scoreStr = "  0.0"
			errMsg := r.Error
			if errMsg == "" {
				errMsg = "unreachable"
			}
			verdict = "FAIL: " + padRight(errMsg, 22)
		}

		row := fmt.Sprintf("%s%-28s %-8s %-10s %-10s %-12s %-7s %s",
			cursor,
			padRight(types.RedactURL(r.Route.Name), 28),
			padRight(string(r.Route.Kind), 8),
			padRight(latStr, 10),
			padRight(jitStr, 10),
			padRight(spdStr, 12),
			padRight(scoreStr, 7),
			verdict,
		)

		switch {
		case isRec:
			b.WriteString(m.styles.passText.Render(row) + "\n")
		case !r.Reachable:
			b.WriteString(m.styles.alertText.Render(row) + "\n")
		case i == m.selectedBench:
			b.WriteString(m.styles.selectedRow.Render(row) + "\n")
		default:
			b.WriteString(m.styles.normalRow.Render(row) + "\n")
		}
	}

	if m.benchReport.BestRoute != nil {
		b.WriteString("\n" + m.styles.passText.Render(
			fmt.Sprintf("最优合规线路: %s [按 d 立即启动多线程分片下载]", types.RedactURL(m.benchReport.BestRoute.Name)),
		) + "\n")
	}

	return b.String()
}

func (m *Model) renderDownloadPanel() string {
	var b strings.Builder

	target := m.targetOriginOrInputURL()
	if target == "" {
		target = "(未设置，请先在 [1] 面板输入 URL)"
	}

	b.WriteString(m.styles.sectionHeader.Render("并发分片下载与强制防投毒校验盾") + "\n")
	b.WriteString(fmt.Sprintf("%s %s\n", m.styles.label.Render("目标源:"), m.styles.value.Render(types.RedactURL(target))))

	if !m.downloading && m.dlProgress == nil && m.dlResult == nil && m.dlErr == nil {
		b.WriteString("\n" + m.styles.muted.Render("按 Enter 或 d 启动分片下载；文件将暂存于 *.part，完整哈希核对通过后才原子转正。") + "\n")
		return b.String()
	}

	// Render live or terminal progress telemetry.
	prog := m.dlProgress
	if prog != nil {
		var ratio float64
		if prog.TotalBytes > 0 {
			ratio = float64(prog.DownloadedBytes) / float64(prog.TotalBytes)
			if ratio > 1 {
				ratio = 1
			}
		} else if m.dlResult != nil && m.dlErr == nil {
			ratio = 1
		}

		phaseUpper := strings.ToUpper(strings.TrimSpace(prog.Phase))
		if phaseUpper == "" {
			phaseUpper = "READY"
		}
		routeName := types.RedactURL(prog.RouteUsed)
		if routeName == "" {
			routeName = "auto"
		}

		b.WriteString("\n")
		b.WriteString(fmt.Sprintf("%s %-12s  %s %-24s  %s %.2f MB/s  %s %s\n",
			m.styles.label.Render("阶段:"), m.styles.accent.Render(phaseUpper),
			m.styles.label.Render("通道:"), m.styles.value.Render(routeName),
			m.styles.label.Render("速率:"), prog.SpeedMBps,
			m.styles.label.Render("ETA:"), formatETA(prog.ETASeconds),
		))

		totalStr := formatBytes(prog.TotalBytes)
		if prog.TotalBytes <= 0 {
			totalStr = "Unknown"
		}
		b.WriteString(fmt.Sprintf("%s  %5.1f%%  (%s / %s)\n",
			m.overallProg.ViewAs(ratio),
			ratio*100,
			formatBytes(prog.DownloadedBytes),
			totalStr,
		))

		// Multi-threaded chunk block progress matrix.
		if len(prog.Chunks) > 0 {
			b.WriteString("\n" + m.styles.sectionHeader.Render(fmt.Sprintf("多线程分片矩阵 (%d Chunks)", len(prog.Chunks))) + "\n")
			b.WriteString(m.renderChunkMatrix(prog.Chunks))
		}
	}

	if m.downloading {
		b.WriteString("\n" + m.spinner.View() + " " + m.styles.accent.Render("正在并发写入 .part 暂存分片并准备完整性校验...") + "\n")
		return b.String()
	}

	// Security verdict banners upon completion or interception.
	if m.isHashMismatchState() {
		b.WriteString("\n" + m.renderHashMismatchBanner() + "\n")
		return b.String()
	}

	if m.dlErr != nil {
		b.WriteString("\n")
		switch {
		case errors.Is(m.dlErr, types.ErrMissingTrustedChecksum):
			b.WriteString(m.styles.alertBanner.Render(
				"FAIL-CLOSED BLOCKED · MISSING TRUSTED CHECKSUM\n"+
					m.dlErr.Error()+"\n"+
					"安全策略已拒绝落盘：未找到官方哈希锚点，请传入受信任 --sha256 或核实上游官方源。",
			) + "\n")
		case errors.Is(m.dlErr, types.ErrHumanVerificationRequired):
			b.WriteString(m.styles.warnBanner.Render(
				"COMPLIANCE NOTICE · HUMAN VERIFICATION REQUIRED\n"+m.dlErr.Error(),
			) + "\n")
		default:
			b.WriteString(m.styles.alertBanner.Render("DOWNLOAD FAILED\n"+m.dlErr.Error()) + "\n")
		}
		return b.String()
	}

	if m.dlResult != nil {
		b.WriteString("\n" + m.renderVerifiedPassBanner(m.dlResult) + "\n")
	}

	return b.String()
}

func (m *Model) renderChunkMatrix(chunks []types.ChunkState) string {
	const cols = 4
	const barCells = 8
	var b strings.Builder

	for i, ch := range chunks {
		span := ch.End - ch.Start + 1
		var ratio float64
		if ch.Done {
			ratio = 1.0
		} else if span > 0 {
			ratio = float64(ch.Downloaded) / float64(span)
			if ratio > 1 {
				ratio = 1
			}
		}
		bar := renderBlockBar(ratio, barCells)
		cellText := fmt.Sprintf("#%02d [%s] %3.0f%%", ch.Index, bar, ratio*100)
		var styled string
		switch {
		case ch.Done || ratio >= 1.0:
			styled = m.styles.passText.Render(cellText)
		case ch.Downloaded > 0:
			styled = m.styles.accent.Render(cellText)
		default:
			styled = m.styles.muted.Render(cellText)
		}
		b.WriteString(styled)
		if (i+1)%cols == 0 || i == len(chunks)-1 {
			b.WriteString("\n")
		} else {
			b.WriteString("   ")
		}
	}
	return b.String()
}

func (m *Model) isHashMismatchState() bool {
	if errors.Is(m.dlErr, types.ErrHashMismatch) {
		return true
	}
	if m.dlResult != nil && !m.dlResult.Verify.Passed && !m.dlResult.Verify.UnverifiedAllowed && m.dlResult.Verify.ExpectedHex != "" {
		return true
	}
	return false
}

func (m *Model) renderVerifiedPassBanner(res *types.DownloadResult) string {
	v := res.Verify
	if v.UnverifiedAllowed && !v.Passed {
		return m.styles.warnBanner.Render(fmt.Sprintf(
			"UNVERIFIED PAYLOAD SAVED (AllowUnverified=true)\n"+
				"落盘路径: %s\n"+
				"实际计算 SHA-256: %s",
			res.FinalPath, v.ActualSHA256,
		))
	}

	algoDisplay := "SHA-256"
	switch v.Algo {
	case types.HashSHA512:
		algoDisplay = "SHA-512"
	case types.HashMD5:
		algoDisplay = "MD5"
	case types.HashSHA256, "":
		algoDisplay = "SHA-256"
	}

	headline := fmt.Sprintf("[SHIELD] VERIFIED PASS · %s MATCHED", algoDisplay)
	if algoDisplay != "SHA-256" {
		headline += " (VERIFIED PASS · SHA-256 FINGERPRINTED)"
	}

	digest := v.ActualHex
	if digest == "" {
		digest = v.ActualSHA256
	}
	src := v.VerifiedSource
	if src == "" {
		src = "Trusted Official Anchor"
	}

	lines := []string{
		headline,
		fmt.Sprintf("正式落盘路径 : %s", res.FinalPath),
		fmt.Sprintf("校验摘要 (%s): %s", algoDisplay, digest),
	}
	if v.ActualSHA256 != "" && v.ActualSHA256 != digest {
		lines = append(lines, fmt.Sprintf("SHA-256 指纹 : %s", v.ActualSHA256))
	}
	lines = append(lines, fmt.Sprintf("信任锚点来源 : %s  |  平均速率: %.2f MB/s", src, res.AvgSpeedMBps))
	return m.styles.passBanner.Render(strings.Join(lines, "\n"))
}

func (m *Model) renderHashMismatchBanner() string {
	var qPath, fPath, expHex, actHex, algoStr string
	algoStr = "SHA-256"

	if m.dlResult != nil {
		v := m.dlResult.Verify
		qPath = v.QuarantinedPath
		fPath = v.ForensicsPath
		expHex = v.ExpectedHex
		actHex = v.ActualHex
		if actHex == "" {
			actHex = v.ActualSHA256
		}
		if v.Algo != "" {
			algoStr = strings.ToUpper(string(v.Algo))
		}
	}
	if qPath == "" {
		if m.cfg.Quarantine == types.QuarantineDelete {
			qPath = "(suspect .part deleted per QuarantineDelete policy)"
		} else {
			qPath = types.QuarantineDirName + "/ (chmod 0400 isolated)"
		}
	}

	lines := []string{
		"[ALERT] RED ALERT · HASH MISMATCH INTERCEPTED",
		"检测到镜像/链路载荷哈希与官方锚点不一致，已阻止正式文件落盘！",
		fmt.Sprintf("隔离路径 (Quarantine): %s", qPath),
	}
	if expHex != "" || actHex != "" {
		lines = append(lines,
			fmt.Sprintf("期望哈希 (%s)   : %s", algoStr, expHex),
			fmt.Sprintf("实际哈希 (%s)   : %s", algoStr, actHex),
		)
	}
	if fPath != "" {
		lines = append(lines, fmt.Sprintf("取证报告 (Forensics) : %s", fPath))
	}
	if m.dlErr != nil && expHex == "" {
		lines = append(lines, "错误详情: "+m.dlErr.Error())
	}
	return m.styles.alertBanner.Render(strings.Join(lines, "\n"))
}

func (m *Model) renderConfigPanel() string {
	var b strings.Builder

	b.WriteString(m.styles.sectionHeader.Render("传输通道与防投毒安全配置 (按 r 刷新 WARP 探测)") + "\n\n")

	proxyDisplay := m.cfg.RedactedProxyURL()
	if proxyDisplay == "" {
		proxyDisplay = "(未配置 · 支持通过 CORY_PROXY 或 config set-proxy 配置)"
	}

	var warpStatus string
	switch {
	case !m.warpChecked:
		warpStatus = m.styles.muted.Render("探测中...")
	case m.warpOnline:
		warpStatus = m.styles.passText.Render(fmt.Sprintf("ONLINE (socks5://%s)", m.warpAddr))
	default:
		warpStatus = m.styles.muted.Render(fmt.Sprintf("OFFLINE (候选端口: %s)", strings.Join(m.cfg.EffectiveWARPAddrs(), ", ")))
	}

	warpSwitch := m.styles.passText.Render("ENABLED")
	if !m.cfg.UseWARP {
		warpSwitch = m.styles.muted.Render("DISABLED")
	}

	verifyShield := m.styles.passText.Render("ENFORCED (强制校验 · 默认拒绝无哈希落盘)")
	if m.cfg.AllowUnverified {
		verifyShield = m.styles.warnText.Render("ALLOW-UNVERIFIED (宽松模式 · 允许无官方哈希放行)")
	}

	b.WriteString(fmt.Sprintf("  %-22s %s\n", m.styles.label.Render("自定义代理 (脱敏):"), m.styles.value.Render(proxyDisplay)))
	b.WriteString(fmt.Sprintf("  %-22s %s    %s %s\n",
		m.styles.label.Render("WARP 策略开关:"), warpSwitch,
		m.styles.label.Render("DetectWARP 状态:"), warpStatus,
	))
	b.WriteString(fmt.Sprintf("  %-22s %d 线程    %s %s    %s %v\n",
		m.styles.label.Render("并发分片线程:"), m.cfg.Concurrency,
		m.styles.label.Render("分片块大小:"), formatBytes(m.cfg.ChunkSize),
		m.styles.label.Render("自动择优路由:"), m.cfg.AutoRoute,
	))
	b.WriteString(fmt.Sprintf("  %-22s %s\n", m.styles.label.Render("强制哈希校验盾:"), verifyShield))
	b.WriteString(fmt.Sprintf("  %-22s %s (%s)\n",
		m.styles.label.Render("异常载荷隔离策略:"),
		m.styles.value.Render(string(m.cfg.Quarantine)),
		types.QuarantineDirName,
	))

	b.WriteString("\n" + m.styles.sectionHeader.Render("公开透明镜像规则池 (哈希始终锁定官方源)") + "\n")
	for _, rule := range m.cfg.Mirrors {
		badge := m.styles.passText.Render("[ACTIVE]  ")
		if !rule.IsEnabled() {
			badge = m.styles.muted.Render("[TEMPLATE]")
		}
		ep := types.RedactURL(rule.Endpoint)
		if ep == "" {
			ep = "(未填写 endpoint)"
		}
		b.WriteString(fmt.Sprintf("  %s %-40s %-16s -> %s (%s)\n",
			badge,
			padRight(rule.Name, 40),
			padRight(rule.MatchHost, 16),
			ep,
			rule.RewriteMode,
		))
	}

	return b.String()
}

func (m *Model) renderFooter() string {
	var parts []string
	if m.statusNotice != "" {
		if m.statusIsErr {
			parts = append(parts, m.styles.alertText.Render("• "+m.statusNotice))
		} else {
			parts = append(parts, m.styles.passText.Render("• "+m.statusNotice))
		}
	}
	help := "快捷键: [1-4/Tab] 切换面板  [Enter] 执行当前面板动作  [/] 编辑URL  [c] 复制直链  [a] 复制Aria2  [d] 下载  [q/Ctrl+C] 退出"
	parts = append(parts, m.styles.footerBar.Render(help))
	return strings.Join(parts, "\n")
}
