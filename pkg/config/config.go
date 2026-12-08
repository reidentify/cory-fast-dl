// Package config manages persistent user settings, transparent public mirror rules,
// and environment variable overrides for cory-fast-dl.
//
// Security invariant: zero hardcoded private proxies, tokens, or API keys.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/reidentify/cory-fast-dl/pkg/types"
)

// Application directory and environment variable names.
const (
	AppDirName    = "cory-fast-dl"
	ConfigFile    = "config.json"
	EnvProxy      = "CORY_PROXY"
	EnvWARPAddr   = "CORY_WARP_ADDR"
	EnvConfigPath = "CORY_CONFIG_PATH"

	DefaultGUIListenAddr = "127.0.0.1:18990"
)

// Re-export MirrorRule and rewrite mode constants for ergonomic access via pkg/config.
type MirrorRule = types.MirrorRule

const (
	RewriteModePrefix      = types.RewriteModePrefix
	RewriteModeReplaceHost = types.RewriteModeReplaceHost
)

// Config holds user-configurable runtime parameters, public mirror rules, and transport preferences.
type Config struct {
	// Transport & proxy settings (zero hardcoded private endpoints).
	ProxyURL           string   `json:"proxy_url,omitempty"`
	UseWARP            bool     `json:"use_warp"`
	WARPAddr           string   `json:"warp_addr,omitempty"`
	WARPCandidateAddrs []string `json:"warp_candidate_addrs"`

	// Segmented download & benchmark parameters.
	Concurrency         int   `json:"concurrency"`
	ChunkSize           int64 `json:"chunk_size"`
	AutoRoute           bool  `json:"auto_route"`
	Resume              bool  `json:"resume"`
	BenchProbeBytes     int64 `json:"bench_probe_bytes"`
	BenchLatencySamples int   `json:"bench_latency_samples"`
	BenchTimeoutSeconds int   `json:"bench_timeout_seconds"`

	// Mandatory integrity verification & anti-poisoning quarantine policy.
	AllowUnverified bool                   `json:"allow_unverified"`
	Quarantine      types.QuarantinePolicy `json:"quarantine"`

	// Output & local Zero-CDN GUI server bindings.
	DownloadDir   string `json:"download_dir,omitempty"`
	GUIListenAddr string `json:"gui_listen_addr,omitempty"`

	// Transparent public & user-configured mirror rewrite rules.
	Mirrors []MirrorRule `json:"mirrors"`
}

// DefaultMirrors returns transparent, public, compliant mirror presets plus an inactive
// user-configurable GitHub mirror template.
func DefaultMirrors() []MirrorRule {
	return []MirrorRule{
		{
			Name:        "HuggingFace Mirror (hf-mirror)",
			MatchHost:   "huggingface.co",
			RewriteMode: RewriteModeReplaceHost,
			Endpoint:    "https://hf-mirror.com",
			Description: "公开透明的 HuggingFace 模型与数据集镜像；LFS SHA-256 校验锚点始终取自官方元数据",
		},
		{
			Name:        "F-Droid Tsinghua TUNA Mirror",
			MatchHost:   "f-droid.org",
			RewriteMode: RewriteModeReplaceHost,
			Endpoint:    "https://mirrors.tuna.tsinghua.edu.cn/fdroid/repo",
			Description: "清华大学开源软件镜像站 F-Droid 仓库镜像；APK 哈希始终与官方签名索引核对",
		},
		{
			Name:        "GitHub Public Mirror Template (User-Configured)",
			MatchHost:   "github.com",
			RewriteMode: RewriteModePrefix,
			Endpoint:    "",
			Disabled:    true,
			Description: "模板说明：请自行填写受信任的公开或自建 GitHub 加速前缀（如 https://your-worker.example.dev）并将 disabled 设为 false；校验哈希始终锁定 github.com 官方源",
		},
	}
}

// DefaultWARPCandidateAddrs returns standard Cloudflare WARP local SOCKS5 proxy endpoints.
func DefaultWARPCandidateAddrs() []string {
	return []string{
		"127.0.0.1:40000",
		"127.0.0.1:40001",
	}
}

// DefaultConfig returns a secure, fail-closed default configuration with zero private secrets.
func DefaultConfig() *Config {
	return &Config{
		UseWARP:             true,
		WARPCandidateAddrs:  DefaultWARPCandidateAddrs(),
		Concurrency:         types.DefaultConcurrency, // 8
		ChunkSize:           types.DefaultChunkSize,   // 4 MiB
		AutoRoute:           true,
		Resume:              true,
		BenchProbeBytes:     types.DefaultProbeBytes,    // 1 MiB
		BenchLatencySamples: types.DefaultLatencySample, // 3
		BenchTimeoutSeconds: int(types.DefaultBenchTimeout / time.Second),
		AllowUnverified:     false, // Mandatory verification enabled by default
		Quarantine:          types.QuarantineIsolate,
		GUIListenAddr:       DefaultGUIListenAddr,
		Mirrors:             DefaultMirrors(),
	}
}

// DefaultConfigPath resolves the cross-platform configuration path using os.UserConfigDir()
// (e.g. ~/.config/cory-fast-dl/config.json on Linux), honoring CORY_CONFIG_PATH if set.
func DefaultConfigPath() (string, error) {
	if custom := strings.TrimSpace(os.Getenv(EnvConfigPath)); custom != "" {
		return custom, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	return filepath.Join(dir, AppDirName, ConfigFile), nil
}

// Load reads configuration from DefaultConfigPath() (falling back to DefaultConfig() when the
// file does not yet exist) and applies CORY_PROXY and CORY_WARP_ADDR environment overrides.
func Load() (*Config, error) {
	path, err := DefaultConfigPath()
	if err != nil {
		cfg := DefaultConfig()
		cfg.ApplyEnvOverrides()
		return cfg, nil
	}
	return LoadFrom(path)
}

// LoadFrom reads configuration from path. If path does not exist, DefaultConfig() is used.
// Environment overrides (CORY_PROXY, CORY_WARP_ADDR) are applied on top of loaded values.
func LoadFrom(path string) (*Config, error) {
	cfg := DefaultConfig()

	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			cfg.Normalize()
			cfg.ApplyEnvOverrides()
			return cfg, nil
		}
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}

	if len(strings.TrimSpace(string(data))) > 0 {
		// Nil pre-populated slices before Unmarshal so encoding/json allocates fresh elements
		// instead of reusing DefaultConfig slice backing elements; Normalize() restores defaults if omitted.
		cfg.WARPCandidateAddrs = nil
		cfg.Mirrors = nil
		if err := json.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", path, err)
		}
	}

	cfg.Normalize()
	cfg.ApplyEnvOverrides()
	return cfg, nil
}

// Save writes cfg atomically to DefaultConfigPath() with restrictive file permissions (0600).
func Save(cfg *Config) error {
	path, err := DefaultConfigPath()
	if err != nil {
		return err
	}
	return SaveTo(path, cfg)
}

// SaveTo writes cfg atomically to path, creating parent directories with mode 0700
// and writing the JSON file with mode 0600 so user proxy credentials remain protected.
func SaveTo(path string, cfg *Config) error {
	if cfg == nil {
		return errors.New("nil config")
	}
	toSave := cfg.Clone()
	toSave.Normalize()

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory %q: %w", dir, err)
	}

	payload, err := json.MarshalIndent(toSave, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	payload = append(payload, '\n')

	tmpFile, err := os.CreateTemp(dir, ".config-*.json.tmp")
	if err != nil {
		return fmt.Errorf("create temp config in %q: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod temp config: %w", err)
	}
	if _, err := tmpFile.Write(payload); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("commit config to %q: %w", path, err)
	}
	cleanup = false
	return nil
}

// Normalize clamps out-of-range numeric fields and fills missing defaults safely.
func (c *Config) Normalize() {
	if c.Concurrency <= 0 {
		c.Concurrency = types.DefaultConcurrency
	}
	if c.ChunkSize <= 0 {
		c.ChunkSize = types.DefaultChunkSize
	}
	if c.BenchProbeBytes <= 0 {
		c.BenchProbeBytes = types.DefaultProbeBytes
	}
	if c.BenchLatencySamples <= 0 {
		c.BenchLatencySamples = types.DefaultLatencySample
	}
	if c.BenchTimeoutSeconds <= 0 {
		c.BenchTimeoutSeconds = int(types.DefaultBenchTimeout / time.Second)
	}
	switch c.Quarantine {
	case types.QuarantineIsolate, types.QuarantineDelete:
	default:
		c.Quarantine = types.QuarantineIsolate
	}
	if strings.TrimSpace(c.GUIListenAddr) == "" {
		c.GUIListenAddr = DefaultGUIListenAddr
	}
	if len(c.WARPCandidateAddrs) == 0 {
		c.WARPCandidateAddrs = DefaultWARPCandidateAddrs()
	} else {
		cleaned := make([]string, 0, len(c.WARPCandidateAddrs))
		seen := make(map[string]struct{}, len(c.WARPCandidateAddrs))
		for _, raw := range c.WARPCandidateAddrs {
			norm := NormalizeWARPAddr(raw)
			if norm == "" {
				continue
			}
			if _, ok := seen[norm]; !ok {
				seen[norm] = struct{}{}
				cleaned = append(cleaned, norm)
			}
		}
		if len(cleaned) == 0 {
			cleaned = DefaultWARPCandidateAddrs()
		}
		c.WARPCandidateAddrs = cleaned
	}
	if c.WARPAddr != "" {
		c.WARPAddr = NormalizeWARPAddr(c.WARPAddr)
	}
	if c.Mirrors == nil {
		c.Mirrors = DefaultMirrors()
	}
}

// ApplyEnvOverrides overlays CORY_PROXY and CORY_WARP_ADDR onto the in-memory Config.
func (c *Config) ApplyEnvOverrides() {
	if proxyEnv := strings.TrimSpace(os.Getenv(EnvProxy)); proxyEnv != "" {
		c.ProxyURL = proxyEnv
	}
	if warpEnv := NormalizeWARPAddr(os.Getenv(EnvWARPAddr)); warpEnv != "" {
		c.WARPAddr = warpEnv
		c.UseWARP = true
		c.WARPCandidateAddrs = prependUnique(c.WARPCandidateAddrs, warpEnv)
	}
}

// EffectiveWARPAddrs returns the ordered list of host:port endpoints to probe for Cloudflare WARP.
func (c *Config) EffectiveWARPAddrs() []string {
	addrs := make([]string, 0, len(c.WARPCandidateAddrs)+1)
	if w := NormalizeWARPAddr(c.WARPAddr); w != "" {
		addrs = append(addrs, w)
	}
	for _, candidate := range c.WARPCandidateAddrs {
		norm := NormalizeWARPAddr(candidate)
		if norm == "" {
			continue
		}
		if !containsString(addrs, norm) {
			addrs = append(addrs, norm)
		}
	}
	return addrs
}

// ActiveMirrors returns only enabled mirror rules with a non-empty Endpoint.
func (c *Config) ActiveMirrors() []MirrorRule {
	out := make([]MirrorRule, 0, len(c.Mirrors))
	for _, m := range c.Mirrors {
		if m.IsEnabled() {
			out = append(out, m)
		}
	}
	return out
}

// BenchTimeout returns the configured benchmark timeout as a time.Duration.
func (c *Config) BenchTimeout() time.Duration {
	if c.BenchTimeoutSeconds <= 0 {
		return types.DefaultBenchTimeout
	}
	return time.Duration(c.BenchTimeoutSeconds) * time.Second
}

// RedactedProxyURL returns ProxyURL with any password or secret masked as "***".
func (c *Config) RedactedProxyURL() string {
	return types.RedactURL(c.ProxyURL)
}

// Clone returns a deep copy of Config.
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	cp := *c
	if c.WARPCandidateAddrs != nil {
		cp.WARPCandidateAddrs = append([]string(nil), c.WARPCandidateAddrs...)
	}
	if c.Mirrors != nil {
		cp.Mirrors = append([]MirrorRule(nil), c.Mirrors...)
	}
	return &cp
}

// Redacted returns a deep copy of Config with proxy credentials scrubbed for UI/API display.
func (c *Config) Redacted() *Config {
	cp := c.Clone()
	if cp == nil {
		return nil
	}
	cp.ProxyURL = cp.RedactedProxyURL()
	for i := range cp.Mirrors {
		cp.Mirrors[i].Endpoint = types.RedactURL(cp.Mirrors[i].Endpoint)
	}
	return cp
}

// NormalizeWARPAddr strips optional socks5:// or socks5h:// prefixes to yield bare "host:port".
func NormalizeWARPAddr(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	for _, prefix := range []string{"socks5h://", "socks5://"} {
		if strings.HasPrefix(lower, prefix) {
			s = s[len(prefix):]
			break
		}
	}
	return strings.TrimRight(strings.TrimSpace(s), "/")
}

// WARPSocksURL formats a WARP host:port address into a standard socks5:// URL.
func WARPSocksURL(addr string) string {
	norm := NormalizeWARPAddr(addr)
	if norm == "" {
		return ""
	}
	return "socks5://" + norm
}

func prependUnique(list []string, first string) []string {
	out := make([]string, 0, len(list)+1)
	out = append(out, first)
	for _, item := range list {
		if item != first {
			out = append(out, item)
		}
	}
	return out
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}
