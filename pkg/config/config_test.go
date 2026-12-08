package config

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/reidentify/cory-fast-dl/pkg/types"
)

func TestDefaultConfigSecurityInvariants(t *testing.T) {
	cfg := DefaultConfig()

	if cfg.ProxyURL != "" || cfg.WARPAddr != "" {
		t.Fatalf("expected zero hardcoded proxy endpoints, got ProxyURL=%q WARPAddr=%q", cfg.ProxyURL, cfg.WARPAddr)
	}
	if cfg.Concurrency != 8 {
		t.Fatalf("Concurrency = %d, want 8", cfg.Concurrency)
	}
	if cfg.ChunkSize != 4*1024*1024 {
		t.Fatalf("ChunkSize = %d, want %d", cfg.ChunkSize, 4*1024*1024)
	}
	if cfg.AllowUnverified {
		t.Fatal("AllowUnverified MUST default to false (fail-closed mandatory verification)")
	}
	if cfg.Quarantine != types.QuarantineIsolate {
		t.Fatalf("Quarantine = %q, want %q", cfg.Quarantine, types.QuarantineIsolate)
	}
	if !cfg.Resume {
		t.Fatal("Resume should default to true")
	}

	wantWARP := []string{"127.0.0.1:40000", "127.0.0.1:40001"}
	if !reflect.DeepEqual(cfg.WARPCandidateAddrs, wantWARP) {
		t.Fatalf("WARPCandidateAddrs = %v, want %v", cfg.WARPCandidateAddrs, wantWARP)
	}

	active := cfg.ActiveMirrors()
	if len(active) != 2 {
		t.Fatalf("expected 2 active compliant public mirrors by default, got %d: %+v", len(active), active)
	}
	if active[0].Endpoint != "https://hf-mirror.com" {
		t.Fatalf("unexpected mirror[0]: %+v", active[0])
	}
	if active[1].Endpoint != "https://mirrors.tuna.tsinghua.edu.cn/fdroid/repo" {
		t.Fatalf("unexpected mirror[1]: %+v", active[1])
	}

	if len(cfg.Mirrors) != 3 || !cfg.Mirrors[2].Disabled || cfg.Mirrors[2].MatchHost != "github.com" {
		t.Fatalf("expected disabled GitHub public mirror template at index 2, got: %+v", cfg.Mirrors)
	}
}

func TestSaveToAndLoadFromRoundTripAndPermissions(t *testing.T) {
	t.Setenv(EnvProxy, "")
	t.Setenv(EnvWARPAddr, "")

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "nested", "cory-fast-dl", "config.json")

	// First-run load on missing path returns safe defaults without error.
	firstRun, err := LoadFrom(cfgPath)
	if err != nil {
		t.Fatalf("LoadFrom non-existent file returned error: %v", err)
	}
	if firstRun.AllowUnverified || firstRun.Concurrency != 8 {
		t.Fatalf("unexpected first-run defaults: %+v", firstRun)
	}

	// Modify and persist.
	custom := DefaultConfig()
	custom.Concurrency = 16
	custom.ProxyURL = "socks5://devuser:MyPass123!@127.0.0.1:1080"
	custom.Mirrors[2].Endpoint = "https://gh-mirror.example.org"
	custom.Mirrors[2].Disabled = false

	if err := SaveTo(cfgPath, custom); err != nil {
		t.Fatalf("SaveTo failed: %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(cfgPath)
		if err != nil {
			t.Fatalf("os.Stat(%q) failed: %v", cfgPath, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("config file permissions = %04o, want 0600", perm)
		}
	}

	loaded, err := LoadFrom(cfgPath)
	if err != nil {
		t.Fatalf("LoadFrom saved file failed: %v", err)
	}
	if loaded.Concurrency != 16 {
		t.Fatalf("loaded Concurrency = %d, want 16", loaded.Concurrency)
	}
	if loaded.ProxyURL != custom.ProxyURL {
		t.Fatalf("loaded ProxyURL = %q, want %q", loaded.ProxyURL, custom.ProxyURL)
	}
	if len(loaded.ActiveMirrors()) != 3 {
		t.Fatalf("expected 3 active mirrors after enabling GitHub template, got %d", len(loaded.ActiveMirrors()))
	}

	// Verify Redacted() masks credentials for UI/API exposure without mutating original Config.
	redacted := loaded.Redacted()
	if strings.Contains(redacted.ProxyURL, "MyPass123!") {
		t.Fatalf("Redacted().ProxyURL leaked password: %q", redacted.ProxyURL)
	}
	if redacted.ProxyURL != "socks5://devuser:***@127.0.0.1:1080" {
		t.Fatalf("Redacted().ProxyURL = %q, want %q", redacted.ProxyURL, "socks5://devuser:***@127.0.0.1:1080")
	}
	if loaded.ProxyURL != custom.ProxyURL {
		t.Fatal("Redacted() mutated original Config in-place")
	}
}

func TestPartialJSONAndNormalization(t *testing.T) {
	t.Setenv(EnvProxy, "")
	t.Setenv(EnvWARPAddr, "")

	cfgPath := filepath.Join(t.TempDir(), "partial.json")
	if err := os.WriteFile(cfgPath, []byte(`{"concurrency": -5, "chunk_size": 0, "quarantine": "invalid"}`), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	cfg, err := LoadFrom(cfgPath)
	if err != nil {
		t.Fatalf("LoadFrom partial JSON error: %v", err)
	}
	if cfg.Concurrency != 8 {
		t.Fatalf("clamped Concurrency = %d, want 8", cfg.Concurrency)
	}
	if cfg.ChunkSize != 4*1024*1024 {
		t.Fatalf("clamped ChunkSize = %d, want 4MB", cfg.ChunkSize)
	}
	if cfg.Quarantine != types.QuarantineIsolate {
		t.Fatalf("normalized Quarantine = %q, want %q", cfg.Quarantine, types.QuarantineIsolate)
	}
	if !cfg.Resume || cfg.AllowUnverified {
		t.Fatalf("boolean defaults corrupted: Resume=%v AllowUnverified=%v", cfg.Resume, cfg.AllowUnverified)
	}
}

func TestEnvironmentOverridesAndUserConfigDir(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpHome, ".config"))
	t.Setenv("HOME", tmpHome)
	t.Setenv(EnvConfigPath, "")
	t.Setenv(EnvProxy, "socks5://envuser:envpass@127.0.0.1:7891")
	t.Setenv(EnvWARPAddr, "socks5://127.0.0.1:40099")

	path, err := DefaultConfigPath()
	if err != nil {
		t.Fatalf("DefaultConfigPath error: %v", err)
	}
	if !strings.HasSuffix(path, filepath.Join("cory-fast-dl", "config.json")) {
		t.Fatalf("unexpected DefaultConfigPath: %q", path)
	}

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.ProxyURL != "socks5://envuser:envpass@127.0.0.1:7891" {
		t.Fatalf("CORY_PROXY override not applied: %q", cfg.ProxyURL)
	}
	if cfg.WARPAddr != "127.0.0.1:40099" {
		t.Fatalf("CORY_WARP_ADDR override not normalized: %q", cfg.WARPAddr)
	}

	eff := cfg.EffectiveWARPAddrs()
	if len(eff) < 3 || eff[0] != "127.0.0.1:40099" {
		t.Fatalf("EffectiveWARPAddrs should prioritize CORY_WARP_ADDR first, got %v", eff)
	}
	if gotURL := WARPSocksURL(eff[0]); gotURL != "socks5://127.0.0.1:40099" {
		t.Fatalf("WARPSocksURL = %q, want socks5://127.0.0.1:40099", gotURL)
	}
}
