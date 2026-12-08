// Package gui implements the Zero-CDN embedded Web GUI, native-grade desktop/mobile PWA,
// SSE real-time segmented download telemetry server, and local streaming proxy gateway
// for cory-fast-dl.
//
// Security invariants:
//   - Zero external CDNs: all HTML, CSS, JS, SVG, Manifest, and Service Worker assets are
//     compiled into the binary via embed.FS and protected by a strict Content-Security-Policy.
//   - Loopback-first binding: defaults to 127.0.0.1:18990 with same-origin CSRF checks
//     and optional constant-time Bearer / X-Cory-Token authentication.
//   - Credential redaction: GET /api/config and all route payloads scrub proxy passwords.
package gui

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

//go:embed web/*
var embeddedWebFS embed.FS

// StaticFS returns the embedded web asset filesystem rooted at internal/gui/web.
func StaticFS() (fs.FS, error) {
	return fs.Sub(embeddedWebFS, "web")
}

// ExportPWA writes all embedded Zero-CDN PWA static assets into destDir
// for standalone offline iOS/Android/Web packaging and auditing.
func ExportPWA(destDir string) error {
	sub, err := StaticFS()
	if err != nil {
		return fmt.Errorf("open embedded web fs: %w", err)
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return fmt.Errorf("create pwa export dir %q: %w", destDir, err)
	}
	return fs.WalkDir(sub, ".", func(relPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if relPath == "." {
			return nil
		}
		outPath := filepath.Join(destDir, filepath.FromSlash(relPath))
		if d.IsDir() {
			return os.MkdirAll(outPath, 0o755)
		}
		data, err := fs.ReadFile(sub, relPath)
		if err != nil {
			return fmt.Errorf("read embedded asset %q: %w", relPath, err)
		}
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return err
		}
		return os.WriteFile(outPath, data, 0o644)
	})
}
