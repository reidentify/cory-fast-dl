// Package version holds build-time version, commit, and timestamp metadata
// for cory-fast-dl, injectable via -ldflags "-X ...".
package version

import (
	"fmt"
	"runtime"
	"strings"
)

var (
	// Version is the semantic version of cory-fast-dl.
	Version = "0.1.0"
	// Commit is the short Git commit SHA at build time.
	Commit = "dev"
	// BuildDate is the RFC3339 or ISO build timestamp.
	BuildDate = "unknown"
)

// Summary returns a concise, single-line build summary suitable for CLI, TUI, and logs.
func Summary() string {
	v := strings.TrimSpace(Version)
	if v == "" {
		v = "0.0.0-dev"
	}
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	c := strings.TrimSpace(Commit)
	if c == "" {
		c = "dev"
	}
	d := strings.TrimSpace(BuildDate)
	if d == "" {
		d = "unknown"
	}
	return fmt.Sprintf("cory-fast-dl %s (commit: %s, built: %s, %s %s/%s)",
		v, c, d, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
