package version

import (
	"runtime"
	"strings"
	"testing"
)

func TestSummaryDefaults(t *testing.T) {
	got := Summary()
	wants := []string{
		"cory-fast-dl",
		"v0.1.0",
		"commit: dev",
		"built: unknown",
		runtime.GOOS + "/" + runtime.GOARCH,
	}
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Fatalf("Summary() = %q, missing %q", got, want)
		}
	}
}

func TestSummaryCustomOverrides(t *testing.T) {
	origV, origC, origD := Version, Commit, BuildDate
	t.Cleanup(func() {
		Version, Commit, BuildDate = origV, origC, origD
	})

	Version = "v1.2.3"
	Commit = "abc1234"
	BuildDate = "2026-12-08T12:00:00Z"

	got := Summary()
	if strings.Contains(got, "vv1.2.3") {
		t.Fatalf("Summary() duplicated leading 'v': %q", got)
	}
	for _, want := range []string{"v1.2.3", "commit: abc1234", "built: 2026-12-08T12:00:00Z"} {
		if !strings.Contains(got, want) {
			t.Fatalf("Summary() = %q, missing %q", got, want)
		}
	}
}
