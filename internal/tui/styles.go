// Package tui implements the minimal, adaptive Bubble Tea terminal dashboard
// for cory-fast-dl ("Single-Core Multi-Shell").
package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"
)

// Adaptive color palette for seamless light and dark terminal backgrounds.
var (
	colorAccent = lipgloss.AdaptiveColor{Light: "#1D4ED8", Dark: "#60A5FA"}
	colorText   = lipgloss.AdaptiveColor{Light: "#111827", Dark: "#F3F4F6"}
	colorMuted  = lipgloss.AdaptiveColor{Light: "#6B7280", Dark: "#9CA3AF"}
	colorBorder = lipgloss.AdaptiveColor{Light: "#D1D5DB", Dark: "#374151"}
	colorSubBg  = lipgloss.AdaptiveColor{Light: "#F3F4F6", Dark: "#1F2937"}

	// Semantic status colors:
	// Emerald green for verified pass, crimson red for hash mismatch interception,
	// amber yellow for zero-bypass bot-challenge compliance notices.
	colorPassGreen = lipgloss.AdaptiveColor{Light: "#047857", Dark: "#10B981"}
	colorPassBg    = lipgloss.AdaptiveColor{Light: "#ECFDF5", Dark: "#064E3B"}

	colorAlertRed = lipgloss.AdaptiveColor{Light: "#B91C1C", Dark: "#EF4444"}
	colorAlertBg  = lipgloss.AdaptiveColor{Light: "#FEF2F2", Dark: "#450A0A"}

	colorWarnAmber = lipgloss.AdaptiveColor{Light: "#B45309", Dark: "#F59E0B"}
	colorWarnBg    = lipgloss.AdaptiveColor{Light: "#FFFBEB", Dark: "#451A03"}
)

type uiStyles struct {
	appTitle      lipgloss.Style
	tabActive     lipgloss.Style
	tabInactive   lipgloss.Style
	panelBox      lipgloss.Style
	sectionHeader lipgloss.Style
	label         lipgloss.Style
	value         lipgloss.Style
	muted         lipgloss.Style
	accent        lipgloss.Style
	selectedRow   lipgloss.Style
	normalRow     lipgloss.Style

	passText  lipgloss.Style
	alertText lipgloss.Style
	warnText  lipgloss.Style

	passBanner  lipgloss.Style
	alertBanner lipgloss.Style
	warnBanner  lipgloss.Style

	footerBar lipgloss.Style
}

func defaultStyles() uiStyles {
	return uiStyles{
		appTitle: lipgloss.NewStyle().
			Bold(true).
			Foreground(colorAccent).
			PaddingRight(2),

		tabActive: lipgloss.NewStyle().
			Bold(true).
			Foreground(colorAccent).
			Background(colorSubBg).
			Padding(0, 1),

		tabInactive: lipgloss.NewStyle().
			Foreground(colorMuted).
			Padding(0, 1),

		panelBox: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(colorBorder).
			Padding(0, 1),

		sectionHeader: lipgloss.NewStyle().
			Bold(true).
			Foreground(colorText),

		label: lipgloss.NewStyle().
			Foreground(colorMuted),

		value: lipgloss.NewStyle().
			Foreground(colorText),

		muted: lipgloss.NewStyle().
			Foreground(colorMuted),

		accent: lipgloss.NewStyle().
			Bold(true).
			Foreground(colorAccent),

		selectedRow: lipgloss.NewStyle().
			Bold(true).
			Foreground(colorAccent).
			Background(colorSubBg),

		normalRow: lipgloss.NewStyle().
			Foreground(colorText),

		passText: lipgloss.NewStyle().
			Bold(true).
			Foreground(colorPassGreen),

		alertText: lipgloss.NewStyle().
			Bold(true).
			Foreground(colorAlertRed),

		warnText: lipgloss.NewStyle().
			Bold(true).
			Foreground(colorWarnAmber),

		passBanner: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(colorPassGreen).
			Foreground(colorPassGreen).
			Background(colorPassBg).
			Padding(0, 1),

		alertBanner: lipgloss.NewStyle().
			Border(lipgloss.DoubleBorder()).
			BorderForeground(colorAlertRed).
			Foreground(colorAlertRed).
			Background(colorAlertBg).
			Padding(0, 1),

		warnBanner: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(colorWarnAmber).
			Foreground(colorWarnAmber).
			Background(colorWarnBg).
			Padding(0, 1),

		footerBar: lipgloss.NewStyle().
			Foreground(colorMuted),
	}
}

// padRight pads or truncates s to exact terminal display cell width w.
func padRight(s string, w int) string {
	if w <= 0 {
		return ""
	}
	sw := runewidth.StringWidth(s)
	if sw > w {
		if w <= 3 {
			return runewidth.Truncate(s, w, "")
		}
		return runewidth.Truncate(s, w, "...")
	}
	if sw < w {
		return s + strings.Repeat(" ", w-sw)
	}
	return s
}

// formatBytes renders a byte count in crisp IEC units (KiB, MiB, GiB).
func formatBytes(b int64) string {
	if b < 0 {
		return "Unknown"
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

// formatETA renders seconds into mm:ss or hh:mm:ss.
func formatETA(sec float64) string {
	if sec <= 0 || sec > 86400*7 {
		return "--:--"
	}
	total := int(sec + 0.5)
	h := total / 3600
	m := (total % 3600) / 60
	s := total % 60
	if h > 0 {
		return fmt.Sprintf("%02d:%02d:%02d", h, m, s)
	}
	return fmt.Sprintf("%02d:%02d", m, s)
}

// renderBlockBar builds a compact deterministic block bar of width cells for ratio in [0, 1].
func renderBlockBar(ratio float64, width int) string {
	if width <= 0 {
		return ""
	}
	if ratio < 0 {
		ratio = 0
	}
	if ratio > 1 {
		ratio = 1
	}
	filled := int(ratio*float64(width) + 0.5)
	if filled > width {
		filled = width
	}
	if ratio > 0 && ratio < 1 && filled == width {
		filled = width - 1
	}
	return strings.Repeat("█", filled) + strings.Repeat("░", width-filled)
}
