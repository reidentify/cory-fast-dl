// Package clipboard provides zero-CGO cross-platform clipboard copying with deterministic
// file override support (CORY_CLIPBOARD_FILE) for headless CI/QA and OSC 52 terminal fallback.
package clipboard

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// EnvClipboardFile overrides system clipboard utilities when set, writing copied text directly
// to the specified file path for deterministic headless CI and QA verification.
const EnvClipboardFile = "CORY_CLIPBOARD_FILE"

const cmdTimeout = 3 * time.Second

// ErrUnavailable indicates no system clipboard utility or OSC 52-capable terminal was available.
var ErrUnavailable = errors.New("clipboard: no system clipboard daemon available and terminal OSC 52 fallback is disabled")

type clipCmd struct {
	bin         string
	args        []string
	requireEnv  string // Optional required non-empty env var (e.g. DISPLAY or WAYLAND_DISPLAY)
}

// Copy writes text to the user's clipboard:
//  1. If CORY_CLIPBOARD_FILE is set, writes text atomically to that file and returns nil.
//  2. Attempts platform-appropriate native clipboard commands (macOS pbcopy, Windows clip.exe /
//     PowerShell Set-Clipboard, Linux wl-copy / xclip / xsel, Android Termux termux-clipboard-set).
//  3. If no native clipboard utility succeeds and an interactive terminal (TERM != "" && TERM != "dumb")
//     is attached, emits an RFC/xterm OSC 52 clipboard sequence to os.Stderr (avoiding stdout JSON pollution).
func Copy(text string) error {
	var osc52Fallback io.Writer
	term := strings.TrimSpace(os.Getenv("TERM"))
	if term != "" && !strings.EqualFold(term, "dumb") {
		osc52Fallback = os.Stderr
	}
	_, err := CopyWithOSC52(text, osc52Fallback)
	return err
}

// CopyWithOSC52 behaves like Copy, writing an OSC 52 sequence to osc52Out when no OS clipboard
// utility is available. It reports whether the OSC 52 fallback path was used.
func CopyWithOSC52(text string, osc52Out io.Writer) (usedOSC52 bool, err error) {
	if clipFile := strings.TrimSpace(os.Getenv(EnvClipboardFile)); clipFile != "" {
		if err := writeClipboardFile(clipFile, text); err != nil {
			return false, err
		}
		return false, nil
	}

	if trySystemClipboard(runtime.GOOS, text) {
		return false, nil
	}

	if osc52Out != nil {
		if err := WriteOSC52(osc52Out, text); err != nil {
			return false, fmt.Errorf("clipboard: write OSC 52 sequence: %w", err)
		}
		return true, nil
	}

	return false, ErrUnavailable
}

// FormatOSC52 encodes text as an xterm OSC 52 clipboard escape sequence, automatically wrapping
// in a tmux DCS passthrough envelope when running inside tmux ($TMUX is set).
func FormatOSC52(text string) string {
	b64 := base64.StdEncoding.EncodeToString([]byte(text))
	seq := "\x1b]52;c;" + b64 + "\x07"
	if os.Getenv("TMUX") != "" {
		return "\x1bPtmux;\x1b" + seq + "\x1b\\"
	}
	return seq
}

// WriteOSC52 writes the OSC 52 clipboard escape sequence for text to w.
func WriteOSC52(w io.Writer, text string) error {
	if w == nil {
		return errors.New("clipboard: nil OSC 52 writer")
	}
	_, err := io.WriteString(w, FormatOSC52(text))
	return err
}

func writeClipboardFile(path string, text string) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("clipboard: create directory for %q: %w", path, err)
		}
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		return fmt.Errorf("clipboard: write %q: %w", path, err)
	}
	return nil
}

func candidateCommandsForOS(goos string) []clipCmd {
	switch goos {
	case "darwin":
		return []clipCmd{
			{bin: "pbcopy"},
		}
	case "windows":
		return []clipCmd{
			{bin: "clip.exe"},
			{bin: "clip"},
			{bin: "powershell.exe", args: []string{"-NoProfile", "-NonInteractive", "-Command", "$input | Set-Clipboard"}},
		}
	case "android":
		return []clipCmd{
			{bin: "termux-clipboard-set"},
		}
	default: // linux, freebsd, etc. (including Termux linux builds and WSL2)
		return []clipCmd{
			{bin: "termux-clipboard-set"},
			{bin: "wl-copy", requireEnv: "WAYLAND_DISPLAY"},
			{bin: "xclip", args: []string{"-selection", "clipboard"}, requireEnv: "DISPLAY"},
			{bin: "xsel", args: []string{"--clipboard", "--input"}, requireEnv: "DISPLAY"},
			{bin: "clip.exe"}, // WSL2 Windows host clipboard bridge
		}
	}
}

func trySystemClipboard(goos string, text string) bool {
	for _, candidate := range candidateCommandsForOS(goos) {
		if candidate.requireEnv != "" && strings.TrimSpace(os.Getenv(candidate.requireEnv)) == "" {
			continue
		}
		binPath, err := exec.LookPath(candidate.bin)
		if err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
		cmd := exec.CommandContext(ctx, binPath, candidate.args...)
		cmd.Stdin = strings.NewReader(text)
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		runErr := cmd.Run()
		cancel()
		if runErr == nil {
			return true
		}
	}
	return false
}
