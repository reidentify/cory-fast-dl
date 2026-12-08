package gui

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// OpenAppWindow launches targetURL in a standalone chromeless desktop application window
// (--app=...) when Chromium/Edge/Chrome is installed, gracefully falling back to the OS
// default browser handler.
func OpenAppWindow(targetURL string) error {
	validated, err := validateLaunchURL(targetURL)
	if err != nil {
		return err
	}

	candidates := buildAppWindowCandidates(runtime.GOOS, validated, osFileExists, exec.LookPath)
	if len(candidates) == 0 {
		return errors.New("no compatible desktop browser or URL launcher found")
	}

	var lastErr error
	for _, argv := range candidates {
		if len(argv) == 0 {
			continue
		}
		cmd := exec.Command(argv[0], argv[1:]...)
		if err := cmd.Start(); err != nil {
			lastErr = err
			continue
		}
		// Detach process wait in background so zombie processes do not accumulate.
		go func(c *exec.Cmd) {
			_ = c.Wait()
		}(cmd)
		return nil
	}

	if lastErr != nil {
		return fmt.Errorf("launch desktop app window: %w", lastErr)
	}
	return errors.New("unable to launch desktop app window")
}

func validateLaunchURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("empty launch url")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid launch url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("unsupported launch url scheme or empty host: %q", trimmed)
	}
	return u.String(), nil
}

func osFileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info != nil
}

// buildAppWindowCandidates constructs the ordered OS-specific command chains for opening
// a standalone app-mode window (--app=URL) with fallback to the system browser opener.
func buildAppWindowCandidates(
	goos string,
	targetURL string,
	existsFn func(string) bool,
	lookPathFn func(string) (string, error),
) [][]string {
	appArg := "--app=" + targetURL
	var out [][]string

	switch goos {
	case "windows":
		for _, bin := range []string{"msedge", "chrome"} {
			if resolved, err := lookPathFn(bin); err == nil && resolved != "" {
				out = append(out, []string{resolved, appArg})
			}
		}
		winPaths := []string{
			`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files\Google\Chrome\Application\chrome.exe`,
			`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
		}
		for _, p := range winPaths {
			if existsFn != nil && existsFn(p) {
				out = append(out, []string{p, appArg})
			}
		}
		out = append(out, []string{"rundll32", "url.dll,FileProtocolHandler", targetURL})

	case "darwin":
		macApps := []struct {
			bundlePath string
			appName    string
		}{
			{"/Applications/Google Chrome.app", "Google Chrome"},
			{"/Applications/Microsoft Edge.app", "Microsoft Edge"},
			{"/Applications/Chromium.app", "Chromium"},
			{"/Applications/Brave Browser.app", "Brave Browser"},
		}
		for _, app := range macApps {
			if existsFn != nil && existsFn(app.bundlePath) {
				out = append(out, []string{"open", "-na", app.appName, "--args", appArg})
			}
		}
		out = append(out, []string{"open", targetURL})

	default: // linux, freebsd, etc.
		linuxBrowsers := []string{
			"chromium",
			"chromium-browser",
			"google-chrome",
			"google-chrome-stable",
			"microsoft-edge",
			"microsoft-edge-stable",
			"brave-browser",
		}
		for _, bin := range linuxBrowsers {
			if resolved, err := lookPathFn(bin); err == nil && resolved != "" {
				out = append(out, []string{resolved, appArg})
			}
		}
		if resolved, err := lookPathFn("xdg-open"); err == nil && resolved != "" {
			out = append(out, []string{resolved, targetURL})
		}
	}

	return out
}
