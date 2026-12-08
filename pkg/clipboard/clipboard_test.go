package clipboard_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/reidentify/cory-fast-dl/pkg/clipboard"
)

func TestCopy_ClipboardFileOverride(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "nested", "clip.txt")
	t.Setenv(clipboard.EnvClipboardFile, tmpFile)

	want := `aria2c -x 8 -s 8 --all-proxy="socks5://user:***@127.0.0.1:1080" -o "app.apk" "https://example.com/app.apk"`
	if err := clipboard.Copy(want); err != nil {
		t.Fatalf("Copy with CORY_CLIPBOARD_FILE failed: %v", err)
	}

	got, err := os.ReadFile(tmpFile)
	if err != nil {
		t.Fatalf("read CORY_CLIPBOARD_FILE: %v", err)
	}
	if string(got) != want {
		t.Fatalf("got clipboard content %q, want %q", string(got), want)
	}
}

func TestCopyWithOSC52_FallbackAndTmuxPassthrough(t *testing.T) {
	// Isolate environment so no native OS clipboard daemon can intercept the call.
	t.Setenv(clipboard.EnvClipboardFile, "")
	t.Setenv("PATH", t.TempDir())
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("TMUX", "")

	text := "curl -fL -o \"cory.tar.gz\" \"https://github.com/cory/app/cory.tar.gz\""
	var buf bytes.Buffer

	usedOSC52, err := clipboard.CopyWithOSC52(text, &buf)
	if err != nil {
		t.Fatalf("CopyWithOSC52 failed: %v", err)
	}
	if !usedOSC52 {
		t.Fatal("expected usedOSC52=true when no system clipboard binary exists")
	}

	wantSeq := "\x1b]52;c;" + base64.StdEncoding.EncodeToString([]byte(text)) + "\x07"
	if buf.String() != wantSeq {
		t.Fatalf("got OSC 52 sequence %q, want %q", buf.String(), wantSeq)
	}

	// Test tmux DCS passthrough envelope when $TMUX is set.
	t.Setenv("TMUX", "/tmp/tmux-1000/default,123,0")
	buf.Reset()
	if _, err := clipboard.CopyWithOSC52(text, &buf); err != nil {
		t.Fatalf("CopyWithOSC52 inside TMUX failed: %v", err)
	}
	wantTmux := "\x1bPtmux;\x1b" + wantSeq + "\x1b\\"
	if buf.String() != wantTmux {
		t.Fatalf("got tmux OSC 52 sequence %q, want %q", buf.String(), wantTmux)
	}

	// When osc52Out is nil and no OS clipboard utility is present, must return ErrUnavailable without panicking.
	if _, err := clipboard.CopyWithOSC52(text, nil); !errors.Is(err, clipboard.ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable when osc52Out=nil, got %v", err)
	}
}
