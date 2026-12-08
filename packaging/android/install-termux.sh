#!/usr/bin/env sh
# One-command installer for Android Termux (arm64-v8a)
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
TARGET_BIN_DIR="${PREFIX:-/data/data/com.termux/files/usr}/bin"

mkdir -p "${TARGET_BIN_DIR}"
install -m 0755 "${SCRIPT_DIR}/cory-fast-dl" "${TARGET_BIN_DIR}/cory-fast-dl"
ln -sf "${TARGET_BIN_DIR}/cory-fast-dl" "${TARGET_BIN_DIR}/cory-dl"

# Optional Termux:Widget 1-tap launcher on Android home screen
SHORTCUT_DIR="${HOME}/.shortcuts"
mkdir -p "${SHORTCUT_DIR}"
cat > "${SHORTCUT_DIR}/CoryFastDL-GUI.sh" <<'EOF'
#!/usr/bin/env sh
set -eu
cory-fast-dl gui --headless --listen 127.0.0.1:18990 >/dev/null 2>&1 &
GUI_PID=$!
sleep 1
if command -v termux-open-url >/dev/null 2>&1; then
  termux-open-url "http://127.0.0.1:18990"
fi
echo "Cory Fast DL GUI running at http://127.0.0.1:18990 (PID ${GUI_PID}). Press Enter to stop."
read -r _
kill "${GUI_PID}" 2>/dev/null || true
EOF
chmod 0755 "${SHORTCUT_DIR}/CoryFastDL-GUI.sh"

echo "[OK] Installed cory-fast-dl and cory-dl into ${TARGET_BIN_DIR}"
echo "Run 'cory-fast-dl tui' for terminal dashboard or 'cory-fast-dl gui --headless' + Chrome PWA."
