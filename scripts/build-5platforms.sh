#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# Cory Fast DL (cory-fast-dl) — 5-Platform Reproducible Release Builder
#
# Targets built with CGO_ENABLED=0 into dist/ + authoritative dist/SHA256SUMS:
#   1. Windows : windows/amd64, windows/arm64 (.exe + double-click GUI .cmd -> .zip)
#   2. macOS   : darwin/amd64, darwin/arm64 (CLI binary + CoryFastDL.app -> .tar.gz)
#   3. Linux   : linux/amd64, linux/arm64 (static binary + .desktop -> .tar.gz + .deb)
#   4. Android : linux/arm64 native Termux/ADB bundle + PWA/WebView manifests (.tar.gz)
#   5. iOS/PWA : Standalone Zero-CDN offline PWA assets + iOS Safari/Shortcuts kit (.tar.gz)
# -----------------------------------------------------------------------------
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${DIST_DIR:-${ROOT_DIR}/dist}"
STAGE_DIR="${DIST_DIR}/.staging"

RAW_VERSION="${VERSION:-$(git -C "${ROOT_DIR}" describe --tags --always --dirty 2>/dev/null || echo "0.1.0")}"
CLEAN_VERSION="${RAW_VERSION#v}"
# Debian package version must start with a digit.
if [[ ! "${CLEAN_VERSION}" =~ ^[0-9] ]]; then
  DEB_VERSION="0.1.0~${CLEAN_VERSION//[^a-zA-Z0-9.+~-]/}"
else
  DEB_VERSION="${CLEAN_VERSION//[^a-zA-Z0-9.+~-]/}"
fi

COMMIT_SHA="${COMMIT:-$(git -C "${ROOT_DIR}" rev-parse --short HEAD 2>/dev/null || echo "dev")}"
BUILD_DATE="${BUILD_DATE:-$(date -u +"%Y-%m-%dT%H:%M:%SZ")}"

# Auto-detect CLI main package under cmd/
if [[ -n "${CMD_PKG:-}" ]]; then
  MAIN_PKG="${CMD_PKG}"
elif [[ -d "${ROOT_DIR}/cmd/cory-fast-dl" ]]; then
  MAIN_PKG="./cmd/cory-fast-dl"
elif [[ -d "${ROOT_DIR}/cmd/cory-dl" ]]; then
  MAIN_PKG="./cmd/cory-dl"
elif compgen -G "${ROOT_DIR}/cmd/*/main.go" >/dev/null; then
  FIRST_MAIN="$(compgen -G "${ROOT_DIR}/cmd/*/main.go" | head -n 1)"
  MAIN_PKG="./cmd/$(basename "$(dirname "${FIRST_MAIN}")")"
else
  echo "[ERROR] No main package found under ${ROOT_DIR}/cmd/. Set CMD_PKG explicitly." >&2
  exit 1
fi

LDFLAGS="-s -w \
  -X github.com/reidentify/cory-fast-dl/internal/version.Version=${CLEAN_VERSION} \
  -X github.com/reidentify/cory-fast-dl/internal/version.Commit=${COMMIT_SHA} \
  -X github.com/reidentify/cory-fast-dl/internal/version.BuildDate=${BUILD_DATE} \
  -X github.com/reidentify/cory-fast-dl/internal/gui.Version=${CLEAN_VERSION}"

echo "==> Cory Fast DL 5-Platform Release Builder"
echo "    Version   : ${CLEAN_VERSION} (commit: ${COMMIT_SHA}, date: ${BUILD_DATE})"
echo "    Entrypoint: ${MAIN_PKG}"
echo "    Output    : ${DIST_DIR}"

rm -rf "${DIST_DIR}"
mkdir -p "${DIST_DIR}" "${STAGE_DIR}"

build_go_binary() {
  local goos="$1"
  local goarch="$2"
  local out_path="$3"
  echo "  -> Compiling ${goos}/${goarch} -> ${out_path#${ROOT_DIR}/}"
  (
    cd "${ROOT_DIR}"
    GOTOOLCHAIN="${GOTOOLCHAIN:-local}" \
      CGO_ENABLED=0 \
      GOOS="${goos}" \
      GOARCH="${goarch}" \
      go build -trimpath -ldflags "${LDFLAGS}" -o "${out_path}" "${MAIN_PKG}"
  )
}

create_zip_archive() {
  local src_dir="$1"
  local out_zip="$2"
  if command -v zip >/dev/null 2>&1; then
    (cd "${src_dir}" && zip -qr "${out_zip}" .)
  else
    python3 - "${src_dir}" "${out_zip}" <<'PY'
import os, sys, zipfile
src_dir, out_zip = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as zf:
    for root, _, files in os.walk(src_dir):
        for f in sorted(files):
            full = os.path.join(root, f)
            rel = os.path.relpath(full, src_dir)
            zf.write(full, rel)
PY
  fi
}

copy_common_docs() {
  local dst="$1"
  [[ -f "${ROOT_DIR}/LICENSE" ]] && cp "${ROOT_DIR}/LICENSE" "${dst}/"
  [[ -f "${ROOT_DIR}/README.md" ]] && cp "${ROOT_DIR}/README.md" "${dst}/"
  [[ -f "${ROOT_DIR}/README_EN.md" ]] && cp "${ROOT_DIR}/README_EN.md" "${dst}/"
}

# -----------------------------------------------------------------------------
# 1. Windows (windows/amd64, windows/arm64)
# -----------------------------------------------------------------------------
echo "[1/5] Packaging Windows (amd64 & arm64)..."
for arch in amd64 arm64; do
  pkg_name="cory-fast-dl_${CLEAN_VERSION}_windows_${arch}"
  wdir="${STAGE_DIR}/${pkg_name}"
  mkdir -p "${wdir}"
  build_go_binary windows "${arch}" "${wdir}/cory-fast-dl.exe"
  cp "${wdir}/cory-fast-dl.exe" "${wdir}/cory-dl.exe"
  cp "${ROOT_DIR}/packaging/windows/Start-CoryFastDL-GUI.cmd" "${wdir}/"
  copy_common_docs "${wdir}"
  create_zip_archive "${wdir}" "${DIST_DIR}/${pkg_name}.zip"
done

# -----------------------------------------------------------------------------
# 2. macOS (darwin/amd64, darwin/arm64 + CoryFastDL.app bundle)
# -----------------------------------------------------------------------------
echo "[2/5] Packaging macOS (amd64 & arm64 + CoryFastDL.app)..."
for arch in amd64 arm64; do
  pkg_name="cory-fast-dl_${CLEAN_VERSION}_darwin_${arch}"
  mdir="${STAGE_DIR}/${pkg_name}"
  app_dir="${mdir}/CoryFastDL.app/Contents"
  mkdir -p "${mdir}/bin" "${app_dir}/MacOS" "${app_dir}/Resources"

  build_go_binary darwin "${arch}" "${mdir}/bin/cory-fast-dl"
  chmod 0755 "${mdir}/bin/cory-fast-dl"
  ln -sf cory-fast-dl "${mdir}/bin/cory-dl"

  cp "${mdir}/bin/cory-fast-dl" "${app_dir}/MacOS/cory-fast-dl"
  chmod 0755 "${app_dir}/MacOS/cory-fast-dl"

  cat > "${app_dir}/MacOS/CoryFastDL-Launcher" <<'EOF'
#!/bin/sh
DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
exec "${DIR}/cory-fast-dl" gui
EOF
  chmod 0755 "${app_dir}/MacOS/CoryFastDL-Launcher"

  sed "s/__VERSION__/${CLEAN_VERSION}/g" "${ROOT_DIR}/packaging/macos/Info.plist" > "${app_dir}/Info.plist"
  cp "${ROOT_DIR}/internal/gui/web/icon.svg" "${app_dir}/Resources/icon.svg"
  copy_common_docs "${mdir}"

  tar -C "${STAGE_DIR}" -czf "${DIST_DIR}/${pkg_name}.tar.gz" "${pkg_name}"
done

# -----------------------------------------------------------------------------
# 3. Linux (linux/amd64, linux/arm64 static tar.gz + Debian .deb)
# -----------------------------------------------------------------------------
echo "[3/5] Packaging Linux (amd64 & arm64 static tar.gz + .deb)..."
for arch in amd64 arm64; do
  pkg_name="cory-fast-dl_${CLEAN_VERSION}_linux_${arch}"
  ldir="${STAGE_DIR}/${pkg_name}"
  mkdir -p "${ldir}"

  build_go_binary linux "${arch}" "${ldir}/cory-fast-dl"
  chmod 0755 "${ldir}/cory-fast-dl"
  ln -sf cory-fast-dl "${ldir}/cory-dl"
  cp "${ROOT_DIR}/packaging/linux/cory-fast-dl.desktop" "${ldir}/"
  cp "${ROOT_DIR}/internal/gui/web/icon.svg" "${ldir}/cory-fast-dl.svg"
  copy_common_docs "${ldir}"

  tar -C "${STAGE_DIR}" -czf "${DIST_DIR}/${pkg_name}.tar.gz" "${pkg_name}"

  # Assemble standard Debian .deb directory layout
  deb_root="${STAGE_DIR}/deb_${arch}"
  mkdir -p \
    "${deb_root}/DEBIAN" \
    "${deb_root}/usr/bin" \
    "${deb_root}/usr/share/applications" \
    "${deb_root}/usr/share/icons/hicolor/scalable/apps" \
    "${deb_root}/usr/share/doc/cory-fast-dl"

  install -m 0755 "${ldir}/cory-fast-dl" "${deb_root}/usr/bin/cory-fast-dl"
  ln -sf cory-fast-dl "${deb_root}/usr/bin/cory-dl"
  install -m 0644 "${ROOT_DIR}/packaging/linux/cory-fast-dl.desktop" "${deb_root}/usr/share/applications/cory-fast-dl.desktop"
  install -m 0644 "${ROOT_DIR}/internal/gui/web/icon.svg" "${deb_root}/usr/share/icons/hicolor/scalable/apps/cory-fast-dl.svg"
  copy_common_docs "${deb_root}/usr/share/doc/cory-fast-dl"

  sed -e "s/__DEB_VERSION__/${DEB_VERSION}/g" \
      -e "s/__DEB_ARCH__/${arch}/g" \
      "${ROOT_DIR}/packaging/linux/deb-control.tmpl" > "${deb_root}/DEBIAN/control"
  chmod 0755 "${deb_root}/DEBIAN"
  chmod 0644 "${deb_root}/DEBIAN/control"

  deb_out="${DIST_DIR}/cory-fast-dl_${DEB_VERSION}_${arch}.deb"
  if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb --root-owner-group --build "${deb_root}" "${deb_out}" >/dev/null
  else
    # Pure POSIX fallback builder for non-Debian build hosts (macOS/Alpine): standard ar + control/data tar.gz
    python3 - "${deb_root}" "${deb_out}" <<'PY'
import io, os, sys, tarfile, time

deb_root, deb_out = sys.argv[1], sys.argv[2]
mtime = int(time.time())

def make_tar_gz(src_base, include_debian=False):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
        for root, dirs, files in os.walk(src_base):
            dirs.sort()
            files.sort()
            rel_dir = os.path.relpath(root, src_base)
            if not include_debian and (rel_dir == "DEBIAN" or rel_dir.startswith("DEBIAN" + os.sep)):
                continue
            for name in dirs + files:
                full = os.path.join(root, name)
                rel = "./" + os.path.relpath(full, src_base).replace(os.sep, "/")
                if not include_debian and rel.startswith("./DEBIAN"):
                    continue
                ti = tf.gettarinfo(full, arcname=rel)
                ti.uid = ti.gid = 0
                ti.uname = ti.gname = "root"
                ti.mtime = mtime
                if ti.isfile():
                    with open(full, "rb") as fh:
                        tf.addfile(ti, fh)
                else:
                    tf.addfile(ti)
    return buf.getvalue()

ctrl_bytes = make_tar_gz(os.path.join(deb_root, "DEBIAN"), include_debian=True)
data_bytes = make_tar_gz(deb_root, include_debian=False)

def ar_member(name, payload):
    hdr = f"{name:<16}{mtime:<12}{0:<6}{0:<6}{'100644':<8}{len(payload):<10}`\n".encode("ascii")
    pad = b"\n" if (len(payload) % 2 == 1) else b""
    return hdr + payload + pad

with open(deb_out, "wb") as out:
    out.write(b"!<arch>\n")
    out.write(ar_member("debian-binary", b"2.0\n"))
    out.write(ar_member("control.tar.gz", ctrl_bytes))
    out.write(ar_member("data.tar.gz", data_bytes))
PY
  fi
done

# -----------------------------------------------------------------------------
# 4. Android (arm64 Termux/ADB native bundle + PWA/WebView & gomobile manifests)
# -----------------------------------------------------------------------------
echo "[4/5] Packaging Android (arm64 Termux/ADB native + WebView/PWA manifests)..."
and_name="cory-fast-dl_${CLEAN_VERSION}_android_arm64"
adir="${STAGE_DIR}/${and_name}"
mkdir -p "${adir}"
cp "${STAGE_DIR}/cory-fast-dl_${CLEAN_VERSION}_linux_arm64/cory-fast-dl" "${adir}/cory-fast-dl"
chmod 0755 "${adir}/cory-fast-dl"
cp "${ROOT_DIR}/packaging/android/install-termux.sh" "${adir}/"
chmod 0755 "${adir}/install-termux.sh"
cp "${ROOT_DIR}/packaging/android/AndroidManifest-WebView.xml" "${adir}/"
cp "${ROOT_DIR}/packaging/android/README.md" "${adir}/ANDROID_GUIDE.md"
copy_common_docs "${adir}"
tar -C "${STAGE_DIR}" -czf "${DIST_DIR}/${and_name}.tar.gz" "${and_name}"

# -----------------------------------------------------------------------------
# 5. iOS & Web/PWA (Zero-CDN offline PWA assets + iOS Safari / Shortcuts kit)
# -----------------------------------------------------------------------------
echo "[5/5] Packaging iOS & Standalone Web/PWA offline bundle..."
pwa_name="cory-fast-dl_${CLEAN_VERSION}_ios_web_pwa"
pdir="${STAGE_DIR}/${pwa_name}"
mkdir -p "${pdir}/web"
cp -R "${ROOT_DIR}/internal/gui/web/." "${pdir}/web/"
cp "${ROOT_DIR}/packaging/ios-pwa/README.md" "${pdir}/IOS_PWA_GUIDE.md"
cp "${ROOT_DIR}/packaging/ios-pwa/CoryFastDL-Shortcut-Spec.json" "${pdir}/"
copy_common_docs "${pdir}"
tar -C "${STAGE_DIR}" -czf "${DIST_DIR}/${pwa_name}.tar.gz" "${pwa_name}"
create_zip_archive "${pdir}" "${DIST_DIR}/${pwa_name}.zip"

# Cleanup temporary staging directory before computing SHA256SUMS
rm -rf "${STAGE_DIR}"

# -----------------------------------------------------------------------------
# Authoritative SHA256SUMS (self-verifiable by cory-fast-dl!)
# -----------------------------------------------------------------------------
echo "==> Generating authoritative dist/SHA256SUMS..."
(
  cd "${DIST_DIR}"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum cory-fast-dl* > SHA256SUMS
  else
    shasum -a 256 cory-fast-dl* > SHA256SUMS
  fi
)

echo "==> Build complete! Generated artifacts & SHA256SUMS:"
cat "${DIST_DIR}/SHA256SUMS"
