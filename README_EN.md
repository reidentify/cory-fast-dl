# Cory Fast DL (`cory-fast-dl`)

[简体中文](README.md) | **English** | [Architecture Specification](docs/ARCHITECTURE.md)

`cory-fast-dl` (alias `cory-dl`) is a **Single-Core Multi-Shell** multi-source direct-link resolver, multi-route latency/throughput benchmarker, segmented HTTP Range downloader, and **fail-closed anti-poisoning cryptographic verifier** written in Go 1.24.

Built around a single zero-private-backend Go engine (`pkg/types.Engine`), `cory-fast-dl` delivers an identical capability and security boundary across **Headless CLI, Bubble Tea interactive TUI, Zero-CDN embedded Web GUI / Standalone PWA, Local HTTP Streaming Gateway (`/api/gateway`), and Mobile SDK bindings (`pkg/mobile`)** across **Windows, macOS, Linux, Android, and iOS/Web PWA**.

---

## 1. Architecture Overview (Single-Core Multi-Shell × 5 Platforms)

- **Multi-Source Resolution & Official Checksum Anchoring**: Natively resolves GitHub Releases & Raw files, HuggingFace models/datasets (official LFS OID SHA-256), F-Droid signed repositories, APKPure (strict zero-bypass compliance probing), and generic HTTPS endpoints.
- **Multi-Channel Quantitative Benchmarking**: Probes Direct connections, custom HTTP/HTTPS/SOCKS5/SOCKS5h proxies (including domestic client ports), local Cloudflare WARP SOCKS5 tunnels, and transparent public mirrors concurrently — measuring median latency, jitter, Range throughput (MB/s), and a `0-100` composite score.
- **Zero-CDN Embedded Web GUI, Native-Grade PWA & Local Streaming Gateway**: Compiles all HTML/CSS/JS/SVG/Manifest/ServiceWorker assets into a single binary via `embed.FS` under `Content-Security-Policy: default-src 'self'` with automatic + manual Light/Dark theme switching. Exposes `/api/gateway?url=...&route=warp|proxy|direct` so LAN phones, iOS Safari, and browsers without SOCKS5 support can pull files directly through the host's WARP or proxy tunnel.

```mermaid
flowchart TD
    subgraph Shells["Multi-Shell Frontends"]
        CLI["Headless CLI (resolve / bench / download / verify / config)"]
        TUI["Bubble Tea Interactive TUI (Route Radar + Segment Heatmap)"]
        GUI["Zero-CDN Embedded Web GUI & PWA (embed.FS + SSE + /api/gateway)"]
        MOB["pkg/mobile SDK Bridge (gomobile Android .aar / iOS .xcframework)"]
    end

    subgraph Platforms["5-Platform Delivery Matrix"]
        P_WIN["Windows (amd64 / arm64 .exe + GUI Launcher)"]
        P_MAC["macOS (amd64 / arm64 + CoryFastDL.app Bundle)"]
        P_LIN["Linux (amd64 / arm64 Static Binary + .deb Package)"]
        P_AND["Android (Termux arm64 Native Bundle + PWA / WebView)"]
        P_IOS["iOS / iPadOS (Safari Standalone PWA + Shortcuts Kit)"]
    end

    subgraph Contracts["Frozen Public Contracts (pkg/types & pkg/config)"]
        ENG["types.Engine Interface + URL Credential Redaction + Exit Codes (0..4)"]
        CFG["Atomic 0600 Config + Transparent Public Mirror Rules + CORY_PROXY Env"]
    end

    subgraph Core["Go Single Anti-Poisoning Core Engine"]
        RESOLVER["Multi-Source Direct-Link & Upstream Trust-Anchor Resolver"]
        COMPLY["Zero-Bypass Bot Challenge Detector & F-Droid / GitHub Fallback"]
        BENCHER["Multi-Route Benchmarker (Direct / Proxy / Cloudflare WARP / Public Mirror)"]
        FETCHER["Segmented Range Downloader (.part + .part.meta.json Crash-Safe Resume)"]
        VERIFIER["Fail-Closed Hash Verifier & Quarantine Isolator (.cory-quarantine + 0400)"]
    end

    Platforms --> Shells
    CLI --> ENG
    TUI --> ENG
    GUI --> ENG
    MOB --> ENG
    ENG --> RESOLVER
    ENG --> BENCHER
    ENG --> FETCHER
    ENG --> VERIFIER
    RESOLVER --> COMPLY
    FETCHER --> VERIFIER
```

---

## 2. Security & Compliance Invariants (Anti-Poisoning by Design)

Public mirrors and third-party relays are treated strictly as **untrusted transport channels**. `cory-fast-dl` enforces four non-negotiable security and compliance rules:

1. **Upstream Official Checksum Lock (Trust Anchor Isolation)**
   - A `ChecksumSpec` is accepted only when fetched directly from the **authoritative upstream origin** (`TrustedOrigin == true`, e.g., GitHub Releases API digest / official `SHA256SUMS`, HuggingFace official LFS metadata, F-Droid signed index) or supplied explicitly by the user (`--sha256` / `--checksum`, `FromFlag == true`).
   - All mirror-rewritten candidates carry `NeedsUpstreamHash: true`. Checksum files served by mirrors are **never trusted**, defeating mirror supply-chain poisoning where an attacker alters both payload and checksum file.
2. **Fail-Closed Mandatory Verification by Default**
   - `AllowUnverified` defaults to `false`. If no trusted checksum anchor exists and `--allow-unverified` is not explicitly passed, saving is blocked before finalization with exit code `4` (`ExitUnverifiedBlocked`).
3. **Red-Alert Tamper Interception & `.cory-quarantine` Forensics**
   - All concurrent Range segments write exclusively to `<file>.part` + `<file>.part.meta.json` and atomically rename to `<file>` **only after** full digest verification succeeds.
   - On digest mismatch, `cory-fast-dl` raises a Red Alert (`ExitHashMismatch = 3`). Under the default `isolate` policy, the suspect `.part` payload is moved into `.cory-quarantine/` with `chmod 0400` (all write/execute bits stripped) alongside a `.forensics.json` incident report recording route, actual URL, expected digest, and actual SHA-256 fingerprint.
4. **Zero-Bypass Bot Challenge Compliance & F-Droid Automatic Fallback**
   - When an upstream site (such as APKPure) presents Cloudflare Turnstile, CAPTCHA, or an anti-bot HTTP 403/503 challenge, automated bypass, headless challenge solving, or token spoofing is **strictly prohibited**. Automated scraping stops immediately.
   - For open-source Android packages, the resolver automatically falls back to compliant open repositories (**F-Droid official signed index + Tsinghua TUNA F-Droid mirror** or **Official GitHub Releases**) and surfaces an amber compliance banner; if no open fallback exists, it exits cleanly with code `2` (`ExitHumanChallenge`).
5. **End-to-End Proxy Credential Redaction**
   - Passwords and sensitive query tokens in proxy URLs are automatically scrubbed to `***` across CLI `--json` output, logs, and Web GUI `GET /api/config` responses. Zero private proxies, API keys, or secrets are hardcoded anywhere in the codebase.

### Deterministic Process Exit Codes

| Exit Code | Constant | Meaning |
| :---: | :--- | :--- |
| `0` | `ExitOK` | Resolution, transfer, and cryptographic hash verification succeeded |
| `1` | `ExitGeneralErr` | Invalid arguments, network unreachability, or filesystem I/O error |
| `2` | `ExitHumanChallenge` | Target presented Turnstile / CAPTCHA with no open compliant fallback (zero-bypass refusal) |
| `3` | `ExitHashMismatch` | **Red Alert**: cryptographic digest mismatch; payload isolated in `.cory-quarantine/` |
| `4` | `ExitUnverifiedBlocked` | No trusted checksum anchor available under default mandatory verification policy |

---

## 3. Quick Start

### 3.1 `resolve` — Direct-Link Matrix Extraction & Clipboard Copy

```bash
# Resolve direct origin, mirror, and proxy links + official SHA-256 trust anchor
cory-fast-dl resolve reidentify/cory-fast-dl@latest --os linux --arch amd64

# Copy specific direct link or ready-to-run command straight to system clipboard
cory-fast-dl resolve reidentify/cory-fast-dl@latest --copy origin
cory-fast-dl resolve https://huggingface.co/BAAI/bge-m3/resolve/main/tokenizer.json --copy mirror
cory-fast-dl resolve org.fdroid.fdroid --copy aria2

# Emit machine-readable JSON (proxy credentials automatically redacted)
cory-fast-dl resolve org.fdroid.fdroid --json
```

### 3.2 `download` — Multi-Chunk Resumable Download & Mandatory SHA-256 Verification

```bash
# Auto-benchmark fastest route + 16 concurrent Range workers + mandatory upstream hash check
cory-fast-dl download reidentify/cory-fast-dl@latest -c 16 -d ./downloads

# Download generic HTTPS payload locked to an explicit SHA-256 digest
cory-fast-dl download https://example.org/release-v1.0.0.tar.gz \
  --sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 \
  -o ./release-v1.0.0.tar.gz

# Verify an existing local file against an authoritative SHA-256 digest
cory-fast-dl verify ./release-v1.0.0.tar.gz \
  --sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

### 3.3 `tui` — Interactive Terminal Dashboard

```bash
cory-fast-dl tui --url https://huggingface.co/BAAI/bge-m3/resolve/main/tokenizer.json
```

### 3.4 `gui` — Zero-CDN Cross-Platform Web GUI, Standalone PWA & Local Streaming Gateway

```bash
# Binds 127.0.0.1:18990 by default and opens a chromeless native desktop app window (--app=...)
cory-fast-dl gui

# Headless daemon mode with Bearer / X-Cory-Token protection for LAN mobile PWA access
cory-fast-dl gui --headless --listen 0.0.0.0:18990 --token "your-local-strong-token"
```

---

## 4. Benchmarking Domestic/Custom Proxies vs. Cloudflare WARP

In cross-border or restricted network environments, throughput across Direct links, local proxy clients (Clash / Mihomo / v2rayN / Sing-box), Cloudflare WARP local SOCKS5 tunnels, and public mirrors (`hf-mirror.com`, Tsinghua TUNA) fluctuates significantly. `cory-fast-dl bench` compares them head-to-head in a single command:

### 4.1 One-Command Head-to-Head Route Benchmark

```bash
# Compare Official Direct vs. Local SOCKS5 Proxy (7890) vs. Local HTTP Proxy (10809) vs. Cloudflare WARP
cory-fast-dl bench https://github.com/reidentify/cory-fast-dl/releases/download/v0.1.0/cory-fast-dl_0.1.0_linux_amd64.tar.gz \
  --proxy socks5://127.0.0.1:7890 \
  --proxy http://127.0.0.1:10809 \
  --warp
```

Customize the Cloudflare WARP endpoint, Range probe window, and latency sample count:

```bash
cory-fast-dl bench https://huggingface.co/BAAI/bge-m3/resolve/main/tokenizer.json \
  --proxy socks5h://127.0.0.1:7890 \
  --warp --warp-addr 127.0.0.1:40000 \
  --probe-bytes 2MB --samples 5
```

### 4.2 Environment Variables (`CORY_PROXY` / `CORY_WARP_ADDR`) & Persistent Config

```bash
# Option A: Per-session environment overrides
export CORY_PROXY="socks5://127.0.0.1:7890"
export CORY_WARP_ADDR="127.0.0.1:40000"
cory-fast-dl download reidentify/cory-fast-dl@latest

# Option B: Atomic 0600 local configuration file (~/.config/cory-fast-dl/config.json)
cory-fast-dl config set-proxy socks5://127.0.0.1:7890
cory-fast-dl config set-warp 127.0.0.1:40000
cory-fast-dl config show
```

---

## 5. Building & Installing Across All 5 Platforms

### 5.1 Reproducible 5-Platform Build (`CGO_ENABLED=0`)

Requires Go `1.24+`:

```bash
# Build native binary for current host
CGO_ENABLED=0 go build -trimpath -o cory-fast-dl ./cmd/cory-fast-dl

# Build and package all 5 platform bundles + authoritative dist/SHA256SUMS
./scripts/build-5platforms.sh
```

### 5.2 Platform Installation Summary

| Platform | Release Artifact | Installation & Launch |
| :--- | :--- | :--- |
| **Windows** (`amd64` / `arm64`) | `cory-fast-dl_<ver>_windows_<arch>.zip` | Extract and add to `PATH` (`cory-fast-dl.exe` / `cory-dl.exe`), or double-click `Start-CoryFastDL-GUI.cmd` to launch the standalone desktop app window |
| **macOS** (`arm64` / `amd64`) | `cory-fast-dl_<ver>_darwin_<arch>.tar.gz` | Drag `CoryFastDL.app` to `/Applications` for desktop GUI launch, and install `bin/cory-fast-dl` into `/usr/local/bin` or `/opt/homebrew/bin` |
| **Linux** (`amd64` / `arm64`) | `.deb` package & static `.tar.gz` | On Debian/Ubuntu run `sudo dpkg -i cory-fast-dl_<ver>_amd64.deb` (installs binary + FreeDesktop `.desktop` launcher); on any distro extract the static binary |
| **Android** (`arm64-v8a`) | `cory-fast-dl_<ver>_android_arm64.tar.gz` + `pkg/mobile` | In Termux run `sh ./install-termux.sh`, install the Chrome Standalone PWA at `http://127.0.0.1:18990`, or build a native `.aar` via `gomobile bind -target=android ./pkg/mobile` — see [packaging/android/README.md](packaging/android/README.md) |
| **iOS / iPadOS & Web PWA** | `cory-fast-dl_<ver>_ios_web_pwa.zip` + `pkg/mobile` | Pair iOS Safari with a `--token`-protected LAN/Tailscale host (`Share -> Add to Home Screen`) and pull files over WARP/proxy via `/api/gateway` or iOS Shortcuts, or build `CoryFastDL.xcframework` via `gomobile bind -target=ios ./pkg/mobile` — see [packaging/ios-pwa/README.md](packaging/ios-pwa/README.md) |

---

## 6. Verification & Testing

```bash
go vet ./...
go test -race -v ./...
```

## License

See [LICENSE](LICENSE).
