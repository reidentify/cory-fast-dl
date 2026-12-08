# Cory加速下载 (`cory-fast-dl`)

**简体中文** | [English](README_EN.md) | [系统架构规范](docs/ARCHITECTURE.md)

`cory-fast-dl`（命令别名 `cory-dl`）是一款基于 **Go 1.24 单核多壳（Single-Core Multi-Shell）** 架构构建的多源直链解析、多通道对比测速、Range 多线程断点续传与**默认强制防投毒密码学校验**加速下载引擎。

面对跨境开源资产拉取慢、公共镜像存在供应链投毒风险、手机与受限下载器无法直接使用桌面 SOCKS5 / Cloudflare WARP 隧道等痛点，`cory-fast-dl` 用同一套零私有服务依赖的核心代码，同时交付 **CLI 命令行、Bubble Tea 交互式 TUI、零外部 CDN 内嵌 Web GUI / 原生级 PWA 与本机流式加速网关**，覆盖 **Windows、macOS、Linux、Android、iOS/Web PWA** 五端。

---

## 1. 核心特性与架构总览

- **单核多壳 × 五端同源**：直链解析、多通道测速、并发 Range 分片与强制哈希核验全部收敛于 `pkg/types.Engine`，CLI、TUI、Zero-CDN Web GUI/PWA 与 `pkg/mobile` (`gomobile` Android `.aar` / iOS `.xcframework`) 行为与安全边界完全一致。
- **多源直链与官方校验锚点提取**：原生支持 GitHub Release / Raw、HuggingFace 模型与数据集（LFS OID SHA-256）、F-Droid 官方签名仓库、APKPure（严格合规探测）与通用 HTTPS 资源。
- **直连 vs 国内/自定义代理 vs Cloudflare WARP vs 公开镜像同台测速**：自动采样中位延迟、抖动（Jitter）、Range 吞吐速度（MB/s），计算 `0-100` 综合评分并优选最佳传输路线。
- **零外部 CDN 双栖图形界面与本机流式网关 (`/api/gateway`)**：`embed.FS` 编译期完整内嵌 HTML/CSS/JS/SVG/Manifest/ServiceWorker，严格执行 `Content-Security-Policy: default-src 'self'`，支持系统跟随与一键深浅色手帐主题切换；内置 `/api/gateway?url=...&route=warp|proxy|direct` 将本机 SOCKS5 / WARP 隧道透明桥接为标准 HTTP 流式直链，局域网手机或浏览器一键直拉。

```mermaid
flowchart TD
    subgraph Shells["多壳交互层 (Multi-Shell Frontends)"]
        CLI["Headless CLI (resolve / bench / download / verify / config)"]
        TUI["Bubble Tea 交互式 TUI (实时测速排行 + 分片块进度)"]
        GUI["Zero-CDN 内嵌 Web GUI & PWA (embed.FS + SSE + /api/gateway)"]
        MOB["pkg/mobile 桥接层 (gomobile Android .aar / iOS .xcframework)"]
    end

    subgraph Platforms["五端交付矩阵 (5-Platform Delivery)"]
        P_WIN["Windows (amd64 / arm64 .exe + GUI 启动器)"]
        P_MAC["macOS (amd64 / arm64 + CoryFastDL.app)"]
        P_LIN["Linux (amd64 / arm64 静态二进制 + .deb)"]
        P_AND["Android (Termux arm64 原生包 + PWA / WebView)"]
        P_IOS["iOS / iPadOS (Safari 主屏幕独立 PWA + 快捷指令联动)"]
    end

    subgraph Contracts["冻结公共契约层 (pkg/types & pkg/config)"]
        ENG["types.Engine 接口 + URL 凭据脱敏 + 标准退出码 (0/1/2/3/4)"]
        CFG["跨平台 0600 原子配置 + 透明公开镜像规则 + CORY_PROXY 环境变量"]
    end

    subgraph Core["Go 单一防投毒核心引擎 (Single Core Engine)"]
        RESOLVER["多源直链与上游官方校验锚点解析器"]
        COMPLY["零绕过人机校验识别与 F-Droid / GitHub 合规源回退器"]
        BENCHER["多通道并发测速器 (Direct / Proxy / Cloudflare WARP / Public Mirror)"]
        FETCHER["Range 多线程分片下载器 (.part + .part.meta.json 崩溃安全续传)"]
        VERIFIER["强制哈希核验与防投毒取证隔离器 (.cory-quarantine + chmod 0400)"]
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

## 2. 安全防投毒与合规底线

在公开镜像与代理加速场景下，第三方镜像节点本质上属于**不可信传输层**。`cory-fast-dl` 默认采取 **Fail-Closed（默认失败关闭）** 策略，严守四条安全与合规铁律：

1. **上游官方校验锚点强制锁定（Trust Anchor Isolation）**
   - 仅当哈希摘要直接取自**上游官方源**（如 GitHub Releases API `digest` / 官方 `SHA256SUMS`、HuggingFace 官方 LFS 元数据、F-Droid 官方签名索引，即 `TrustedOrigin == true`）或由**用户显式传入**（`--sha256` / `--checksum`，即 `FromFlag == true`）时，才被判定为可信锚点。
   - 任何经公开镜像规则改写的候选链接均强制标记 `NeedsUpstreamHash: true`，**绝不采信镜像节点返回的校验文件**，彻底阻断「镜像同时篡改二进制与哈希文件」的投毒路径。
2. **默认拒绝无校验文件落盘（Mandatory Verification by Default）**
   - 默认 `AllowUnverified: false`。若目标资源无官方哈希锚点且未显式传入 `--sha256` / `--checksum`，引擎拒绝落盘并返回退出码 `4`（`ExitUnverifiedBlocked`），除非用户明确指定 `--allow-unverified`。
3. **哈希失配红灯拦截与 `.cory-quarantine` 取证隔离**
   - 下载全程写入 `<file>.part` 暂存文件；在密码学摘要比对 100% 通过前，目标正式路径绝不创建或覆盖。
   - 一旦检测到哈希失配，CLI / TUI / Web GUI 立即触发**红灯拦截**（退出码 `3`，`ExitHashMismatch`）：默认 `isolate` 策略将可疑载荷移入 `.cory-quarantine/` 目录、强制设为只读不可执行权限 `0400`，并生成同名 `.forensics.json` 取证报告（记录路线、实际下载 URL、期望摘要与实际 SHA-256 指纹）；也可配置 `--quarantine delete` 立即销毁。
4. **APKPure / 反爬挑战零绕过与 F-Droid 合规自动回退**
   - 当探测目标（如 APKPure）返回 Cloudflare Turnstile、CAPTCHA 或 HTTP 403/503 人机挑战时，**严禁任何绕过、破解、无头渲染或伪造凭据行为**，立即终止对该站点的抓取。
   - 若请求为开源 Android 包名，解析器自动回退至免挑战开放合规源（**F-Droid 官方签名仓库 + 清华大学 TUNA F-Droid 镜像** 或 **GitHub 官方 Release**），并在输出与 GUI 琥珀色合规横幅中透明标注回退来源；若无公开合规替代源，则返回退出码 `2`（`ExitHumanChallenge`）提示用户手动通过浏览器访问。
5. **全链路代理密码自动脱敏**
   - 无论通过 `--json`、`config show`、错误日志还是 Web GUI `GET /api/config` 输出，代理 URL 中的密码与敏感查询令牌均自动掩码为 `***`；本地配置文件以 `0600` 权限原子写入，仓库与二进制内**零硬编码任何私有代理或密钥**。

### 标准进程退出码

| 退出码 | 常量 | 含义与自动化处置建议 |
| :---: | :--- | :--- |
| `0` | `ExitOK` | 解析、测速、下载及密码学哈希校验全部通过 |
| `1` | `ExitGeneralErr` | 参数错误、网络不可达或磁盘 I/O 异常 |
| `2` | `ExitHumanChallenge` | 目标站点触发 Turnstile / CAPTCHA 且无免挑战合规回退源（零绕过拒绝） |
| `3` | `ExitHashMismatch` | **红灯告警**：实际文件哈希与可信锚点失配，已移入 `.cory-quarantine/` 取证隔离 |
| `4` | `ExitUnverifiedBlocked` | 缺少可信哈希锚点，已被默认强制校验策略拦截 |

---

## 3. 快速上手命令

### 3.1 `resolve` — 一键提取直链矩阵与剪贴板复制

```bash
# 提取 GitHub Release 最新版本对应平台资产的原始直链、镜像直链、代理直链与官方 SHA-256 锚点
cory-fast-dl resolve reidentify/cory-fast-dl@latest --os linux --arch amd64

# 一键提取并将原始直链 / 公开镜像直链 / 代理直链 / aria2c 命令复制到系统剪贴板
cory-fast-dl resolve reidentify/cory-fast-dl@latest --copy origin
cory-fast-dl resolve https://huggingface.co/BAAI/bge-m3/resolve/main/tokenizer.json --copy mirror
cory-fast-dl resolve org.fdroid.fdroid --copy aria2

# 输出结构化 JSON 供脚本编排（所有代理密码自动 *** 脱敏）
cory-fast-dl resolve org.fdroid.fdroid --json
```

### 3.2 `download` — 多线程 Range 断点续传与强制 SHA-256 校验

```bash
# 自动对比测速优选最快路线 + 16 线程分片续传 + 自动锁定官方哈希校验后原子落盘
cory-fast-dl download reidentify/cory-fast-dl@latest -c 16 -d ./downloads

# 下载通用 HTTPS 文件并显式指定受信任的官方 SHA-256 校验锚点
cory-fast-dl download https://example.org/release-v1.0.0.tar.gz \
  --sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 \
  -o ./release-v1.0.0.tar.gz

# 对已存在的本地文件独立执行密码学完整性核验
cory-fast-dl verify ./release-v1.0.0.tar.gz \
  --sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

### 3.3 `tui` — Bubble Tea 交互式终端仪表盘

```bash
# 启动终端可视化测速排行与分片下载热力矩阵
cory-fast-dl tui --url https://huggingface.co/BAAI/bge-m3/resolve/main/tokenizer.json
```

### 3.4 `gui` — 零外部 CDN 跨端图形界面、PWA 与本机流式网关

```bash
# 默认绑定 127.0.0.1:18990 并优先以无地址栏独立桌面窗口 (--app=...) 启动
cory-fast-dl gui

# 局域网 / 软路由无头模式运行（供手机 Safari / Chrome 安装独立 PWA 并启用令牌鉴权）
cory-fast-dl gui --headless --listen 0.0.0.0:18990 --token "your-local-strong-token"
```

---

## 4. 国内代理 vs Cloudflare WARP 一键对比测速实操

在国内或复杂跨境网络环境下，不同时刻「官方直连」「本地 Clash / Mihomo / v2rayN / Sing-box 代理」「Cloudflare WARP 本地 SOCKS5」与「公开合规镜像（如 `hf-mirror.com` / 清华 TUNA）」的实际延迟和大文件 Range 吞吐往往差异巨大。`cory-fast-dl bench` 开箱支持一键同台量化实测：

### 4.1 一键对比直连 + 多个本地国内代理客户端端口 + Cloudflare WARP

```bash
# 同时评测：官方直连 vs 本地 SOCKS5 代理(7890) vs 本地 HTTP 代理(10809) vs Cloudflare WARP(自动探测 40000/40001)
cory-fast-dl bench https://github.com/reidentify/cory-fast-dl/releases/download/v0.1.0/cory-fast-dl_0.1.0_linux_amd64.tar.gz \
  --proxy socks5://127.0.0.1:7890 \
  --proxy http://127.0.0.1:10809 \
  --warp
```

若本机 Cloudflare WARP 客户端运行在自定义 SOCKS5 端口（例如 `127.0.0.1:40000`），或希望自定义探测分片大小与采样次数：

```bash
cory-fast-dl bench https://huggingface.co/BAAI/bge-m3/resolve/main/tokenizer.json \
  --proxy socks5h://127.0.0.1:7890 \
  --warp --warp-addr 127.0.0.1:40000 \
  --probe-bytes 2MB --samples 5
```

测速完成后，终端（或 GUI 测速面板）会输出各通道的中位延迟、抖动、吞吐量（MB/s）、`0-100` 综合得分排名，并直接给出最优通道的一键下载命令。

### 4.2 环境变量 `CORY_PROXY` / `CORY_WARP_ADDR` 与持久化配置

无需每次手敲代理参数，可通过环境变量或 `config` 子命令持久化（凭据以 `0600` 权限保存在本地 `~/.config/cory-fast-dl/config.json`，回显全程 `***` 脱敏）：

```bash
# 方式 A：通过环境变量临时覆盖当前会话
export CORY_PROXY="socks5://127.0.0.1:7890"
export CORY_WARP_ADDR="127.0.0.1:40000"
cory-fast-dl download reidentify/cory-fast-dl@latest

# 方式 B：写入本机持久化安全配置
cory-fast-dl config set-proxy socks5://127.0.0.1:7890
cory-fast-dl config set-warp 127.0.0.1:40000
cory-fast-dl config show
```

---

## 5. 五端构建与安装说明

### 5.1 从源码一键构建五端发行包与 `SHA256SUMS`

依赖 Go `1.24+`，全程 `CGO_ENABLED=0` 纯静态/零外部 C 库交叉编译：

```bash
# 仅编译当前宿主平台二进制
CGO_ENABLED=0 go build -trimpath -o cory-fast-dl ./cmd/cory-fast-dl

# 一键编译并打包 Windows / macOS (.app) / Linux (.tar.gz + .deb) / Android (arm64) / iOS-Web-PWA 及 dist/SHA256SUMS
./scripts/build-5platforms.sh
```

### 5.2 五端安装与使用方式

| 目标平台 | 发行产物形态 | 安装与启动说明 |
| :--- | :--- | :--- |
| **Windows** (`amd64` / `arm64`) | `cory-fast-dl_<ver>_windows_<arch>.zip` | 解压后可将目录加入 `PATH` 使用 `cory-fast-dl.exe` / `cory-dl.exe`，或直接双击 `Start-CoryFastDL-GUI.cmd` 打开独立桌面窗口 GUI |
| **macOS** (`arm64` Apple Silicon / `amd64` Intel) | `cory-fast-dl_<ver>_darwin_<arch>.tar.gz` | 将 `CoryFastDL.app` 拖入 `/Applications` 双击启动图形界面，并将 `bin/cory-fast-dl` 放入 `/usr/local/bin` 或 `/opt/homebrew/bin` |
| **Linux** (`amd64` / `arm64`) | `.deb` 安装包与静态 `.tar.gz` | Debian / Ubuntu 执行 `sudo dpkg -i cory-fast-dl_<ver>_amd64.deb`（自动注册 `/usr/bin/cory-fast-dl` 与桌面应用菜单图标）；其他发行版直接解压静态二进制即可运行 |
| **Android** (`arm64-v8a`) | `cory-fast-dl_<ver>_android_arm64.tar.gz` + `pkg/mobile` | Termux 中解压执行 `sh ./install-termux.sh` 一键部署原生命令与桌面快捷组件；亦可打开 `http://127.0.0.1:18990` 安装独立窗口 PWA，或执行 `gomobile bind -target=android ./pkg/mobile` 生成 `.aar` SDK，详见 [packaging/android/README.md](packaging/android/README.md) |
| **iOS / iPadOS & Web PWA** | `cory-fast-dl_<ver>_ios_web_pwa.zip` + `pkg/mobile` | Safari 访问本机或局域网带 `--token` 的守护进程地址，点击「分享 -> 添加到主屏幕」获得原生级全屏 PWA，配合 `/api/gateway?route=warp` 与 iOS「快捷指令」一键流式加速拉取；或通过 `gomobile bind -target=ios ./pkg/mobile` 构建 `.xcframework`，详见 [packaging/ios-pwa/README.md](packaging/ios-pwa/README.md) |

---

## 6. 质量验证与测试

```bash
go vet ./...
go test -race -v ./...
```

## 许可证

详见 [LICENSE](LICENSE)。
