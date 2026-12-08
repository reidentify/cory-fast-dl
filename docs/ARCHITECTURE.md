# Cory加速下载 (`cory-fast-dl`) — 系统架构与安全设计规范

> **架构范式**：Single-Core Multi-Shell（单核多壳）  
> **语言与基线**：Go 1.24 · 原生并发 · 零外部私有服务依赖 · 默认强制防投毒哈希校验

---

## 1. 顶层「单核多壳（Single-Core Multi-Shell）」架构

`cory-fast-dl` 将所有网络拨号、直链解析、多通道测速、并发 Range 分片调度与强制哈希校验收敛于唯一的 Go 核心引擎（实现 `pkg/types.Engine` 接口），向上为三种交互壳层与五端交付形态提供完全一致的能力与安全边界。

```mermaid
flowchart TD
    subgraph Shells["多壳交互层 (Multi-Shell Frontends)"]
        CLI["Headless CLI (resolve / bench / get / verify)"]
        TUI["Bubble Tea 交互式终端 UI (测速雷达 + 分片热力图)"]
        GUI["Zero-CDN 内嵌 Web GUI & PWA (embed.FS + Loopback HTTP/SSE)"]
    end

    subgraph Platforms["五端交付矩阵 (5-Platform Delivery Matrix)"]
        P1["Linux (amd64 / arm64 Static Binary & .deb)"]
        P2["macOS (amd64 / arm64 Binary & .dmg / .bundle)"]
        P3["Windows (amd64 / arm64 .exe)"]
        P4["Android (Termux Native Binary + APK / PWA Shell)"]
        P5["iOS / iPadOS (Standalone PWA + Local/LAN Daemon)"]
    end

    subgraph Contract["冻结公共契约层 (Frozen Public Contracts)"]
        TYPES["pkg/types (types.Engine + 数据模型 + 脱敏序列化 + 标准退出码)"]
        CFG["pkg/config (跨平台 Config + 公开合规 MirrorRule + Env 覆盖)"]
    end

    subgraph Core["Go 单一核心引擎 (Single Core Engine)"]
        RES["多源直链解析器 (GitHub / HuggingFace / F-Droid / APKPure / Generic HTTPS)"]
        COMPLY["零绕过人机校验检测与合规源回退器 (BotChallenge Detector)"]
        BENCH["多通道并发测速器 (Direct / SOCKS5·HTTP Proxy / Cloudflare WARP / Public Mirror)"]
        DL["Range 并发分片下载器 (.part + .part.meta.json 断点续传)"]
        VER["强制哈希校验与防投毒隔离器 (SHA-256 / SHA-512 / MD5 + .cory-quarantine)"]
    end

    Platforms --> Shells
    CLI --> TYPES
    TUI --> TYPES
    GUI --> TYPES
    CLI --> CFG
    TUI --> CFG
    GUI --> CFG

    TYPES --> RES
    TYPES --> BENCH
    TYPES --> DL
    TYPES --> VER
    RES --> COMPLY
    DL --> VER
```

### 1.1 并行研发模块边界与零冲突契约

| 模块分层 | 包路径 | 职责边界 | 上下游依赖约束 |
| :--- | :--- | :--- | :--- |
| **公共契约层** | `pkg/types`, `pkg/config` | 冻结数据结构、`Engine` 接口、URL 密码脱敏、跨平台配置与公开镜像规则 | 仅依赖 Go 标准库，被全项目只读引用 |
| **核心引擎层** | `internal/engine`（或核心子包） | 实现 `types.Engine`：`Resolve`、`Bench`、`Download`、`VerifyFile`、`DetectWARP` | 依赖 `pkg/types`, `pkg/config`, `golang.org/x/net/proxy` |
| **CLI + TUI 壳层** | `cmd/...`, `internal/cli`, `internal/tui` | 命令行子命令、`--json` 输出、标准退出码映射、Bubble Tea 交互式仪表盘 | 仅面向 `types.Engine` 与 `pkg/config` 编程 |
| **GUI + 五端构建层** | `internal/gui`（或 `internal/web`）, 构建脚本 / CI | `embed.FS` 零外部 CDN 前端、PWA Manifest/ServiceWorker、SSE 进度推送、5 端打包 | 仅面向 `types.Engine` 与 `pkg/config` 编程，默认仅绑定 `127.0.0.1` |

---

## 2. 安全防投毒架构（Mandatory Anti-Poisoning & Fail-Closed Integrity）

在公网镜像加速场景中，第三方或自建镜像节点属于**不可信传输通道（Untrusted Transport）**。`cory-fast-dl` 从架构层面杜绝「镜像数据投毒」与「镜像伪造校验文件」两类供应链攻击：

### 2.1 四条不可逾越的安全铁律

1. **信任锚点强制隔离（Trust Anchor Isolation）**：
   - `ChecksumSpec` 仅在 `TrustedOrigin == true`（直接从官方源获取，例如 GitHub Releases API `digest` 字段、官方源 `SHA256SUMS`、F-Droid 官方签名索引、HuggingFace 官方 LFS OID SHA-256）或 `FromFlag == true`（用户通过 CLI/GUI 显式传入受信任哈希）时，才被 `ChecksumSpec.IsTrusted()` 判定为有效。
   - 任何经过 `MirrorRule` 改写的镜像候选链接均标记 `NeedsUpstreamHash: true`；**绝不信任、绝不解析未校验镜像返回的哈希文件作为校验锚点**。
2. **默认拒绝无校验落盘（Fail-Closed by Default）**：
   - 默认配置 `AllowUnverified: false`。若目标资源无法从官方可信源提取哈希且用户未显式提供哈希锚点，引擎在落盘前直接拒绝并抛出 `types.ErrMissingTrustedChecksum`（退出码 `ExitUnverifiedBlocked = 4`）。
3. **`.part` 暂存与校验后原子转正（Staging & Atomic Rename）**：
   - 所有并发分片写入 `<filename>.part`，断点状态写入 `<filename>.part.meta.json`。
   - 在密码学哈希完整比对通过之前，**目标正式路径 `<filename>` 绝不创建或覆盖**，防止下游脚本或用户误执行未完成或被篡改的二进制文件。
4. **红灯拦截与取证隔离（Red-Alert Quarantine & Forensics）**：
   - 一旦 `.part` 文件计算出的实际摘要与可信锚点不一致，立即触发红灯拦截并返回 `types.ErrHashMismatch`（退出码 `ExitHashMismatch = 3`）：
     - **`QuarantineIsolate`（默认 `"isolate"`）**：将可疑 `.part` 移入 `.cory-quarantine/` 目录，强制执行 `chmod 0400`（剥离全部可执行与写入权限），同时生成同名前缀 `.forensics.json`（序列化 `types.QuarantineForensics`，记录时间、路线、实际下载 URL、期望哈希、实际哈希与 SHA-256 指纹），供安全审计溯源。
     - **`QuarantineDelete`（`"delete"`）**：立即从磁盘移除可疑 `.part` 及 `.part.meta.json`。

```mermaid
stateDiagram-v2
    [*] --> Resolving: "ResolveRequest"
    Resolving --> BlockedUnverified: "无官方/显式哈希 且 AllowUnverified=false"
    Resolving --> Benching: "已锁定官方可信 ChecksumSpec (或显式放行)"
    Benching --> Downloading: "选定最优通道 (Direct / Proxy / WARP / Mirror)"
    Downloading --> Verifying: "全部分片写入 *.part 完成"
    Verifying --> Completed: "哈希完全匹配 -> 原子重命名 *.part 为正式文件"
    Verifying --> Quarantined: "哈希失配 (ErrHashMismatch) -> 红灯拦截!"
    Quarantined --> IsolateBox: "Policy=isolate: 移入 .cory-quarantine/ + chmod 0400 + .forensics.json"
    Quarantined --> Deleted: "Policy=delete: 立即销毁 *.part"
    BlockedUnverified --> [*]: "Exit Code 4"
    IsolateBox --> [*]: "Exit Code 3"
    Deleted --> [*]: "Exit Code 3"
    Completed --> [*]: "Exit Code 0"
```

### 2.2 代理凭据全链路脱敏（Credential Redaction by Construction）

- **内存态与输出态分离**：`types.RouteConfig.ProxyURL` 在内存中保留完整拨号串供 `golang.org/x/net/proxy` 建立 SOCKS5/HTTP 隧道，但 `RouteConfig` 实现了 `RedactedProxyURL()` 与自定义 `MarshalJSON()`。
- 无论 `RouteConfig`、`BenchResult`、`BenchReport`、`DownloadOptions` 还是 `QuarantineForensics` 被序列化到 `--json` 标准输出、日志文件或 Web GUI API，密码与敏感 Query Token（`token`、`secret`、`password`、`api_key` 等）都会被自动替换为 `***`。
- 本地持久化配置文件 `~/.config/cory-fast-dl/config.json` 采用同目录临时文件 + `0600` 权限 + `os.Rename` 原子落盘，且默认零硬编码任何私有代理或密钥。

---

## 3. 零绕过人机校验合规与自动回退机制（Zero-Bypass Bot Challenge Compliance）

针对 APKPure 等启用了 Cloudflare Turnstile、CAPTCHA 或 HTTP 403/503 反爬挑战的站点，`cory-fast-dl` 严格遵循合规边界：

- **严禁任何绕过行为**：不内置无头浏览器渲染绕过、不伪造挑战 Cookie/Token、不接入打码服务、不尝试计算 Proof-of-Work 挑战。
- **精准识别与透明告警**：当探测响应包含 Cloudflare Turnstile（如 `cf-mitigated: challenge`、`challenges.cloudflare.com/turnstile`）、CAPTCHA 标记或挑战型 403/503 时，立即停止对该站点的自动化抓取，构造 `types.BotChallengeWarning`（记录 `Site`、`ChallengeType`、`Message`）。
- **合规开放源自动回退**：
  1. 若请求包含 Android 包名（如 `org.fdroid.fdroid` / 开源应用包名），解析器自动查询合规开放源（**F-Droid 官方签名仓库 + 清华 TUNA F-Droid 镜像**，或对应的 **GitHub 官方 Release**），在 `ResolveResult.Challenge` 中标注 `FallbackSource` 与 `FallbackURL`，并返回合规源直链矩阵与官方哈希锚点。
  2. 若该闭源包不存在公开免挑战的合规开放源，则直接返回哨兵错误 `types.ErrHumanVerificationRequired`（退出码 `ExitHumanChallenge = 2`），提示用户通过本地浏览器正常访问下载，再使用 `cory-dl verify` 校验完整性。

```mermaid
sequenceDiagram
    participant User as "用户 (CLI / TUI / GUI)"
    participant Engine as "Core Engine (Resolver)"
    participant APKPure as "APKPure (受 Cloudflare 保护)"
    participant FDroid as "F-Droid 官方索引 & TUNA 镜像"

    User->>Engine: "Resolve(apkpure URL / Android 包名)"
    Engine->>APKPure: "标准合规 HTTP 请求"
    APKPure-->>Engine: "HTTP 403 / Turnstile Challenge"
    Note over Engine: "零绕过合规策略：立即终止抓取 APKPure"
    Engine->>FDroid: "查询同名包合规开源仓库 & 官方签名 SHA-256"
    alt "存在 F-Droid / GitHub 官方合规源"
        FDroid-->>Engine: "返回 APK 官方直链 + SHA-256 + TUNA 镜像候选"
        Engine-->>User: "ResolveResult (含 BotChallengeWarning + 合规源直链矩阵)"
    else "无可用免挑战公开合规源"
        Engine-->>User: "ErrHumanVerificationRequired (Exit Code 2 + 合规手动指引)"
    end
```

---

## 4. 核心接口与标准退出码速查

### 4.1 `types.Engine` 统一门面契约

```go
type Engine interface {
    Resolve(ctx context.Context, req ResolveRequest) (*ResolveResult, error)
    Bench(ctx context.Context, opts BenchOptions) (*BenchReport, error)
    Download(ctx context.Context, opts DownloadOptions) (*DownloadResult, error)
    VerifyFile(ctx context.Context, filePath string, expected ChecksumSpec) (*VerifyResult, error)
    DetectWARP(ctx context.Context) (string, bool)
}
```

### 4.2 标准进程退出码矩阵

| 常量名 | 退出码 | 对应哨兵错误 | 触发场景说明 |
| :--- | :---: | :--- | :--- |
| `ExitOK` | `0` | `nil` | 解析、测速、下载及密码学哈希校验全部成功 |
| `ExitGeneralErr` | `1` | 一般错误 | 参数错误、网络不可达、磁盘空间不足等常规运行时错误 |
| `ExitHumanChallenge` | `2` | `ErrHumanVerificationRequired` | 目标站点触发 Turnstile / CAPTCHA 且无免挑战合规回退源（零绕过拒绝） |
| `ExitHashMismatch` | `3` | `ErrHashMismatch` | 下载载荷哈希与可信锚点不一致，已触发红灯拦截与 `.cory-quarantine/` 隔离 |
| `ExitUnverifiedBlocked` | `4` | `ErrMissingTrustedChecksum` | 无法获取官方或用户显式可信哈希，且未开启 `AllowUnverified` |
