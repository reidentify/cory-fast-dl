# Cory Fast DL — iOS / iPadOS 独立 PWA 与快捷指令联动指南

由于 iOS / iPadOS 沙盒限制后台常驻守护进程，`cory-fast-dl` 提供两种原生级 iOS 交付形态：

## 1. Safari「添加到主屏幕」独立全屏 App（Standalone PWA）

本发行包 `web/` 目录内含 **零外部 CDN** 的完整离线 PWA 壳层（已内置 `apple-mobile-web-app-capable`、刘海屏 `viewport-fit=cover` 安全区适配与 `sw.js` 离线缓存）。

### 局域网 / Tailscale 守护进程配对步骤
1. 在局域网 Mac / Linux / Windows / 软路由主机启动带令牌保护的加速网关：
   ```sh
   cory-fast-dl gui --headless --listen 0.0.0.0:18990 --token "replace-with-strong-local-token"
   ```
2. 在 iPhone / iPad 打开 **Safari**，访问 `http://<主机局域网或Tailscale_IP>:18990`。
3. 点击 Safari 底部 **分享按钮** -> 选择 **添加到主屏幕 (Add to Home Screen)** -> 点击 **添加**。
4. 从 iOS 主屏幕启动 **CoryDL** 图标，输入一次访问令牌，即可作为无地址栏独立 App 操控多通道测速、远程分片下载与实时查看绿灯/红灯校验结论。

## 2. 利用 `/api/gateway` 让 iPhone 直接走主机 WARP / SOCKS5 隧道下载文件

iPhone 原生 Safari 与「文件」App 无法直接拨号桌面端的本地 `socks5://127.0.0.1:40000` (Cloudflare WARP)。
在 CoryDL PWA 中点击 **提取直链与本机网关**，即可获得三条 HTTP 流式网关直链：

- `/api/gateway?url=<上游直链>&route=warp` — 自动经主机 Cloudflare WARP 隧道流式转发至 iPhone
- `/api/gateway?url=<上游直链>&route=proxy` — 自动经主机配置的 SOCKS5/HTTP 代理流式转发至 iPhone
- `/api/gateway?url=<上游直链>&route=direct` — 主机直连透传

直接点击 **浏览器直接拉取** 或参考同目录 `CoryFastDL-Shortcut-Spec.json` 配置 iOS「快捷指令 (Shortcuts)」，即可在任意 App 分享菜单一键将大文件加速拉取到 iPhone 本地存储。

## 3. `gomobile bind` iOS `.xcframework` 原生集成

若需构建上架企业/TestFlight 自签名原生 iOS 壳应用，可在 macOS (Xcode) 执行：

```sh
gomobile bind -target=ios -o dist/CoryFastDL.xcframework ./pkg/mobile
```

在 Swift 中调用 `Bridge.startLocalGateway("127.0.0.1:0", authToken: token)` 并使用 `WKWebView` 加载返回的本地回环 URL，即可在单 App 进程内运行完整的 Go 核心引擎与防投毒校验器。
