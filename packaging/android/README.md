# Cory Fast DL — Android 交付与集成指南 (`arm64` Native + PWA + `gomobile` AAR)

`cory-fast-dl` 在 Android 平台支持三种零阉割运行模式，共用同一套 Go 防投毒核心引擎：

## 方式一：Termux / ADB 原生静态二进制（开箱即用）

1. 解压 `cory-fast-dl_<version>_android_arm64.tar.gz` 并执行一键安装脚本：
   ```sh
   tar -xzf cory-fast-dl_*_android_arm64.tar.gz
   sh ./install-termux.sh
   ```
2. 直接使用全功能 CLI 或 Bubble Tea 终端仪表盘：
   ```sh
   cory-fast-dl resolve org.fdroid.fdroid
   cory-fast-dl tui
   ```

## 方式二：Android 原生独立窗口 PWA（零外部 CDN）

1. 在 Termux 启动本地后台网关：
   ```sh
   cory-fast-dl gui --headless --listen 127.0.0.1:18990
   ```
2. 使用 Android Chrome / Edge 访问 `http://127.0.0.1:18990`，点击顶栏 **安装应用**（或浏览器菜单「添加到主屏幕」），即可获得无地址栏独立进程级 Android App 体验，并可通过 `/api/gateway?url=...&route=warp|proxy|direct` 直接流式拉取加速载荷。

## 方式三：`gomobile bind` 原生 `.aar` SDK 嵌入（Kotlin / WebView）

`pkg/mobile` 仅暴露 `gomobile bind` 兼容基础类型签名，可直接生成 Android `.aar`：

```sh
gomobile bind -target=android/arm64 -androidapi 24 -o dist/coryfastdl.aar ./pkg/mobile
```

Kotlin 调用 `StartLocalGateway` 挂载内嵌 WebView 示例：
```kotlin
// val bridge = Mobile.newBridge(engine)
val token = java.util.UUID.randomUUID().toString()
val localUrl = bridge.startLocalGateway("127.0.0.1:0", token)
webView.settings.javaScriptEnabled = true
webView.loadUrl("$localUrl#token=$token")
```
