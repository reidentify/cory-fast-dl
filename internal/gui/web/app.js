(() => {
  "use strict";

  const THEME_STORAGE_KEY = "cory_gui_theme";
  const TOKEN_STORAGE_KEY = "cory_gui_auth_token";

  const state = {
    themeMode: localStorage.getItem(THEME_STORAGE_KEY) || "system",
    authToken: sessionStorage.getItem(TOKEN_STORAGE_KEY) || "",
    jobsById: new Map(),
    mirrorsDraft: [],
    sse: null,
    deferredInstallPrompt: null
  };

  function extractFragmentToken() {
    if (!window.location.hash) {
      return;
    }
    const raw = window.location.hash.slice(1);
    const params = new URLSearchParams(raw);
    const tok = params.get("token");
    if (tok) {
      state.authToken = tok;
      sessionStorage.setItem(TOKEN_STORAGE_KEY, tok);
      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, "", window.location.pathname + window.location.search);
      }
    }
  }

  function showToast(msg) {
    const el = document.getElementById("toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("visible");
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => {
      el.classList.remove("visible");
    }, 2200);
  }

  function applyTheme(mode) {
    state.themeMode = mode;
    const root = document.documentElement;
    const metaTheme = document.getElementById("meta-theme-color");
    const label = document.getElementById("theme-label");

    if (mode === "light") {
      root.setAttribute("data-theme", "light");
      if (label) label.textContent = "浅色手帐";
      if (metaTheme) metaTheme.setAttribute("content", "#f6f5f0");
    } else if (mode === "dark") {
      root.setAttribute("data-theme", "dark");
      if (label) label.textContent = "深色石墨";
      if (metaTheme) metaTheme.setAttribute("content", "#111315");
    } else {
      root.removeAttribute("data-theme");
      if (label) label.textContent = "跟随系统";
      const darkSys = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
      if (metaTheme) metaTheme.setAttribute("content", darkSys ? "#111315" : "#f6f5f0");
    }
  }

  function cycleTheme() {
    const order = ["system", "light", "dark"];
    const next = order[(order.indexOf(state.themeMode) + 1) % order.length];
    localStorage.setItem(THEME_STORAGE_KEY, next);
    applyTheme(next);
  }

  async function apiFetch(path, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    if (options.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    if (state.authToken) {
      headers["X-Cory-Token"] = state.authToken;
    }

    const resp = await fetch(path, Object.assign({}, options, {
      headers,
      credentials: "same-origin"
    }));

    if (resp.status === 401) {
      openAuthModal();
      throw new Error("需要访问令牌 (401 Unauthorized)");
    }

    const text = await resp.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch (_) {
        data = { error: text };
      }
    }

    if (!resp.ok) {
      const err = new Error((data && data.error) || `HTTP ${resp.status}`);
      err.code = data && data.code;
      err.exitCode = data && data.exit_code;
      throw err;
    }
    return data;
  }

  function openAuthModal() {
    const modal = document.getElementById("auth-modal");
    if (modal) modal.classList.add("open");
  }

  function closeAuthModal() {
    const modal = document.getElementById("auth-modal");
    if (modal) modal.classList.remove("open");
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (!Number.isFinite(n) || n <= 0) return "0 B";
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let idx = 0;
    let val = n;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx++;
    }
    return `${val.toFixed(idx === 0 ? 0 : 2)} ${units[idx]}`;
  }

  function formatETA(sec) {
    const s = Number(sec || 0);
    if (!Number.isFinite(s) || s <= 0) return "--";
    if (s < 60) return `${s.toFixed(1)}s`;
    const m = Math.floor(s / 60);
    const rem = Math.round(s % 60);
    return `${m}m${rem}s`;
  }

  function copyText(text, label = "已复制到剪贴板") {
    if (!text) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => showToast(label)).catch(() => fallbackCopy(text, label));
      return;
    }
    fallbackCopy(text, label);
  }

  function fallbackCopy(text, label) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      showToast(label);
    } catch (_) {
      showToast("复制失败，请手动复制");
    }
    document.body.removeChild(ta);
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  async function refreshHealth() {
    const data = await apiFetch("/api/health");
    const warpPill = document.getElementById("warp-pill");
    const warpLabel = document.getElementById("warp-label");
    if (warpPill && warpLabel) {
      warpPill.classList.remove("pill-pass", "pill-warn");
      if (data.warp && data.warp.online) {
        warpPill.classList.add("pill-pass");
        warpLabel.textContent = `WARP ${data.warp.addr}`;
      } else {
        warpLabel.textContent = "WARP STANDBY";
      }
    }
  }

  async function loadConfig() {
    const cfg = await apiFetch("/api/config");
    document.getElementById("cfg-proxy").value = cfg.proxy_url || "";
    document.getElementById("cfg-warp-addr").value = cfg.warp_addr || "";
    document.getElementById("cfg-concurrency").value = cfg.concurrency || 8;
    document.getElementById("input-concurrency").value = cfg.concurrency || 8;
    document.getElementById("cfg-download-dir").value = cfg.download_dir || "";
    document.getElementById("cfg-quarantine").value = cfg.quarantine || "isolate";
    document.getElementById("cfg-use-warp").checked = Boolean(cfg.use_warp);
    document.getElementById("cfg-auto-route").checked = Boolean(cfg.auto_route);
    document.getElementById("cfg-resume").checked = Boolean(cfg.resume);
    document.getElementById("cfg-strict-verify").checked = !cfg.allow_unverified;

    updatePolicyBadge(!cfg.allow_unverified);
    state.mirrorsDraft = Array.isArray(cfg.mirrors) ? cfg.mirrors.map((m) => Object.assign({}, m)) : [];
    renderMirrorsEditor();
  }

  function updatePolicyBadge(strictLocked) {
    const pill = document.getElementById("policy-pill");
    const label = document.getElementById("policy-label");
    if (!pill || !label) return;
    pill.classList.remove("pill-pass", "pill-warn");
    if (strictLocked) {
      pill.classList.add("pill-pass");
      label.textContent = "HASH LOCK ON";
    } else {
      pill.classList.add("pill-warn");
      label.textContent = "UNVERIFIED ALLOWED";
    }
  }

  function renderMirrorsEditor() {
    const root = document.getElementById("mirrors-editor");
    root.textContent = "";
    if (!state.mirrorsDraft.length) {
      root.appendChild(el("div", "empty-state", "暂无镜像改写规则。"));
      return;
    }

    state.mirrorsDraft.forEach((rule, idx) => {
      const card = el("div", "mirror-card");
      const grid = el("div", "form-grid");

      const cName = el("div", "col-4");
      cName.appendChild(el("label", "field-label", "规则名称"));
      const inName = el("input", "input");
      inName.value = rule.name || "";
      inName.addEventListener("input", () => { rule.name = inName.value; });
      cName.appendChild(inName);

      const cHost = el("div", "col-3");
      cHost.appendChild(el("label", "field-label", "匹配源域名"));
      const inHost = el("input", "input");
      inHost.placeholder = "github.com";
      inHost.value = rule.match_host || "";
      inHost.addEventListener("input", () => { rule.match_host = inHost.value; });
      cHost.appendChild(inHost);

      const cMode = el("div", "col-3");
      cMode.appendChild(el("label", "field-label", "改写模式"));
      const selMode = el("select", "select");
      ["prefix", "replace_host"].forEach((mode) => {
        const opt = el("option", "", mode);
        opt.value = mode;
        if ((rule.rewrite_mode || "prefix") === mode) opt.selected = true;
        selMode.appendChild(opt);
      });
      selMode.addEventListener("change", () => { rule.rewrite_mode = selMode.value; });
      cMode.appendChild(selMode);

      const cAct = el("div", "col-12");
      cAct.appendChild(el("label", "field-label", "镜像 Endpoint"));
      const inEp = el("input", "input");
      inEp.placeholder = "镜像服务根地址";
      inEp.value = rule.endpoint || "";
      inEp.addEventListener("input", () => { rule.endpoint = inEp.value; });
      cAct.appendChild(inEp);

      grid.append(cName, cHost, cMode, cAct);
      card.appendChild(grid);

      const foot = el("div", "btn-row");
      const chkWrap = el("label", "check-row");
      const chk = document.createElement("input");
      chk.type = "checkbox";
      chk.checked = !rule.disabled;
      chk.addEventListener("change", () => { rule.disabled = !chk.checked; });
      chkWrap.append(chk, el("span", "", "启用此规则"));

      const delBtn = el("button", "btn btn-sm btn-danger", "移除");
      delBtn.type = "button";
      delBtn.addEventListener("click", () => {
        state.mirrorsDraft.splice(idx, 1);
        renderMirrorsEditor();
      });

      foot.append(chkWrap, delBtn);
      card.appendChild(foot);
      root.appendChild(card);
    });
  }

  async function handleSaveConfig(ev) {
    ev.preventDefault();
    const payload = {
      proxy_url: document.getElementById("cfg-proxy").value.trim(),
      warp_addr: document.getElementById("cfg-warp-addr").value.trim(),
      concurrency: Number(document.getElementById("cfg-concurrency").value) || 8,
      download_dir: document.getElementById("cfg-download-dir").value.trim(),
      quarantine: document.getElementById("cfg-quarantine").value,
      use_warp: document.getElementById("cfg-use-warp").checked,
      auto_route: document.getElementById("cfg-auto-route").checked,
      resume: document.getElementById("cfg-resume").checked,
      allow_unverified: !document.getElementById("cfg-strict-verify").checked,
      mirrors: state.mirrorsDraft
    };
    const saved = await apiFetch("/api/config", {
      method: "POST",
      body: JSON.stringify(payload)
    });
    updatePolicyBadge(!saved.allow_unverified);
    document.getElementById("cfg-proxy").value = saved.proxy_url || "";
    document.getElementById("input-concurrency").value = saved.concurrency || 8;
    showToast("配置已更新");
    refreshHealth().catch(() => {});
  }

  async function handleResolve() {
    const input = document.getElementById("input-target").value.trim();
    if (!input) {
      showToast("请输入目标地址或包名");
      return;
    }
    const btn = document.getElementById("btn-resolve");
    btn.disabled = true;
    try {
      const res = await apiFetch("/api/resolve", {
        method: "POST",
        body: JSON.stringify({
          input,
          asset_filter: document.getElementById("input-asset-filter").value.trim()
        })
      });
      renderResolveResult(res);
    } catch (err) {
      renderResolveError(err);
    } finally {
      btn.disabled = false;
    }
  }

  function renderResolveError(err) {
    const box = document.getElementById("resolve-output");
    box.textContent = "";
    box.classList.remove("hidden");

    const isChallenge = err.code === "human_verification_required" || err.exitCode === 2;
    const alert = el("div", `alert-box ${isChallenge ? "alert-warn" : "alert-danger"}`);
    alert.appendChild(
      el("div", "alert-head", isChallenge ? "COMPLIANCE GATE · 零绕过人机校验合规拦截" : "RESOLVE FAILED · 解析失败")
    );
    alert.appendChild(el("div", "", err.message || "未知解析错误"));
    box.appendChild(alert);
  }

  function renderResolveResult(res) {
    const box = document.getElementById("resolve-output");
    box.textContent = "";
    box.classList.remove("hidden");

    const card = el("div", "panel-card");
    const header = el("div", "panel-header");
    header.appendChild(el("h3", "panel-title", `直链解析矩阵 · ${res.file_name || res.source || "Target"}`));
    header.appendChild(
      el("span", "panel-note", `${res.source || "https"} · ${formatBytes(res.file_size)} · Ranges: ${res.accept_ranges ? "YES" : "NO"}`)
    );
    card.appendChild(header);

    if (res.challenge) {
      const ch = res.challenge;
      const warn = el("div", "alert-box alert-warn");
      warn.appendChild(el("div", "alert-head", `HUMAN CHALLENGE DETECTED · ${ch.site} (${ch.challenge_type})`));
      warn.appendChild(el("div", "", ch.message || "检测到人机挑战，已执行零绕过合规策略并回退至开放合规源。"));
      if (ch.fallback_url) {
        const fbLine = el("div", "", `合规回退源: ${ch.fallback_source || "Fallback"} -> ${ch.fallback_url}`);
        fbLine.style.fontFamily = "var(--font-mono)";
        fbLine.style.marginTop = "4px";
        warn.appendChild(fbLine);
      }
      card.appendChild(warn);
    }

    if (res.checksum && res.checksum.expected_hex) {
      const cs = res.checksum;
      const trustAlert = el("div", `alert-box ${cs.trusted_origin || cs.from_flag ? "alert-pass" : "alert-warn"}`);
      trustAlert.appendChild(
        el("div", "alert-head", `TRUSTED CHECKSUM ANCHOR · ${String(cs.algo || "sha256").toUpperCase()}`)
      );
      const kv = el("div", "kv-grid");
      kv.append(
        el("span", "kv-key", "期望摘要"), el("span", "", cs.expected_hex),
        el("span", "kv-key", "信任来源"), el("span", "", cs.source_url || (cs.trusted_origin ? "Official Upstream Origin" : "User Flag"))
      );
      trustAlert.appendChild(kv);
      card.appendChild(trustAlert);
    } else {
      const noHash = el("div", "alert-box alert-warn");
      noHash.appendChild(el("div", "alert-head", "NO UPSTREAM HASH ANCHOR"));
      noHash.appendChild(el("div", "", "上游未返回可信哈希锚点；在强制校验模式下需补充期望哈希后方可落盘。"));
      card.appendChild(noHash);
    }

    if (Array.isArray(res.gateway_links) && res.gateway_links.length > 0) {
      card.appendChild(el("div", "field-label", "本机流式加速网关直链（供手机浏览器 / 局域网设备 / 无 SOCKS5 下载器直接拉取）"));
      const gwList = el("div", "candidate-list");
      res.gateway_links.forEach((gw) => {
        const item = el("div", "candidate-item");
        const top = el("div", "candidate-top");
        const left = el("div", "");
        left.append(
          el("strong", "", gw.name),
          " ",
          el("span", `pill ${gw.available ? "pill-pass" : ""}`, gw.available ? `route=${gw.route}` : `route=${gw.route} (未就绪)`)
        );
        const actions = el("div", "btn-row");
        actions.style.marginTop = "0";

        const copyUrlBtn = el("button", "btn btn-sm", "复制网关直链");
        copyUrlBtn.type = "button";
        copyUrlBtn.addEventListener("click", () => copyText(gw.gateway_url, "本机网关直链已复制"));

        const copyCurlBtn = el("button", "btn btn-sm", "复制 cURL");
        copyCurlBtn.type = "button";
        copyCurlBtn.addEventListener("click", () => copyText(gw.curl_cmd, "网关 cURL 命令已复制"));

        const openLink = el("a", "btn btn-sm", "浏览器直接拉取");
        openLink.href = gw.relative_url;
        openLink.setAttribute("download", res.file_name || "");

        actions.append(copyUrlBtn, copyCurlBtn, openLink);
        top.append(left, actions);
        item.appendChild(top);
        item.appendChild(el("div", "candidate-url", gw.gateway_url));
        gwList.appendChild(item);
      });
      card.appendChild(gwList);
    }

    if (Array.isArray(res.candidates) && res.candidates.length > 0) {
      const lbl = el("div", "field-label", "上游 / 公开镜像 / 代理直链候选矩阵");
      lbl.style.marginTop = "14px";
      card.appendChild(lbl);

      const list = el("div", "candidate-list");
      res.candidates.forEach((cand) => {
        const item = el("div", "candidate-item");
        const top = el("div", "candidate-top");
        const tags = el("div", "");
        tags.append(el("strong", "", cand.name || cand.kind), " ", el("span", "pill", cand.kind));
        if (cand.needs_upstream_hash) {
          tags.append(" ", el("span", "pill pill-warn", "需锁定官方源哈希防投毒"));
        }

        const btns = el("div", "btn-row");
        btns.style.marginTop = "0";

        const btnUrl = el("button", "btn btn-sm", "复制直链");
        btnUrl.type = "button";
        btnUrl.addEventListener("click", () => copyText(cand.url, "直链已复制"));
        btns.appendChild(btnUrl);

        if (cand.curl_cmd) {
          const btnCurl = el("button", "btn btn-sm", "cURL");
          btnCurl.type = "button";
          btnCurl.addEventListener("click", () => copyText(cand.curl_cmd, "cURL 命令已复制"));
          btns.appendChild(btnCurl);
        }
        if (cand.aria2_cmd) {
          const btnAria = el("button", "btn btn-sm", "Aria2");
          btnAria.type = "button";
          btnAria.addEventListener("click", () => copyText(cand.aria2_cmd, "Aria2 命令已复制"));
          btns.appendChild(btnAria);
        }

        const btnBench = el("button", "btn btn-sm", "送入测速");
        btnBench.type = "button";
        btnBench.addEventListener("click", () => {
          document.getElementById("bench-url").value = res.origin_url || cand.url;
          activateTab("panel-bench");
        });
        btns.appendChild(btnBench);

        top.append(tags, btns);
        item.append(top, el("div", "candidate-url", cand.url));
        list.appendChild(item);
      });
      card.appendChild(list);
    }

    box.appendChild(card);
  }

  async function handleStartDownload(ev) {
    ev.preventDefault();
    const input = document.getElementById("input-target").value.trim();
    if (!input) return;

    const btn = document.getElementById("btn-download");
    btn.disabled = true;
    try {
      const job = await apiFetch("/api/download", {
        method: "POST",
        body: JSON.stringify({
          input,
          checksum: document.getElementById("input-checksum").value.trim(),
          output_dir: document.getElementById("input-output-dir").value.trim(),
          concurrency: Number(document.getElementById("input-concurrency").value) || 8
        })
      });
      upsertJob(job);
      showToast(`任务已启动: ${job.id}`);
    } catch (err) {
      showToast(err.message || "启动下载失败");
    } finally {
      btn.disabled = false;
    }
  }

  async function cancelJob(jobId) {
    try {
      const updated = await apiFetch(`/api/jobs/${encodeURIComponent(jobId)}/cancel`, {
        method: "POST",
        body: "{}"
      });
      upsertJob(updated);
      showToast("任务已取消");
    } catch (err) {
      showToast(err.message || "取消任务失败");
    }
  }

  function upsertJob(job) {
    if (!job || !job.id) return;
    state.jobsById.set(job.id, job);
    renderJobs();
  }

  function renderJobs() {
    const container = document.getElementById("jobs-container");
    const countNote = document.getElementById("jobs-count-note");
    const jobs = Array.from(state.jobsById.values()).sort((a, b) =>
      String(b.created_at || "").localeCompare(String(a.created_at || ""))
    );

    const activeCount = jobs.filter((j) => j.status === "running").length;
    if (countNote) countNote.textContent = `${activeCount} ACTIVE / ${jobs.length} TOTAL`;

    container.textContent = "";
    if (!jobs.length) {
      container.appendChild(el("div", "empty-state", "暂无活动任务。提交上方目标后将实时推送分片块矩阵与哈希校验结论。"));
      return;
    }

    jobs.forEach((job) => {
      const card = el("div", `job-card status-${job.status}`);
      const head = el("div", "job-head");
      const prog = job.progress || {};
      const titleText = prog.file_name || (job.result && job.result.resolve && job.result.resolve.file_name) || job.input;
      head.appendChild(el("div", "job-title", titleText));

      const right = el("div", "topbar-meta");
      let pillClass = "pill";
      if (job.status === "completed") pillClass = "pill pill-pass";
      else if (job.status === "quarantined" || job.status === "failed") pillClass = "pill pill-danger";
      else if (job.badge && job.badge.includes("HUMAN")) pillClass = "pill pill-warn";
      right.appendChild(el("span", pillClass, job.badge || job.status.toUpperCase()));

      if (job.status === "running") {
        const cancelBtn = el("button", "btn btn-sm btn-danger", "取消");
        cancelBtn.type = "button";
        cancelBtn.addEventListener("click", () => cancelJob(job.id));
        right.appendChild(cancelBtn);
      }
      head.appendChild(right);
      card.appendChild(head);

      const total = Number(prog.total_bytes || 0);
      const done = Number(prog.downloaded_bytes || 0);
      const pct = total > 0 ? Math.min(100, (done / total) * 100) : (job.status === "completed" ? 100 : 0);

      const track = el("div", "progress-track");
      const fill = el("div", "progress-fill");
      fill.style.width = `${pct.toFixed(1)}%`;
      track.appendChild(fill);
      card.appendChild(track);

      const metrics = el("div", "job-metrics");
      metrics.append(
        el("span", "", `阶段: ${prog.phase || job.status}`),
        el("span", "", `进度: ${formatBytes(done)} / ${total > 0 ? formatBytes(total) : "--"} (${pct.toFixed(1)}%)`),
        el("span", "", `吞吐: ${Number(prog.speed_mbps || 0).toFixed(2)} MB/s`),
        el("span", "", `ETA: ${formatETA(prog.eta_seconds)}`),
        el("span", "", `路线: ${prog.route_used || "auto"}`)
      );
      card.appendChild(metrics);

      if (Array.isArray(prog.chunks) && prog.chunks.length > 0) {
        const matrix = el("div", "chunk-matrix");
        prog.chunks.forEach((ch) => {
          const spanLen = Math.max(1, Number(ch.end) - Number(ch.start) + 1);
          const chPct = ch.done ? 100 : Math.min(100, Math.max(0, (Number(ch.downloaded || 0) / spanLen) * 100));
          const cell = el("div", `chunk-cell ${ch.done ? "done" : ""}`);
          cell.title = `分片 #${ch.index}: ${formatBytes(ch.downloaded)} / ${formatBytes(spanLen)}`;
          const bar = el("div", "chunk-cell-bar");
          bar.style.width = `${chPct.toFixed(0)}%`;
          cell.append(bar, el("span", "chunk-label", `#${ch.index}`));
          matrix.appendChild(cell);
        });
        card.appendChild(matrix);
      }

      if (job.status === "completed" && job.result) {
        const vr = job.result.verify || {};
        const verdict = el("div", `alert-box ${vr.unverified_allowed && !vr.passed ? "alert-warn" : "alert-pass"}`);
        verdict.style.marginTop = "10px";
        verdict.style.marginBottom = "0";
        verdict.appendChild(
          el("div", "alert-head", vr.unverified_allowed && !vr.passed ? "UNVERIFIED PAYLOAD SAVED" : "VERIFIED PASS · 绿灯密码学校验通过")
        );
        const kv = el("div", "kv-grid");
        kv.append(
          el("span", "kv-key", "正式落盘路径"), el("span", "", job.result.final_path || "--"),
          el("span", "kv-key", "算法 / 实际摘要"), el("span", "", `${String(vr.algo || "sha256").toUpperCase()} : ${vr.actual_hex || vr.actual_sha256 || "--"}`),
          el("span", "kv-key", "校验锚点来源"), el("span", "", vr.verified_source || "Trusted Upstream / User Flag"),
          el("span", "kv-key", "平均速度"), el("span", "", `${Number(job.result.avg_speed_mbps || 0).toFixed(2)} MB/s`)
        );
        verdict.appendChild(kv);
        card.appendChild(verdict);
      } else if (job.status === "quarantined") {
        const vr = (job.result && job.result.verify) || {};
        const redAlert = el("div", "alert-box alert-danger");
        redAlert.style.marginTop = "10px";
        redAlert.style.marginBottom = "0";
        redAlert.appendChild(el("div", "alert-head", "HASH MISMATCH · QUARANTINED · 红灯篡改拦截并隔离"));
        const kv = el("div", "kv-grid");
        kv.append(
          el("span", "kv-key", "拦截原因"), el("span", "", job.error || "实际下载载荷哈希与官方可信锚点不一致，疑似镜像投毒或传输损坏"),
          el("span", "kv-key", "期望可信摘要"), el("span", "", vr.expected_hex || "--"),
          el("span", "kv-key", "实际计算摘要"), el("span", "", vr.actual_hex || vr.actual_sha256 || "--"),
          el("span", "kv-key", "0400 隔离路径"), el("span", "", vr.quarantined_path || "(已按策略销毁)"),
          el("span", "kv-key", "取证报告 JSON"), el("span", "", vr.forensics_path || "--")
        );
        redAlert.appendChild(kv);
        card.appendChild(redAlert);
      } else if (job.status === "failed" && job.error) {
        const isWarn = job.exit_code === 2 || job.exit_code === 4;
        const errBox = el("div", `alert-box ${isWarn ? "alert-warn" : "alert-danger"}`);
        errBox.style.marginTop = "10px";
        errBox.style.marginBottom = "0";
        errBox.appendChild(el("div", "alert-head", `${job.badge || "FAILED"} (Exit Code ${job.exit_code})`));
        errBox.appendChild(el("div", "", job.error));
        card.appendChild(errBox);
      }

      container.appendChild(card);
    });
  }

  function connectSSE() {
    if (state.sse) {
      state.sse.close();
    }
    const pill = document.getElementById("sse-pill");
    const label = document.getElementById("sse-label");
    let url = "/api/events";
    if (state.authToken) {
      url += `?token=${encodeURIComponent(state.authToken)}`;
    }
    const es = new EventSource(url);
    state.sse = es;

    es.onopen = () => {
      if (pill) {
        pill.classList.remove("pill-danger");
        pill.classList.add("pill-pass");
      }
      if (label) label.textContent = "SSE LIVE";
    };

    es.addEventListener("snapshot", (ev) => {
      try {
        const data = JSON.parse(ev.data);
        if (Array.isArray(data.jobs)) {
          data.jobs.forEach((j) => state.jobsById.set(j.id, j));
          renderJobs();
        }
      } catch (_) {}
    });

    const onJobMsg = (ev) => {
      try {
        const snap = JSON.parse(ev.data);
        upsertJob(snap);
      } catch (_) {}
    };
    es.addEventListener("job_update", onJobMsg);
    es.addEventListener("job_done", onJobMsg);

    es.onerror = () => {
      if (pill) {
        pill.classList.remove("pill-pass");
        pill.classList.add("pill-danger");
      }
      if (label) label.textContent = "SSE RECONNECTING";
    };
  }

  async function handleRunBench(ev) {
    ev.preventDefault();
    const targetURL = document.getElementById("bench-url").value.trim();
    if (!targetURL) return;

    const rawProxies = document.getElementById("bench-proxies").value;
    const proxies = rawProxies
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    const btn = document.getElementById("btn-run-bench");
    const note = document.getElementById("bench-summary-note");
    btn.disabled = true;
    note.textContent = "PROBING ROUTES...";

    try {
      const report = await apiFetch("/api/bench", {
        method: "POST",
        body: JSON.stringify({
          target_url: targetURL,
          proxies,
          include_direct: document.getElementById("bench-inc-direct").checked,
          include_warp: document.getElementById("bench-inc-warp").checked,
          include_mirrors: document.getElementById("bench-inc-mirrors").checked
        })
      });
      renderBenchReport(report);
      note.textContent = report.best_route ? `WINNER: ${report.best_route.name}` : "COMPLETED";
    } catch (err) {
      note.textContent = "FAILED";
      showToast(err.message || "测速失败");
    } finally {
      btn.disabled = false;
    }
  }

  function renderBenchReport(report) {
    const container = document.getElementById("bench-results");
    container.textContent = "";
    const results = Array.isArray(report && report.results) ? report.results : [];
    if (!results.length) {
      container.appendChild(el("div", "empty-state", "未返回可用测速通道结果。"));
      return;
    }

    const maxSpeed = Math.max(1, ...results.map((r) => Number(r.throughput_mbps || 0)));

    results.forEach((item) => {
      const row = el("div", `bench-row ${item.recommended ? "recommended" : ""}`);
      const top = el("div", "candidate-top");
      const title = el("div", "");
      const routeName = (item.route && item.route.name) || (item.route && item.route.id) || "Route";
      title.append(
        el("strong", "", routeName),
        " ",
        el("span", "pill", (item.route && item.route.kind) || "route")
      );
      if (item.recommended) {
        title.append(" ", el("span", "pill pill-pass", "RECOMMENDED 最优通道"));
      }
      if (!item.reachable) {
        title.append(" ", el("span", "pill pill-danger", "UNREACHABLE"));
      }

      const right = el("span", "panel-note", item.reachable ? `HTTP ${item.status_code} · 抖动 ±${Number(item.jitter_ms || 0).toFixed(1)}ms` : (item.error || "连接失败"));
      top.append(title, right);
      row.appendChild(top);

      const bars = el("div", "bench-bars");

      const scoreVal = Math.max(0, Math.min(100, Number(item.score || 0)));
      const scoreLine = el("div", "metric-bar-line");
      const scoreTrack = el("div", "metric-track");
      const scoreFill = el("div", "metric-fill-score");
      scoreFill.style.width = `${scoreVal.toFixed(1)}%`;
      scoreTrack.appendChild(scoreFill);
      scoreLine.append(el("span", "", "综合得分"), scoreTrack, el("span", "", `${scoreVal.toFixed(1)} / 100`));

      const speedVal = Math.max(0, Number(item.throughput_mbps || 0));
      const speedPct = Math.min(100, (speedVal / maxSpeed) * 100);
      const speedLine = el("div", "metric-bar-line");
      const speedTrack = el("div", "metric-track");
      const speedFill = el("div", "metric-fill-speed");
      speedFill.style.width = `${speedPct.toFixed(1)}%`;
      speedTrack.appendChild(speedFill);
      speedLine.append(el("span", "", "吞吐速度"), speedTrack, el("span", "", `${speedVal.toFixed(2)} MB/s`));

      const latLine = el("div", "metric-bar-line");
      const latVal = Number(item.latency_median_ms || 0);
      const latTrack = el("div", "metric-track");
      const latFill = el("div", "metric-fill-speed");
      latFill.style.width = item.reachable ? `${Math.max(5, Math.min(100, 100 - latVal / 15)).toFixed(1)}%` : "0%";
      latTrack.appendChild(latFill);
      latLine.append(el("span", "", "中位延迟"), latTrack, el("span", "", item.reachable ? `${latVal.toFixed(1)} ms` : "--"));

      bars.append(scoreLine, speedLine, latLine);
      row.appendChild(bars);
      container.appendChild(row);
    });
  }

  async function handleVerifyFile(ev) {
    ev.preventDefault();
    const filePath = document.getElementById("verify-path").value.trim();
    const checksum = document.getElementById("verify-checksum").value.trim();
    if (!filePath || !checksum) return;

    const out = document.getElementById("verify-output");
    const btn = document.getElementById("btn-verify");
    btn.disabled = true;
    out.textContent = "";

    try {
      const res = await apiFetch("/api/verify", {
        method: "POST",
        body: JSON.stringify({ file_path: filePath, checksum })
      });
      const alert = el("div", `alert-box ${res.passed ? "alert-pass" : "alert-danger"}`);
      alert.appendChild(
        el("div", "alert-head", res.passed ? "VERIFIED PASS · 文件摘要完全一致" : "HASH MISMATCH · 警告：文件哈希失配")
      );
      const kv = el("div", "kv-grid");
      kv.append(
        el("span", "kv-key", "目标文件"), el("span", "", res.file_path || filePath),
        el("span", "kv-key", "算法"), el("span", "", String(res.algo || "sha256").toUpperCase()),
        el("span", "kv-key", "期望摘要"), el("span", "", res.expected_hex || "--"),
        el("span", "kv-key", "实际摘要"), el("span", "", res.actual_hex || res.actual_sha256 || "--")
      );
      alert.appendChild(kv);
      out.appendChild(alert);
    } catch (err) {
      const alert = el("div", "alert-box alert-danger");
      alert.appendChild(el("div", "alert-head", "VERIFY ERROR"));
      alert.appendChild(el("div", "", err.message || "文件校验请求失败"));
      out.appendChild(alert);
    } finally {
      btn.disabled = false;
    }
  }

  function activateTab(panelId) {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      const match = btn.getAttribute("data-tab") === panelId;
      btn.classList.toggle("active", match);
      btn.setAttribute("aria-selected", match ? "true" : "false");
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === panelId);
    });
  }

  function setupPWA() {
    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.register("/sw.js").catch(() => {});
    }
    const installBtn = document.getElementById("pwa-install-btn");
    window.addEventListener("beforeinstallprompt", (e) => {
      e.preventDefault();
      state.deferredInstallPrompt = e;
      if (installBtn) installBtn.classList.remove("hidden");
    });
    if (installBtn) {
      installBtn.addEventListener("click", async () => {
        if (!state.deferredInstallPrompt) return;
        state.deferredInstallPrompt.prompt();
        await state.deferredInstallPrompt.userChoice;
        state.deferredInstallPrompt = null;
        installBtn.classList.add("hidden");
      });
    }
  }

  async function bootstrapData() {
    await refreshHealth();
    await loadConfig();
    const jobsRes = await apiFetch("/api/jobs");
    if (jobsRes && Array.isArray(jobsRes.jobs)) {
      jobsRes.jobs.forEach((j) => state.jobsById.set(j.id, j));
      renderJobs();
    }
    connectSSE();
  }

  function init() {
    extractFragmentToken();
    applyTheme(state.themeMode);

    if (window.matchMedia) {
      window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
        if (state.themeMode === "system") applyTheme("system");
      });
    }

    document.getElementById("theme-toggle-btn").addEventListener("click", cycleTheme);

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => activateTab(btn.getAttribute("data-tab")));
    });

    document.getElementById("btn-resolve").addEventListener("click", handleResolve);
    document.getElementById("transfer-form").addEventListener("submit", handleStartDownload);
    document.getElementById("bench-form").addEventListener("submit", handleRunBench);
    document.getElementById("verify-form").addEventListener("submit", handleVerifyFile);
    document.getElementById("config-form").addEventListener("submit", handleSaveConfig);

    document.getElementById("btn-add-mirror").addEventListener("click", () => {
      state.mirrorsDraft.push({
        name: "Custom Public Mirror",
        match_host: "github.com",
        rewrite_mode: "prefix",
        endpoint: "",
        disabled: false
      });
      renderMirrorsEditor();
    });

    document.getElementById("auth-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const val = document.getElementById("auth-token-input").value.trim();
      if (!val) return;
      state.authToken = val;
      sessionStorage.setItem(TOKEN_STORAGE_KEY, val);
      try {
        await bootstrapData();
        closeAuthModal();
        showToast("已通过本地令牌验证");
      } catch (err) {
        showToast(err.message || "令牌无效");
      }
    });

    setupPWA();
    bootstrapData().catch(() => {});
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
