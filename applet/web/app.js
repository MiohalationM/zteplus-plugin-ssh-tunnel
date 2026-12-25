(() => {
  "use strict";

  const state = {
    status: null,
    guides: null,
    devices: [],
    activeTab: "vps",
    editingID: null,
    serverCardTouched: false,
    pollTimer: null,
  };

  const $ = (id) => document.getElementById(id);

  function syncHeight() {
    if (window.ZTEPlusSDK && typeof window.ZTEPlusSDK.syncHeight === "function") {
      window.ZTEPlusSDK.syncHeight();
    }
  }

  function pluginURL(rel) {
    const clean = String(rel || "").replace(/^\/+/, "");
    const base = window.ZTEPlusSDK && typeof window.ZTEPlusSDK.apiBase === "function"
      ? window.ZTEPlusSDK.apiBase()
      : "";
    return base ? `${base}/${clean}` : clean;
  }

  function showNotice(msg, tone = "info") {
    if (window.ZTEPlusSDK && typeof window.ZTEPlusSDK.toast === "function") {
      try {
        const sdkTone = tone === "success" ? "ok" : tone === "error" ? "err" : tone;
        window.ZTEPlusSDK.toast(msg, sdkTone);
      } catch (_) {}
    }
    const el = $("notice");
    if (!el) return;
    el.textContent = msg;
    el.className = "hint";
    if (tone === "error") el.classList.add("red");
    else if (tone === "warn") el.classList.add("amber");
    else if (tone === "success" || tone === "info") el.classList.add("blue");
    el.hidden = false;
    syncHeight();
    clearTimeout(showNotice._t);
    showNotice._t = setTimeout(() => {
      el.hidden = true;
      syncHeight();
    }, 5000);
  }

  async function api(path, opts = {}) {
    const rel = String(path || "").replace(/^\/+/, "");
    const init = {
      method: opts.method || "GET",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    };
    if (opts.body !== undefined) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(opts.body);
    }
    if (window.ZTEPlusSDK && typeof window.ZTEPlusSDK.api === "function") {
      return window.ZTEPlusSDK.api(rel, init);
    }
    const resp = await fetch(pluginURL(rel), init);
    const text = await resp.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_) {
      data = { error: text };
    }
    if (!resp.ok) {
      throw new Error(data.error || data.message || `HTTP ${resp.status}`);
    }
    return data;
  }

  async function copyText(text, okMsg) {
    if (!text) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        document.body.removeChild(ta);
      }
      showNotice(okMsg || "已复制到剪贴板", "success");
    } catch (e) {
      showNotice("复制失败，请手动选中复制", "warn");
    }
  }

  function formatBytes(n) {
    n = Number(n) || 0;
    if (n >= 1073741824) return `${(n / 1073741824).toFixed(2)} GiB`;
    if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MiB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KiB`;
    return `${n} B`;
  }

  function formatDuration(sec) {
    sec = Math.max(0, Math.floor(Number(sec) || 0));
    if (sec >= 3600) {
      const h = Math.floor(sec / 3600);
      const m = Math.floor((sec % 3600) / 60);
      return m > 0 ? `${h} 小时 ${m} 分钟` : `${h} 小时`;
    }
    if (sec >= 60) return `${Math.ceil(sec / 60)} 分钟`;
    return `${sec} 秒`;
  }

  function stateBadgeMeta(st) {
    switch (st) {
      case "connected":
        return { text: "已连接", cls: "green" };
      case "connecting":
        return { text: "连接中", cls: "blue" };
      case "reconnecting":
        return { text: "自动重连中", cls: "amber" };
      case "unconfigured":
        return { text: "待配置 VPS", cls: "amber" };
      case "error":
        return { text: "异常", cls: "red" };
      default:
        return { text: "未启用", cls: "muted" };
    }
  }

  function renderStatus() {
    const s = state.status;
    if (!s) return;

    const meta = stateBadgeMeta(s.state);
    const badge = $("state-badge");
    badge.textContent = meta.text;
    badge.className = `badge ${meta.cls}`;

    $("master-enabled").checked = Boolean(s.enabled);
    $("master-enabled-label").textContent = s.enabled ? "已启用" : "未启用";

    $("ov-state").textContent = meta.text;
    $("ov-latency").textContent = s.connected
      ? `延迟 ${s.latency_ms}ms · 在线 ${formatDuration(s.uptime_sec)}`
      : s.reconnect_count > 0
      ? `已重连 ${s.reconnect_count} 次`
      : "尚未建立隧道";

    $("ov-routes").textContent = `${s.active_routes} / ${(s.routes || []).length}`;
    $("ov-vps").textContent = s.server && s.server.host
      ? `${s.server.user}@${s.server.host}:${s.server.port}`
      : "尚未填写 VPS";

    $("ov-traffic").textContent = formatBytes((s.total_rx_bytes || 0) + (s.total_tx_bytes || 0));
    $("ov-conns").textContent = `${s.total_conns || 0} 个活跃连接 · ↓${formatBytes(s.total_rx_bytes)} ↑${formatBytes(s.total_tx_bytes)}`;

    if (s.gate && s.gate.enabled) {
      $("ov-gate").textContent = s.gate.mode.toUpperCase();
    } else {
      $("ov-gate").textContent = "关闭";
    }
    $("ov-lan").textContent = `路由器 LAN ${s.lan_ip || "-"}`;

    const errBox = $("last-error-hint");
    if (s.last_error) {
      errBox.textContent = `最近提示：${s.last_error}`;
      errBox.hidden = false;
    } else {
      errBox.hidden = true;
    }

    // Auto-open server settings on initial unconfigured state.
    if (!state.serverCardTouched && (!s.server.host || !s.server.host_key_sha256)) {
      $("server-card").hidden = false;
    }

    // Populate server form only when not actively focused inside it.
    const srvCard = $("server-card");
    if (!srvCard.contains(document.activeElement)) {
      $("srv-host").value = s.server.host || "";
      $("srv-port").value = s.server.port || 22;
      $("srv-user").value = s.server.user || "zte-tunnel";
      $("srv-domain").value = s.server.public_domain || "";
      $("srv-keepalive").value = s.server.keepalive_sec || 20;
      $("srv-miss").value = s.server.keepalive_max_miss || 3;
      $("srv-fingerprint").value = s.server.host_key_sha256 || "";
      $("srv-keytype").value = s.server.host_key_type || "";
    }
    $("auth-line-pre").textContent = s.authorized_keys_line || s.public_key || "";

    // Populate gate form when not actively editing it.
    const gatePanel = $("gate-panel");
    if (!gatePanel.contains(document.activeElement) && s.gate) {
      $("g-enabled").checked = Boolean(s.gate.enabled);
      $("g-mode").value = s.gate.mode || "totp";
      $("g-hours").value = s.gate.session_hours || 24;
      $("g-issuer").value = s.gate.totp_issuer || "ZTEPlus Tunnel";
      $("g-trust-cf").checked = Boolean(s.gate.trust_cf_header);
    }
    if (s.gate && s.gate.totp_configured) {
      $("totp-box").hidden = false;
      const img = $("totp-qr-img");
      if (!img.dataset.loaded) {
        img.src = pluginURL(`api/gate/totp/qr?t=${Date.now()}`);
        img.dataset.loaded = "1";
      }
    }

    renderPresets();
    renderRoutes();
    syncHeight();
  }

  function renderPresets() {
    const bar = $("preset-bar");
    if (!bar || bar.childElementCount > 0) return;
    const presets = (state.status && state.status.presets) || [];
    presets.forEach((p) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn st-preset-btn";
      btn.textContent = `+ ${p.name}`;
      btn.title = p.description;
      btn.addEventListener("click", () => openRouteEditorFromPreset(p));
      bar.appendChild(btn);
    });
  }

  function deviceLabelByIP(ip) {
    const dev = state.devices.find((d) => d.ip === ip);
    if (!dev) return null;
    const name = dev.alias || dev.hostname || dev.vendor || dev.mac;
    return { name, online: dev.online };
  }

  function renderRoutes() {
    const list = $("routes-list");
    const empty = $("routes-empty");
    const routes = (state.status && state.status.routes) || [];
    list.textContent = "";
    empty.hidden = routes.length > 0;

    routes.forEach((r) => {
      const item = document.createElement("div");
      item.className = "st-route-item";

      const top = document.createElement("div");
      top.className = "st-route-top";

      const titleWrap = document.createElement("div");
      titleWrap.className = "st-route-title";

      const nameEl = document.createElement("span");
      nameEl.className = "st-route-name";
      nameEl.textContent = r.name;
      titleWrap.appendChild(nameEl);

      const modeBadge = document.createElement("span");
      modeBadge.className = r.mode === "http" ? "badge blue" : "badge violet";
      modeBadge.textContent = r.mode.toUpperCase();
      titleWrap.appendChild(modeBadge);

      const statusBadge = document.createElement("span");
      if (r.listening) {
        statusBadge.className = "badge green";
        statusBadge.textContent = "监听中";
      } else if (r.enabled && r.last_error) {
        statusBadge.className = "badge red";
        statusBadge.textContent = "映射失败";
      } else if (r.enabled) {
        statusBadge.className = "badge amber";
        statusBadge.textContent = "等待隧道";
      } else {
        statusBadge.className = "badge muted";
        statusBadge.textContent = "已关闭";
      }
      titleWrap.appendChild(statusBadge);

      if (r.remaining_sec && r.remaining_sec > 0) {
        const ttlBadge = document.createElement("span");
        ttlBadge.className = "badge teal";
        ttlBadge.textContent = `剩余 ${formatDuration(r.remaining_sec)}`;
        titleWrap.appendChild(ttlBadge);
      }

      if (r.remote_bind === "0.0.0.0") {
        const pubBadge = document.createElement("span");
        pubBadge.className = "badge red";
        pubBadge.textContent = "公网直连";
        titleWrap.appendChild(pubBadge);
      }

      if (r.mode === "http" && r.block_mcp) {
        const mcpBadge = document.createElement("span");
        mcpBadge.className = "badge muted";
        mcpBadge.textContent = "已拦 MCP";
        titleWrap.appendChild(mcpBadge);
      }

      const actions = document.createElement("div");
      actions.className = "st-route-actions";

      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = r.enabled ? "btn st-btn-sm" : "btn primary st-btn-sm";
      toggleBtn.textContent = r.enabled ? "关闭" : "常驻开启";
      toggleBtn.addEventListener("click", () => toggleRoute(r.id, !r.enabled, 0));
      actions.appendChild(toggleBtn);

      const ttl30 = document.createElement("button");
      ttl30.type = "button";
      ttl30.className = "btn st-btn-sm";
      ttl30.textContent = "限时30m";
      ttl30.title = "临时开启 30 分钟后自动关闭";
      ttl30.addEventListener("click", () => toggleRoute(r.id, true, 30));
      actions.appendChild(ttl30);

      const ttl120 = document.createElement("button");
      ttl120.type = "button";
      ttl120.className = "btn st-btn-sm";
      ttl120.textContent = "限时2h";
      ttl120.title = "临时开启 2 小时后自动关闭";
      ttl120.addEventListener("click", () => toggleRoute(r.id, true, 120));
      actions.appendChild(ttl120);

      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "btn ghost st-btn-sm";
      editBtn.textContent = "编辑";
      editBtn.addEventListener("click", () => openRouteEditorForEdit(r));
      actions.appendChild(editBtn);

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn ghost st-btn-sm";
      delBtn.textContent = "删除";
      delBtn.addEventListener("click", () => deleteRoute(r));
      actions.appendChild(delBtn);

      top.appendChild(titleWrap);
      top.appendChild(actions);
      item.appendChild(top);

      const meta = document.createElement("div");
      meta.className = "st-route-meta mono";
      const mapSpan = document.createElement("span");
      mapSpan.textContent = `VPS ${r.remote_bind}:${r.remote_port}  →  ${r.resolved_target}`;
      meta.appendChild(mapSpan);

      const devInfo = deviceLabelByIP(r.target_host);
      if (devInfo) {
        const devBadge = document.createElement("span");
        devBadge.className = devInfo.online ? "badge green" : "badge amber";
        devBadge.textContent = `${devInfo.name} (${devInfo.online ? "在线" : "离线"})`;
        meta.appendChild(devBadge);
      }

      if (r.subdomain && state.status.server && state.status.server.public_domain) {
        const domSpan = document.createElement("span");
        domSpan.className = "muted";
        domSpan.textContent = `https://${r.subdomain}.${state.status.server.public_domain}`;
        meta.appendChild(domSpan);
      }

      const trafficSpan = document.createElement("span");
      trafficSpan.className = "muted";
      trafficSpan.textContent = `连接 ${r.active_conns || 0} · 请求 ${r.total_requests || 0} · ↓${formatBytes(r.rx_bytes)} ↑${formatBytes(r.tx_bytes)}`;
      meta.appendChild(trafficSpan);

      item.appendChild(meta);

      if (r.last_error) {
        const errLine = document.createElement("div");
        errLine.className = "hint red";
        errLine.textContent = r.last_error;
        item.appendChild(errLine);
      }

      list.appendChild(item);
    });
  }

  function populateDevicePicker() {
    const sel = $("r-device-pick");
    if (!sel) return;
    const prev = sel.value;
    sel.textContent = "";
    const def = document.createElement("option");
    def.value = "";
    def.textContent = state.devices.length > 0 ? "从局域网设备快选…" : "手动填写内网地址…";
    sel.appendChild(def);

    const optLocal = document.createElement("option");
    optLocal.value = "127.0.0.1";
    optLocal.textContent = "路由器本机回环 (127.0.0.1)";
    sel.appendChild(optLocal);

    const optLan = document.createElement("option");
    optLan.value = "__LAN_IP__";
    optLan.textContent = `路由器原厂 LAN (${(state.status && state.status.lan_ip) || "192.168.5.1"})`;
    sel.appendChild(optLan);

    state.devices.forEach((d) => {
      const opt = document.createElement("option");
      opt.value = d.ip;
      const label = d.alias || d.hostname || d.vendor || d.mac;
      opt.textContent = `${label} (${d.ip})${d.online ? "" : " · 离线"}`;
      sel.appendChild(opt);
    });
    sel.value = prev;
  }

  function nextFreeRemotePort(preferred) {
    const used = new Set(((state.status && state.status.routes) || []).map((r) => r.remote_port));
    let p = preferred || 18080;
    while (used.has(p) && p < 65500) p++;
    return p;
  }

  function syncRouteFormVisibility() {
    const isHTTP = $("r-mode").value === "http";
    $("r-http-opts").hidden = !isHTTP;
    $("r-scheme-wrap").hidden = !isHTTP;
    const isPub = $("r-remote-bind").value === "0.0.0.0";
    $("r-public-warn").hidden = !isPub;
  }

  function openRouteEditorFromPreset(p) {
    state.editingID = null;
    $("route-editor-title").textContent = `添加规则 · ${p.name}`;
    $("r-id").value = "";
    $("r-preset").value = p.id || "";
    $("r-name").value = p.name || "";
    $("r-mode").value = p.mode || "http";
    $("r-subdomain").value = p.default_subdomain || "";
    $("r-target-scheme").value = p.default_target_scheme || "http";
    $("r-target-host").value = p.default_target_host || "";
    $("r-target-port").value = p.default_target_port || 8080;
    $("r-remote-bind").value = "127.0.0.1";
    $("r-remote-port").value = nextFreeRemotePort(p.default_remote_port || 18080);
    $("r-ttl").value = String(p.suggest_ttl_min || 0);
    $("r-rewrite-host").checked = Boolean(p.rewrite_host);
    $("r-block-mcp").checked = Boolean(p.block_mcp);
    $("r-require-gate").checked = p.require_gate !== false;
    $("r-insecure-tls").checked = Boolean(p.insecure_skip_verify);
    $("r-allow-public").checked = false;
    $("r-enabled").checked = true;
    $("r-device-pick").value = "";
    syncRouteFormVisibility();
    $("route-editor").hidden = false;
    $("r-name").focus();
  }

  function openRouteEditorForEdit(r) {
    state.editingID = r.id;
    $("route-editor-title").textContent = `编辑规则 · ${r.name}`;
    $("r-id").value = r.id;
    $("r-preset").value = r.preset || "";
    $("r-name").value = r.name || "";
    $("r-mode").value = r.mode || "http";
    $("r-subdomain").value = r.subdomain || "";
    $("r-target-scheme").value = r.target_scheme || "http";
    $("r-target-host").value = r.target_host || "";
    $("r-target-port").value = r.target_port || 80;
    $("r-remote-bind").value = r.remote_bind || "127.0.0.1";
    $("r-remote-port").value = r.remote_port || 18080;
    $("r-ttl").value = "0";
    $("r-rewrite-host").checked = Boolean(r.rewrite_host);
    $("r-block-mcp").checked = Boolean(r.block_mcp);
    $("r-require-gate").checked = Boolean(r.require_gate);
    $("r-insecure-tls").checked = Boolean(r.insecure_skip_verify);
    $("r-allow-public").checked = Boolean(r.allow_public_bind);
    $("r-enabled").checked = Boolean(r.enabled);
    $("r-device-pick").value = "";
    syncRouteFormVisibility();
    $("route-editor").hidden = false;
    $("r-name").focus();
  }

  async function toggleRoute(id, enabled, ttlMin) {
    try {
      state.status = await api(`api/routes/${encodeURIComponent(id)}/toggle`, {
        method: "POST",
        body: { enabled, ttl_minutes: ttlMin },
      });
      renderStatus();
      const msg = enabled
        ? ttlMin > 0
          ? `已临时开启（${ttlMin} 分钟后自动关闭）`
          : "已启用该穿透规则"
        : "已关闭该穿透规则";
      showNotice(msg, "success");
    } catch (e) {
      showNotice(`切换规则失败：${e.message}`, "error");
    }
  }

  async function deleteRoute(r) {
    if (!window.confirm(`确定删除穿透规则「${r.name}」？`)) return;
    try {
      state.status = await api(`api/routes/${encodeURIComponent(r.id)}`, { method: "DELETE" });
      renderStatus();
      await loadGuides();
      showNotice(`已删除规则「${r.name}」`, "success");
    } catch (e) {
      showNotice(`删除失败：${e.message}`, "error");
    }
  }

  const guideMeta = {
    vps: {
      field: "vps_setup_script",
      desc: "在 VPS 上执行一次：创建无 Shell 权限隧道用户，写入最小权限 authorized_keys 并配置防断线残留参数。",
    },
    cloudflared: {
      field: "cloudflared_yaml",
      desc: "最安全推荐方案：VPS 跑 cloudflared 连接本机回环端口，VPS 无需开放 80/443，配合 Cloudflare Zero Trust Access 实现零信任登录。",
    },
    caddy: {
      field: "caddyfile",
      desc: "Caddy 自动签发 Let's Encrypt 证书并透传外部 Host 与 WebSocket。",
    },
    nginx: {
      field: "nginx_conf",
      desc: "适配 Nginx / 1Panel / 宝塔：已包含同源 Host 透传与 WebSocket 升级头。",
    },
    ssh: {
      field: "ssh_jump_config",
      desc: "出门无需域名即可映射面板、远程跑 zteplus-tool ctl 或通过 ProxyJump 直接 ssh 进路由器开发。",
    },
  };

  function renderActiveTab() {
    document.querySelectorAll(".st-tabs button").forEach((btn) => {
      btn.setAttribute("aria-pressed", btn.dataset.tab === state.activeTab ? "true" : "false");
    });
    const isGate = state.activeTab === "gate";
    $("guide-panel").hidden = isGate;
    $("gate-panel").hidden = !isGate;
    if (!isGate && state.guides) {
      const m = guideMeta[state.activeTab];
      $("guide-desc").textContent = m ? m.desc : "";
      $("guide-code").textContent = m ? state.guides[m.field] || "" : "";
    }
  }

  async function loadStatus() {
    state.status = await api("api/status");
    renderStatus();
  }

  async function loadGuides() {
    state.guides = await api("api/guides");
    renderActiveTab();
  }

  async function loadDevices() {
    try {
      const res = await api("api/devices");
      state.devices = Array.isArray(res.devices) ? res.devices : [];
      populateDevicePicker();
      renderRoutes();
    } catch (_) {}
  }

  function bindEvents() {
    $("master-enabled").addEventListener("change", async (e) => {
      const want = e.target.checked;
      try {
        state.status = await api("api/server", {
          method: "PUT",
          body: { enabled: want },
        });
        renderStatus();
        showNotice(want ? "SSH 穿透已启用，正在建立连接" : "SSH 穿透已停用", "success");
      } catch (err) {
        e.target.checked = !want;
        $("server-card").hidden = false;
        showNotice(err.message, "error");
      }
    });

    $("btn-reconnect").addEventListener("click", async () => {
      try {
        await api("api/reconnect", { method: "POST", body: {} });
        showNotice("已触发立即重连", "info");
        setTimeout(() => loadStatus().catch(() => {}), 800);
      } catch (err) {
        showNotice(`重连失败：${err.message}`, "error");
      }
    });

    $("btn-toggle-server").addEventListener("click", () => {
      state.serverCardTouched = true;
      $("server-card").hidden = !$("server-card").hidden;
      syncHeight();
    });
    $("btn-close-server").addEventListener("click", () => {
      state.serverCardTouched = true;
      $("server-card").hidden = true;
      syncHeight();
    });

    $("btn-probe-hostkey").addEventListener("click", async () => {
      const host = $("srv-host").value.trim();
      const port = parseInt($("srv-port").value, 10) || 22;
      if (!host) {
        showNotice("请先填写 VPS 地址", "warn");
        return;
      }
      const btn = $("btn-probe-hostkey");
      btn.disabled = true;
      btn.textContent = "探测中…";
      try {
        const res = await api("api/server/probe", {
          method: "POST",
          body: { host, port },
        });
        $("srv-fingerprint").value = res.fingerprint_sha256 || "";
        $("srv-keytype").value = res.key_type || "";
        showNotice(`探测成功（${res.key_type} · 延迟 ${res.latency_ms}ms），核对无误后请点击「保存 VPS 设置」`, "success");
      } catch (err) {
        showNotice(`探测失败：${err.message}`, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "探测并锁定指纹";
      }
    });

    $("server-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        state.status = await api("api/server", {
          method: "PUT",
          body: {
            server: {
              host: $("srv-host").value.trim(),
              port: parseInt($("srv-port").value, 10) || 22,
              user: $("srv-user").value.trim() || "zte-tunnel",
              public_domain: $("srv-domain").value.trim(),
              keepalive_sec: parseInt($("srv-keepalive").value, 10) || 20,
              keepalive_max_miss: parseInt($("srv-miss").value, 10) || 3,
              host_key_sha256: $("srv-fingerprint").value.trim(),
              host_key_type: $("srv-keytype").value.trim(),
            },
          },
        });
        renderStatus();
        await loadGuides();
        showNotice("VPS 设置已保存", "success");
      } catch (err) {
        showNotice(`保存失败：${err.message}`, "error");
      }
    });

    $("btn-copy-authline").addEventListener("click", () => {
      copyText(state.status && state.status.authorized_keys_line, "已复制受限 authorized_keys 行");
    });
    $("btn-copy-pubkey").addEventListener("click", () => {
      copyText(state.status && state.status.public_key, "已复制 Ed25519 公钥");
    });
    $("btn-rotate-key").addEventListener("click", async () => {
      if (!window.confirm("轮换密钥后需把新公钥同步到 VPS 的 authorized_keys，确定轮换？")) return;
      try {
        state.status = await api("api/key/rotate", { method: "POST", body: {} });
        renderStatus();
        await loadGuides();
        showNotice("已生成新的 Ed25519 密钥对，请更新 VPS authorized_keys", "warn");
      } catch (err) {
        showNotice(`轮换密钥失败：${err.message}`, "error");
      }
    });

    $("btn-add-custom").addEventListener("click", () => {
      openRouteEditorFromPreset({
        id: "http",
        name: "",
        mode: "http",
        default_remote_port: 18080,
        default_target_scheme: "http",
        default_target_host: "",
        default_target_port: 8080,
        require_gate: true,
      });
    });

    $("btn-cancel-route").addEventListener("click", () => {
      $("route-editor").hidden = true;
    });

    $("r-mode").addEventListener("change", syncRouteFormVisibility);
    $("r-remote-bind").addEventListener("change", syncRouteFormVisibility);
    $("r-device-pick").addEventListener("change", (e) => {
      if (e.target.value) {
        $("r-target-host").value = e.target.value;
      }
    });

    $("route-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        name: $("r-name").value.trim(),
        preset: $("r-preset").value.trim(),
        mode: $("r-mode").value,
        subdomain: $("r-subdomain").value.trim(),
        target_scheme: $("r-target-scheme").value,
        target_host: $("r-target-host").value.trim(),
        target_port: parseInt($("r-target-port").value, 10) || 0,
        remote_bind: $("r-remote-bind").value,
        allow_public_bind: $("r-allow-public").checked,
        remote_port: parseInt($("r-remote-port").value, 10) || 0,
        rewrite_host: $("r-rewrite-host").checked,
        block_mcp: $("r-block-mcp").checked,
        require_gate: $("r-require-gate").checked,
        insecure_skip_verify: $("r-insecure-tls").checked,
        enabled: $("r-enabled").checked,
        ttl_minutes: parseInt($("r-ttl").value, 10) || 0,
      };
      try {
        const res = state.editingID
          ? await api(`api/routes/${encodeURIComponent(state.editingID)}`, { method: "PUT", body: payload })
          : await api("api/routes", { method: "POST", body: payload });
        state.status = res.status || state.status;
        $("route-editor").hidden = true;
        renderStatus();
        await loadGuides();
        showNotice(state.editingID ? "规则已更新并热生效" : "规则已添加（如 VPS 已限制端口，请同步更新 authorized_keys）", "success");
      } catch (err) {
        showNotice(`保存规则失败：${err.message}`, "error");
      }
    });

    document.querySelectorAll(".st-tabs button").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.activeTab = btn.dataset.tab;
        renderActiveTab();
      });
    });

    $("btn-refresh-guides").addEventListener("click", async () => {
      await loadGuides();
      showNotice("已按最新规则刷新配置模板", "info");
    });
    $("btn-copy-guide").addEventListener("click", () => {
      copyText($("guide-code").textContent, "已复制配置内容");
    });

    $("gate-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        state.status = await api("api/gate", {
          method: "PUT",
          body: {
            enabled: $("g-enabled").checked,
            mode: $("g-mode").value,
            session_hours: parseInt($("g-hours").value, 10) || 24,
            totp_issuer: $("g-issuer").value.trim() || "ZTEPlus Tunnel",
            trust_cf_header: $("g-trust-cf").checked,
            new_password: $("g-password").value,
          },
        });
        $("g-password").value = "";
        renderStatus();
        showNotice("门禁设置已保存", "success");
      } catch (err) {
        showNotice(`保存门禁失败：${err.message}`, "error");
      }
    });

    $("btn-reset-totp").addEventListener("click", async () => {
      if (state.status && state.status.gate && state.status.gate.totp_configured) {
        if (!window.confirm("重新生成 TOTP 密钥会使旧验证器失效并注销现有远程会话，确定继续？")) return;
      }
      try {
        const res = await api("api/gate/totp/reset", { method: "POST", body: {} });
        $("totp-box").hidden = false;
        $("totp-qr-img").src = pluginURL(`api/gate/totp/qr?t=${Date.now()}`);
        $("totp-qr-img").dataset.loaded = "1";
        $("totp-secret-text").textContent = res.secret || "";
        $("totp-secret-wrap").hidden = !res.secret;
        await loadStatus();
        syncHeight();
        showNotice("已生成新的 TOTP 验证器二维码，请立即扫码保存", "success");
      } catch (err) {
        showNotice(`生成 TOTP 失败：${err.message}`, "error");
      }
    });

    $("btn-revoke-gate").addEventListener("click", async () => {
      try {
        await api("api/gate/revoke-sessions", { method: "POST", body: {} });
        showNotice("已注销全部已登录的远程门禁会话", "success");
      } catch (err) {
        showNotice(`操作失败：${err.message}`, "error");
      }
    });
  }

  function startPolling() {
    clearInterval(state.pollTimer);
    state.pollTimer = setInterval(() => {
      if (document.hidden) return;
      loadStatus().catch(() => {});
    }, 5000);
  }

  document.addEventListener("DOMContentLoaded", async () => {
    bindEvents();
    try {
      await loadStatus();
      await Promise.all([loadGuides(), loadDevices()]);
    } catch (err) {
      showNotice(`加载状态失败：${err.message}`, "error");
    }
    startPolling();
  });
})();
