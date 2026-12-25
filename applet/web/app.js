(() => {
  "use strict";

  const SUBDOMAIN_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
  const DOMAIN_RE = /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/;

  const state = {
    status: null,
    guides: null,
    devices: [],
    plugins: [],
    pluginsSupported: false,
    pluginsLoaded: false,
    activeTab: "vps",
    editingID: null,
    serverCardTouched: false,
    serverFormDirty: false,
    lastConnected: false,
    wcDirty: false,
    wcDraft: {
      enabled: false,
      base_domain: "",
      remote_bind: "127.0.0.1",
      remote_port: 19443,
      external_auth_confirmed: false,
      services: [],
    },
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
    } catch (_) {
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

  function sanitizeSubdomain(raw) {
    return String(raw || "")
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 63);
  }

  function normalizeBaseDomain(raw) {
    return String(raw || "")
      .trim()
      .toLowerCase()
      .replace(/^\*\./, "")
      .replace(/^\.+|\.+$/g, "");
  }

  function safeHTTPSURL(sub, baseDomain) {
    const s = String(sub || "").trim().toLowerCase();
    const b = normalizeBaseDomain(baseDomain);
    if (!s || !b || !SUBDOMAIN_RE.test(s) || !DOMAIN_RE.test(b) || !b.includes(".")) {
      return "";
    }
    return `https://${s}.${b}`;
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

  function readServerForm() {
    return {
      host: $("srv-host").value.trim(),
      port: parseInt($("srv-port").value, 10) || 22,
      user: $("srv-user").value.trim() || "zte-tunnel",
      public_domain: $("srv-domain").value.trim(),
      keepalive_sec: parseInt($("srv-keepalive").value, 10) || 20,
      keepalive_max_miss: parseInt($("srv-miss").value, 10) || 3,
      host_key_sha256: $("srv-fingerprint").value.trim(),
      host_key_type: $("srv-keytype").value.trim(),
    };
  }

  function renderTestResult(res) {
    const box = $("test-result");
    if (!box) return;
    if (!res) {
      box.hidden = true;
      box.textContent = "";
      return;
    }
    box.textContent = "";
    box.className = "hint st-diag";
    if (res.ok) {
      box.classList.add("green");
    } else if (res.code === "permitlisten_denied") {
      box.classList.add("amber");
    } else {
      box.classList.add("red");
    }
    const msgEl = document.createElement("div");
    msgEl.textContent = res.message || (res.ok ? "连接测试通过" : "连接测试失败");
    box.appendChild(msgEl);
    if (res.detail) {
      const detEl = document.createElement("div");
      detEl.className = "st-diag-detail mono";
      detEl.textContent = `诊断详情：${res.detail}`;
      box.appendChild(detEl);
    }
    box.hidden = false;
    syncHeight();
  }

  function syncWCDraftFromStatus(wc) {
    const src = wc || {};
    state.wcDraft = {
      enabled: Boolean(src.enabled),
      base_domain: src.base_domain || (state.status && state.status.server && state.status.server.public_domain) || "",
      remote_bind: src.remote_bind || "127.0.0.1",
      remote_port: src.remote_port || 19443,
      external_auth_confirmed: Boolean(src.external_auth_confirmed),
      services: (src.services || []).map((svc) => ({
        id: svc.id || "",
        name: svc.name || "",
        plugin_id: svc.plugin_id || "",
        subdomain: svc.subdomain || "",
        enabled: svc.enabled !== false,
        target_scheme: svc.target_scheme || "http",
        target_host: svc.target_host || "127.0.0.1",
        target_port: svc.target_port || 0,
        rewrite_host: Boolean(svc.rewrite_host),
        block_mcp: Boolean(svc.block_mcp),
        require_gate: Boolean(svc.require_gate),
        insecure_skip_verify: Boolean(svc.insecure_skip_verify),
      })),
    };
  }

  function syncServerDirtyUI() {
    const hint = $("step2-dirty-hint");
    if (hint) hint.hidden = !state.serverFormDirty;
    const copyAuth = $("btn-copy-authline");
    const copyScript = $("btn-copy-vps-script");
    if (copyAuth) copyAuth.disabled = state.serverFormDirty;
    if (copyScript) copyScript.disabled = state.serverFormDirty;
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

    const wcActive = s.wildcard && s.wildcard.listening ? 1 : 0;
    const routeLabel = wcActive > 0
      ? `${s.active_routes} / ${(s.routes || []).length} + 泛域名`
      : `${s.active_routes} / ${(s.routes || []).length}`;
    $("ov-routes").textContent = routeLabel;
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

    // 3-step wizard auto-visibility: expand when disconnected/unconfigured, collapse smoothly once connected.
    if (!state.serverCardTouched) {
      $("server-card").hidden = Boolean(s.connected);
    } else if (!state.lastConnected && s.connected) {
      $("server-card").hidden = true;
      state.serverCardTouched = false;
    }
    state.lastConnected = Boolean(s.connected);

    // Populate server form only when clean and not actively focused inside it (M5).
    const srvCard = $("server-card");
    if (!state.serverFormDirty && !srvCard.contains(document.activeElement)) {
      $("srv-host").value = s.server.host || "";
      $("srv-port").value = s.server.port || 22;
      $("srv-user").value = s.server.user || "zte-tunnel";
      $("srv-domain").value = s.server.public_domain || "";
      $("srv-keepalive").value = s.server.keepalive_sec || 20;
      $("srv-miss").value = s.server.keepalive_max_miss || 3;
      $("srv-fingerprint").value = s.server.host_key_sha256 || "";
      $("srv-keytype").value = s.server.host_key_type || "";
    }
    syncServerDirtyUI();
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
    const totpConfigured = Boolean(s.gate && s.gate.totp_configured);
    const totpBox = $("totp-box");
    const totpImg = $("totp-qr-img");
    if (totpConfigured) {
      totpBox.hidden = false;
      if (!totpImg.dataset.loaded) {
        totpImg.src = pluginURL(`api/gate/totp/qr?t=${Date.now()}`);
        totpImg.dataset.loaded = "1";
      }
    } else {
      totpBox.hidden = true;
      totpImg.removeAttribute("src");
      delete totpImg.dataset.loaded;
      $("totp-secret-wrap").hidden = true;
      $("totp-secret-text").textContent = "";
    }

    if (!state.wcDirty) {
      syncWCDraftFromStatus(s.wildcard);
    }

    renderPresets();
    renderRoutes();
    renderWildcardSection();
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

  function resolvePluginTarget(p) {
    if (p.active_admin_port && p.active_admin_port >= 1 && p.active_admin_port <= 65535) {
      return {
        scheme: "http",
        host: "127.0.0.1",
        port: p.active_admin_port,
        note: `动态 HTTP:${p.active_admin_port}`,
      };
    }
    const raw = String(p.direct_ui_url || "").trim();
    if (raw) {
      try {
        const u = new URL(raw);
        if ((u.protocol === "http:" || u.protocol === "https:") && !u.username && !u.password) {
          const scheme = u.protocol.slice(0, -1);
          const port = u.port ? parseInt(u.port, 10) : (scheme === "https" ? 443 : 80);
          if (port >= 1 && port <= 65535) {
            return {
              scheme,
              host: u.hostname,
              port,
              note: `动态 ${scheme.toUpperCase()}:${port}`,
            };
          }
        }
      } catch (_) {}
    }
    return null;
  }

  function renderWildcardPlugins() {
    const desc = $("wc-plugins-desc");
    const bar = $("wc-plugins-bar");
    if (!desc || !bar) return;
    bar.textContent = "";

    if (!state.pluginsLoaded) {
      desc.textContent = "正在从宿主读取已安装插件…";
      return;
    }
    if (!state.pluginsSupported) {
      desc.textContent = "当前宿主版本不支持插件自动发现（需 ZTEPlus v2.2+），仍可直接添加面板、原厂后台、局域网设备或自定义服务。";
      return;
    }
    const others = state.plugins.filter((p) => p.id && p.id !== "ssh-tunnel");
    if (others.length === 0) {
      desc.textContent = "暂未发现其他已安装插件，可从右侧快捷添加面板、原厂后台或局域网设备。";
      return;
    }
    desc.textContent = "勾选即可加入泛域名入口列表（点击下方「保存并应用泛域名入口」后生效）：";

    others.forEach((p) => {
      const target = resolvePluginTarget(p);
      const checked = state.wcDraft.services.some((svc) => svc.plugin_id === p.id && svc.enabled);
      const existingIdx = state.wcDraft.services.findIndex((svc) => svc.plugin_id === p.id);

      const chip = document.createElement("label");
      chip.className = "st-plugin-chip" + (target ? "" : " disabled");

      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = checked;
      cb.disabled = !target;
      if (target) {
        cb.addEventListener("change", () => {
          state.wcDirty = true;
          const idx = state.wcDraft.services.findIndex((svc) => svc.plugin_id === p.id);
          if (cb.checked) {
            if (idx >= 0) {
              state.wcDraft.services[idx].enabled = true;
            } else {
              state.wcDraft.services.push({
                id: uniqueIngressID(p.id),
                name: p.name || p.id,
                plugin_id: p.id,
                subdomain: uniqueSubdomain(p.id),
                enabled: true,
                target_scheme: target.scheme || "http",
                target_host: target.host,
                target_port: target.port,
                rewrite_host: false,
                block_mcp: false,
                require_gate: true,
                insecure_skip_verify: false,
              });
            }
          } else if (idx >= 0) {
            state.wcDraft.services[idx].enabled = false;
          }
          renderWildcardServices();
          renderWildcardPlugins();
          syncHeight();
        });
      } else if (existingIdx < 0) {
        chip.title = "该插件仅使用 Unix Socket 界面，可通过 ZTEPlus 面板访问";
      }
      chip.appendChild(cb);

      const nameSpan = document.createElement("span");
      nameSpan.textContent = p.name || p.id;
      chip.appendChild(nameSpan);

      const note = document.createElement("small");
      note.className = "mono";
      note.textContent = target
        ? `${target.note}${p.running ? "" : " · 未运行"}`
        : "仅通过面板访问";
      chip.appendChild(note);

      bar.appendChild(chip);
    });
  }

  function uniqueIngressID(seed) {
    const base = sanitizeSubdomain(seed).slice(0, 24) || "svc";
    const used = new Set(state.wcDraft.services.map((s) => s.id));
    if (!used.has(base)) return base;
    for (let i = 2; i < 100; i++) {
      const cand = `${base}-${i}`;
      if (!used.has(cand)) return cand;
    }
    return `svc-${Date.now().toString(36).slice(-5)}`;
  }

  function uniqueSubdomain(seed) {
    const base = sanitizeSubdomain(seed).slice(0, 48) || "app";
    const used = new Set(state.wcDraft.services.map((s) => String(s.subdomain || "").toLowerCase()));
    if (!used.has(base)) return base;
    for (let i = 2; i < 100; i++) {
      const cand = `${base}-${i}`;
      if (!used.has(cand)) return cand;
    }
    return `app-${Date.now().toString(36).slice(-4)}`;
  }

  function addIngressShortcut(spec) {
    state.wcDirty = true;
    state.wcDraft.services.push({
      id: uniqueIngressID(spec.subdomain || spec.name),
      name: spec.name,
      plugin_id: spec.plugin_id || "",
      subdomain: uniqueSubdomain(spec.subdomain || spec.name),
      enabled: true,
      target_scheme: spec.target_scheme || "http",
      target_host: spec.target_host || "127.0.0.1",
      target_port: spec.target_port || 8080,
      rewrite_host: Boolean(spec.rewrite_host),
      block_mcp: Boolean(spec.block_mcp),
      require_gate: spec.require_gate !== false,
      insecure_skip_verify: Boolean(spec.insecure_skip_verify),
    });
    renderWildcardServices();
    renderWildcardPlugins();
    syncHeight();
  }

  function renderWildcardServices() {
    const list = $("wc-services-list");
    const empty = $("wc-services-empty");
    if (!list || !empty) return;
    const services = state.wcDraft.services || [];
    const liveByID = new Map(
      ((state.status && state.status.wildcard && state.status.wildcard.services) || []).map((s) => [s.id, s])
    );
    const liveListening = Boolean(state.status && state.status.wildcard && state.status.wildcard.listening);
    const baseDomain = normalizeBaseDomain(state.wcDraft.base_domain);

    list.textContent = "";
    empty.hidden = services.length > 0;

    services.forEach((svc, idx) => {
      const live = liveByID.get(svc.id);
      const item = document.createElement("div");
      item.className = "st-wc-item";

      const top = document.createElement("div");
      top.className = "st-route-top";

      const left = document.createElement("div");
      left.className = "st-route-title";

      const enLabel = document.createElement("label");
      enLabel.className = "row";
      const enBox = document.createElement("input");
      enBox.type = "checkbox";
      enBox.checked = Boolean(svc.enabled);
      enBox.addEventListener("change", () => {
        state.wcDirty = true;
        svc.enabled = enBox.checked;
        renderWildcardPlugins();
      });
      const titleText = document.createElement("span");
      titleText.className = "st-route-name";
      titleText.textContent = svc.name || svc.subdomain || `服务 #${idx + 1}`;
      enLabel.appendChild(enBox);
      enLabel.appendChild(titleText);
      left.appendChild(enLabel);

      const needsAuth = Boolean(svc.require_gate || svc.plugin_id);
      const gateOn = Boolean(state.status && state.status.gate && state.status.gate.enabled);
      const authBadge = document.createElement("span");
      if (!needsAuth) {
        authBadge.className = "badge muted";
        authBadge.textContent = "无门禁";
      } else if (gateOn) {
        authBadge.className = "badge green";
        authBadge.textContent = "门禁已保护";
      } else if (state.wcDraft.external_auth_confirmed) {
        authBadge.className = "badge blue";
        authBadge.textContent = "已确认外部认证";
      } else {
        authBadge.className = "badge red";
        authBadge.textContent = "需开启门禁";
      }
      left.appendChild(authBadge);

      if (svc.plugin_id) {
        const dynBadge = document.createElement("span");
        dynBadge.className = "badge muted";
        dynBadge.textContent = "动态端口";
        left.appendChild(dynBadge);
      }

      const urlStr = safeHTTPSURL(svc.subdomain, baseDomain);
      if (urlStr) {
        if (svc.enabled && liveListening && live && live.enabled) {
          const link = document.createElement("a");
          link.className = "st-wc-link mono";
          link.href = urlStr;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          link.textContent = urlStr;
          left.appendChild(link);
        } else {
          const span = document.createElement("span");
          span.className = "muted mono";
          span.style.fontSize = "12px";
          span.textContent = urlStr;
          left.appendChild(span);
        }
        const cpBtn = document.createElement("button");
        cpBtn.type = "button";
        cpBtn.className = "btn ghost st-btn-sm";
        cpBtn.textContent = "复制链接";
        cpBtn.addEventListener("click", () => {
          const curURL = safeHTTPSURL(svc.subdomain, state.wcDraft.base_domain) || urlStr;
          copyText(curURL, `已复制 ${curURL}`);
        });
        left.appendChild(cpBtn);
      }

      const right = document.createElement("div");
      right.className = "st-route-actions";
      if (live) {
        const stats = document.createElement("span");
        stats.className = "muted mono";
        stats.style.fontSize = "11.5px";
        stats.textContent = `请求 ${live.total_requests || 0} · ↓${formatBytes(live.rx_bytes)} ↑${formatBytes(live.tx_bytes)}`;
        right.appendChild(stats);
      }
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn ghost st-btn-sm";
      delBtn.textContent = "移除";
      delBtn.addEventListener("click", () => {
        state.wcDirty = true;
        state.wcDraft.services.splice(idx, 1);
        renderWildcardServices();
        renderWildcardPlugins();
        syncHeight();
      });
      right.appendChild(delBtn);

      top.appendChild(left);
      top.appendChild(right);
      item.appendChild(top);

      const fields = document.createElement("div");
      fields.className = "st-wc-fields";

      const makeInput = (labelText, value, type, onChange, opts = {}) => {
        const wrap = document.createElement("label");
        const sp = document.createElement("span");
        sp.textContent = labelText;
        const inp = document.createElement("input");
        inp.type = type;
        inp.value = value;
        if (opts.mono) inp.className = "mono";
        if (opts.placeholder) inp.placeholder = opts.placeholder;
        if (opts.min !== undefined) inp.min = String(opts.min);
        if (opts.max !== undefined) inp.max = String(opts.max);
        if (opts.disabled) inp.disabled = true;
        inp.addEventListener("input", () => {
          state.wcDirty = true;
          onChange(inp.value);
        });
        wrap.appendChild(sp);
        wrap.appendChild(inp);
        return wrap;
      };

      fields.appendChild(makeInput("显示名称", svc.name || "", "text", (v) => {
        svc.name = v;
        titleText.textContent = v || svc.subdomain || `服务 #${idx + 1}`;
      }));
      fields.appendChild(makeInput("子域名前缀", svc.subdomain || "", "text", (v) => {
        svc.subdomain = sanitizeSubdomain(v);
      }, { mono: true, placeholder: "例如 panel" }));

      const schWrap = document.createElement("label");
      const schLbl = document.createElement("span");
      schLbl.textContent = "协议";
      const schSel = document.createElement("select");
      ["http", "https"].forEach((s) => {
        const o = document.createElement("option");
        o.value = s;
        o.textContent = s;
        schSel.appendChild(o);
      });
      schSel.value = svc.target_scheme || "http";
      schSel.addEventListener("change", () => {
        state.wcDirty = true;
        svc.target_scheme = schSel.value;
      });
      schWrap.appendChild(schLbl);
      schWrap.appendChild(schSel);
      fields.appendChild(schWrap);

      fields.appendChild(makeInput("内网地址", svc.plugin_id ? "宿主动态解析" : (svc.target_host || ""), "text", (v) => {
        svc.target_host = v.trim();
      }, { mono: true, placeholder: "127.0.0.1", disabled: Boolean(svc.plugin_id) }));
      fields.appendChild(makeInput("端口", svc.plugin_id ? "" : String(svc.target_port || ""), "number", (v) => {
        svc.target_port = parseInt(v, 10) || 0;
      }, { mono: true, min: 1, max: 65535, placeholder: svc.plugin_id ? "自动" : "", disabled: Boolean(svc.plugin_id) }));

      item.appendChild(fields);

      const flags = document.createElement("div");
      flags.className = "st-wc-flags";
      const makeFlag = (labelText, checked, onChange) => {
        const lbl = document.createElement("label");
        lbl.className = "row";
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.checked = Boolean(checked);
        cb.addEventListener("change", () => {
          state.wcDirty = true;
          onChange(cb.checked);
        });
        const sp = document.createElement("span");
        sp.textContent = labelText;
        lbl.appendChild(cb);
        lbl.appendChild(sp);
        return lbl;
      };
      flags.appendChild(makeFlag("内建门禁", svc.require_gate, (v) => {
        svc.require_gate = v;
        renderWildcardServices();
      }));
      flags.appendChild(makeFlag("拦截 MCP/HA", svc.block_mcp, (v) => { svc.block_mcp = v; }));
      flags.appendChild(makeFlag("改写 Host（原厂 :80）", svc.rewrite_host, (v) => { svc.rewrite_host = v; }));
      flags.appendChild(makeFlag("跳过自签 TLS", svc.insecure_skip_verify, (v) => { svc.insecure_skip_verify = v; }));
      item.appendChild(flags);

      list.appendChild(item);
    });
  }

  function renderWildcardSection() {
    const wcLive = (state.status && state.status.wildcard) || {};
    const badge = $("wc-badge");
    if (badge) {
      if (wcLive.listening) {
        badge.className = "badge green";
        badge.textContent = `监听中 · ${wcLive.active_count || 0} 个子域`;
      } else if (wcLive.enabled && wcLive.last_error) {
        badge.className = "badge red";
        badge.textContent = "映射失败";
      } else if (wcLive.enabled && wcLive.active_count > 0) {
        badge.className = "badge amber";
        badge.textContent = "等待隧道";
      } else if (wcLive.enabled) {
        badge.className = "badge amber";
        badge.textContent = "待勾选服务";
      } else {
        badge.className = "badge muted";
        badge.textContent = "未启用";
      }
    }

    const errHint = $("wc-error-hint");
    if (errHint) {
      if (wcLive.last_error) {
        errHint.textContent = wcLive.last_error;
        errHint.hidden = false;
      } else {
        errHint.hidden = true;
      }
    }

    const wcCard = $("wildcard-card");
    if (wcCard && !wcCard.contains(document.activeElement)) {
      $("wc-enabled").checked = Boolean(state.wcDraft.enabled);
      $("wc-domain").value = state.wcDraft.base_domain || "";
      $("wc-bind").value = state.wcDraft.remote_bind || "127.0.0.1";
      $("wc-port").value = state.wcDraft.remote_port || 19443;
      const extAuth = $("wc-external-auth");
      if (extAuth) extAuth.checked = Boolean(state.wcDraft.external_auth_confirmed);
      renderWildcardServices();
    }
    renderWildcardPlugins();
  }

  function populateDevicePicker() {
    const fillSelect = (sel, firstLabel) => {
      if (!sel) return;
      const prev = sel.value;
      sel.textContent = "";
      const def = document.createElement("option");
      def.value = "";
      def.textContent = firstLabel;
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
    };

    fillSelect($("r-device-pick"), state.devices.length > 0 ? "从局域网设备快选…" : "手动填写内网地址…");
    fillSelect($("wc-device-pick"), "+ 从局域网设备添加…");
  }

  function nextFreeRemotePort(preferred) {
    const used = new Set(((state.status && state.status.routes) || []).map((r) => r.remote_port));
    if (state.status && state.status.wildcard && state.status.wildcard.enabled) {
      used.add(state.status.wildcard.remote_port);
    }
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

  async function loadPlugins() {
    try {
      const res = await api("api/plugins");
      state.pluginsSupported = Boolean(res.supported);
      state.plugins = Array.isArray(res.plugins) ? res.plugins : [];
    } catch (_) {
      state.pluginsSupported = false;
      state.plugins = [];
    } finally {
      state.pluginsLoaded = true;
      renderWildcardPlugins();
      syncHeight();
    }
  }

  async function saveServerConfig(enableNow) {
    const body = { server: readServerForm() };
    if (enableNow !== undefined) body.enabled = enableNow;
    state.status = await api("api/server", { method: "PUT", body });
    state.serverFormDirty = false;
    syncServerDirtyUI();
    if (enableNow) {
      state.serverCardTouched = true;
    }
    renderStatus();
    await loadGuides();
    if (enableNow) {
      showNotice("已保存 VPS 设置并启动连接，正在建立隧道…", "success");
      setTimeout(() => loadStatus().catch(() => {}), 1000);
    } else {
      showNotice("VPS 设置已保存", "success");
    }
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
        state.serverCardTouched = true;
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

    ["srv-host", "srv-port", "srv-user", "srv-domain", "srv-keepalive", "srv-miss", "srv-fingerprint", "srv-keytype"].forEach((id) => {
      const inp = $(id);
      if (!inp) return;
      const markDirty = () => {
        state.serverFormDirty = true;
        syncServerDirtyUI();
      };
      inp.addEventListener("input", markDirty);
      inp.addEventListener("change", markDirty);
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
        state.serverFormDirty = true;
        syncServerDirtyUI();
        showNotice(`探测成功（${res.key_type} · 延迟 ${res.latency_ms}ms），请先保存第 1 步再复制第 2 步授权脚本`, "success");
      } catch (err) {
        showNotice(`探测失败：${err.message}`, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "探测并锁定指纹";
      }
    });

    $("btn-test-server").addEventListener("click", async () => {
      const btn = $("btn-test-server");
      btn.disabled = true;
      btn.textContent = "诊断中…";
      try {
        const res = await api("api/server/test", {
          method: "POST",
          body: { server: readServerForm() },
        });
        renderTestResult(res);
        showNotice(res.message || (res.ok ? "连接测试通过" : "连接测试失败"), res.ok ? "success" : "warn");
      } catch (err) {
        renderTestResult({ ok: false, code: "error", message: `测试请求失败：${err.message}` });
        showNotice(`测试失败：${err.message}`, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "测试连接";
      }
    });

    $("btn-save-only").addEventListener("click", async () => {
      try {
        await saveServerConfig(undefined);
      } catch (err) {
        showNotice(`保存失败：${err.message}`, "error");
      }
    });

    $("server-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await saveServerConfig(true);
      } catch (err) {
        showNotice(`保存并连接失败：${err.message}`, "error");
      }
    });

    $("btn-copy-authline").addEventListener("click", () => {
      if (state.serverFormDirty) {
        showNotice("请先保存第 1 步 VPS 设置，再复制最新授权行", "warn");
        return;
      }
      copyText(state.status && state.status.authorized_keys_line, "已复制受限 authorized_keys 行");
    });
    $("btn-copy-vps-script").addEventListener("click", async () => {
      if (state.serverFormDirty) {
        showNotice("请先保存第 1 步 VPS 设置，再复制最新加固脚本", "warn");
        return;
      }
      try {
        if (!state.guides || !state.guides.vps_setup_script) {
          await loadGuides();
        }
        await copyText(state.guides && state.guides.vps_setup_script, "已复制 VPS 一键加固脚本");
      } catch (err) {
        showNotice(`加载脚本失败：${err.message}`, "error");
      }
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

    // Wildcard Ingress events
    $("btn-refresh-plugins").addEventListener("click", () => loadPlugins());
    $("wc-enabled").addEventListener("change", (e) => {
      state.wcDirty = true;
      state.wcDraft.enabled = e.target.checked;
    });
    $("wc-domain").addEventListener("input", (e) => {
      state.wcDirty = true;
      state.wcDraft.base_domain = e.target.value;
    });
    $("wc-bind").addEventListener("change", (e) => {
      state.wcDirty = true;
      state.wcDraft.remote_bind = e.target.value;
    });
    $("wc-port").addEventListener("input", (e) => {
      state.wcDirty = true;
      state.wcDraft.remote_port = parseInt(e.target.value, 10) || 19443;
    });
    $("wc-external-auth").addEventListener("change", (e) => {
      state.wcDirty = true;
      state.wcDraft.external_auth_confirmed = e.target.checked;
      renderWildcardServices();
    });

    $("btn-wc-add-panel").addEventListener("click", () => {
      addIngressShortcut({
        name: "ZTEPlus 面板",
        subdomain: "panel",
        target_scheme: "http",
        target_host: "127.0.0.1",
        target_port: 9099,
        block_mcp: true,
        require_gate: true,
      });
    });
    $("btn-wc-add-stock").addEventListener("click", () => {
      addIngressShortcut({
        name: "中兴原厂后台",
        subdomain: "stock",
        target_scheme: "http",
        target_host: "__LAN_IP__",
        target_port: 80,
        rewrite_host: true,
        require_gate: true,
      });
    });
    $("btn-wc-add-custom").addEventListener("click", () => {
      addIngressShortcut({
        name: "自定义服务",
        subdomain: "app",
        target_scheme: "http",
        target_host: "127.0.0.1",
        target_port: 8080,
        require_gate: true,
      });
    });
    $("wc-device-pick").addEventListener("change", (e) => {
      const val = e.target.value;
      if (!val) return;
      const dev = state.devices.find((d) => d.ip === val);
      const label = val === "127.0.0.1"
        ? "路由器本机"
        : val === "__LAN_IP__"
        ? "原厂后台"
        : (dev && (dev.alias || dev.hostname || dev.vendor)) || val;
      addIngressShortcut({
        name: label,
        subdomain: val === "__LAN_IP__" ? "stock" : sanitizeSubdomain((dev && (dev.hostname || dev.alias)) || "device"),
        target_scheme: "http",
        target_host: val,
        target_port: val === "__LAN_IP__" ? 80 : 8080,
        rewrite_host: val === "__LAN_IP__",
        require_gate: true,
      });
      e.target.value = "";
    });

    $("wc-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        enabled: $("wc-enabled").checked,
        base_domain: normalizeBaseDomain($("wc-domain").value),
        remote_bind: $("wc-bind").value,
        remote_port: parseInt($("wc-port").value, 10) || 19443,
        external_auth_confirmed: $("wc-external-auth").checked,
        services: state.wcDraft.services.map((svc) => ({
          id: svc.id,
          name: String(svc.name || "").trim(),
          plugin_id: svc.plugin_id || "",
          subdomain: sanitizeSubdomain(svc.subdomain),
          enabled: Boolean(svc.enabled),
          target_scheme: svc.target_scheme || "http",
          target_host: String(svc.target_host || "").trim(),
          target_port: parseInt(svc.target_port, 10) || 0,
          rewrite_host: Boolean(svc.rewrite_host),
          block_mcp: Boolean(svc.block_mcp),
          require_gate: Boolean(svc.require_gate),
          insecure_skip_verify: Boolean(svc.insecure_skip_verify),
        })),
      };
      try {
        state.status = await api("api/ingress", { method: "PUT", body: payload });
        state.wcDirty = false;
        syncWCDraftFromStatus(state.status.wildcard);
        renderStatus();
        await loadGuides();
        showNotice("泛域名入口已保存并热生效（请同步更新 VPS authorized_keys 与泛域名解析）", "success");
      } catch (err) {
        showNotice(`保存泛域名入口失败：${err.message}`, "error");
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
      await Promise.all([loadGuides(), loadDevices(), loadPlugins()]);
    } catch (err) {
      showNotice(`加载状态失败：${err.message}`, "error");
    }
    startPolling();
  });
})();
