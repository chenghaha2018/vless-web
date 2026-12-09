/* ============================================================================
   VLESS-Web Telemetry Console — SPA Application Engine
   Aligned with Google Stitch (.stitch/DESIGN.md) & taste-design standards.
   Zero external CDN · Zero emojis · 100% live API telemetry & full 12-module API
   ============================================================================ */
(() => {
  const BASE =
    document.querySelector('meta[name="vless-base-path"]')?.getAttribute("content") ||
    window.__VLESS_BASE_PATH__ ||
    "";
  const THEME_KEY = "vless_console_theme_v4";
  const RAIL_KEY = "vless_console_rail_collapsed";

  const PAGE_TITLES = {
    overview: "总览与遥测",
    nodes: "节点工坊",
    access: "用户与订阅",
    routing: "分流矩阵",
    engine: "引擎与证书",
    console: "日志与安全",
  };

  const savedTheme = localStorage.getItem(THEME_KEY);
  const state = {
    page: "overview",
    theme: savedTheme === "light" ? "light" : "dark",
    railCollapsed: localStorage.getItem(RAIL_KEY) === "1",
    catalog: null,
    selectedProto: "vless",
    nodeStudioMode: "detail",
    inspectedNodeKey: "",
    detailFormatTab: "uri",
    openQrs: new Set(),
    speedTimer: null,
    logTimer: null,
    sse: null,
    demoMode: false,
    usersCache: [],
    lastLogSource: "singbox",
  };

  const ICO = {
    activity: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>`,
    cube: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9"><polygon points="12 2 22 8.5 22 15.5 12 22 2 15.5 2 8.5 12 2"/><line x1="12" y1="22" x2="12" y2="15.5"/><polyline points="22 8.5 12 15.5 2 8.5"/></svg>`,
    link: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>`,
    users: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>`,
    route: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9"><circle cx="5" cy="12" r="2.5"/><circle cx="19" cy="6" r="2.5"/><circle cx="19" cy="18" r="2.5"/><path d="M7.5 12h4.5c2 0 2.5-6 4.5-6"/><path d="M12 12c2 0 2.5 6 4.5 6"/></svg>`,
    cpu: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/></svg>`,
    shield: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/></svg>`,
    terminal: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>`,
    server: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9"><rect x="2" y="3" width="20" height="7" rx="1.5"/><rect x="2" y="14" width="20" height="7" rx="1.5"/><circle cx="6" cy="6.5" r="0.8" fill="currentColor"/><circle cx="6" cy="17.5" r="0.8" fill="currentColor"/></svg>`,
    gauge: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M12 14l4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/></svg>`,
    qr: `<svg viewBox="0 0 24 24" width="13.5" height="13.5" fill="none" stroke="currentColor" stroke-width="1.9"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3h-3zM18 18h3v3h-3z"/></svg>`,
    copy: `<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.9"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`,
    edit: `<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>`,
    trash: `<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.9"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/></svg>`,
    refresh: `<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.9"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>`,
    ok: `<svg viewBox="0 0 24 24" width="13.5" height="13.5" fill="none" stroke="currentColor" stroke-width="2.3"><polyline points="20 6 9 17 4 12"/></svg>`,
    plus: `<svg viewBox="0 0 24 24" width="13.5" height="13.5" fill="none" stroke="currentColor" stroke-width="2.2"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>`,
    sun: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32l1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41m11.32-11.32l1.41-1.41"/></svg>`,
    moon: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>`,
    eye: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>`,
    eyeOff: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-10-8-10-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 10 8 10 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>`,
    detail: `<svg viewBox="0 0 24 24" width="13.5" height="13.5" fill="none" stroke="currentColor" stroke-width="1.9"><circle cx="12" cy="12" r="9"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>`,
    down: `<svg viewBox="0 0 12 12" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 2v8M2.5 6.5L6 10l3.5-3.5"/></svg>`,
    up: `<svg viewBox="0 0 12 12" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 10V2M2.5 5.5L6 2l3.5 3.5"/></svg>`,
    emptyNodes: `<svg viewBox="0 0 64 48" width="56" height="42" fill="none" stroke="currentColor" stroke-width="1.4"><rect x="4" y="14" width="16" height="20" rx="3"/><rect x="44" y="6" width="16" height="14" rx="3"/><rect x="44" y="28" width="16" height="14" rx="3"/><path d="M20 24h12c4 0 5-11 12-11" stroke-dasharray="3 3"/><path d="M32 24c4 0 5 11 12 11" stroke-dasharray="3 3"/></svg>`,
  };

  const $ = (id) => document.getElementById(id);
  const esc = (s) =>
    String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function fmtBytes(n) {
    let v = Math.max(0, Number(n) || 0);
    const units = ["B", "KB", "MB", "GB", "TB"];
    let idx = 0;
    while (v >= 1024 && idx < units.length - 1) { v /= 1024; idx++; }
    return idx === 0 ? `${Math.round(v)} B` : `${v.toFixed(2)} ${units[idx]}`;
  }

  function fmtRate(bps) {
    let v = Math.max(0, Number(bps) || 0);
    if (v < 1024) return `${Math.round(v)} B/s`;
    const units = ["KB/s", "MB/s", "GB/s"];
    let idx = -1;
    while (v >= 1024 && idx < units.length - 1) { v /= 1024; idx++; }
    return `${v < 100 ? v.toFixed(2) : v.toFixed(1)} ${units[Math.max(0, idx)]}`;
  }

  function fmtUptime(sec) {
    sec = Math.max(0, Number(sec) || 0);
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    return d > 0 ? `${d}天 ${h}小时` : `${h}小时 ${m}分`;
  }

  function splitRateHtml(rateStr) {
    const raw = String(rateStr || "0 B/s").trim();
    const parts = raw.split(/\s+/);
    if (parts.length >= 2) {
      return `<span class="val">${esc(parts[0])}</span><span class="unit">${esc(parts[1])}</span>`;
    }
    return `<span class="val">${esc(raw)}</span>`;
  }

  function toast(msg, kind = "ok") {
    const el = document.createElement("div");
    el.className = `toast ${kind === "err" ? "is-err" : ""}`;
    el.textContent = msg;
    $("toast-container").appendChild(el);
    setTimeout(() => el.remove(), 3200);
  }

  async function copyText(text, btnEl = null) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    if (btnEl) {
      const prev = btnEl.innerHTML;
      btnEl.classList.add("btn-copied");
      btnEl.innerHTML = `${ICO.ok}<span>已复制</span>`;
      setTimeout(() => {
        btnEl.classList.remove("btn-copied");
        btnEl.innerHTML = prev;
      }, 1300);
    }
    toast("已复制到剪贴板");
  }

  async function api(path, options = {}) {
    const opts = {
      method: options.method || "GET",
      credentials: "same-origin",
      headers: { ...(options.headers || {}) },
    };
    if (options.body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(options.body);
    }
    const resp = await fetch(`${BASE}${path}`, opts);
    if (resp.status === 401 && path !== "/api/auth/login") {
      showLogin();
      throw new Error("登录会话已过期，请重新登录");
    }
    const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
    if (!resp.ok || data.ok === false) {
      throw new Error(data.error || data.message || `请求失败 (${resp.status})`);
    }
    return data;
  }

  // ── Theme & Sidebar Rail Controls ──────────────────────────────────────────

  function applyTheme(notify = false) {
    document.documentElement.setAttribute("data-theme", state.theme);
    localStorage.setItem(THEME_KEY, state.theme);
    const ico = state.theme === "dark" ? ICO.sun : ICO.moon;
    if ($("btn-theme")) $("btn-theme").innerHTML = ico;
    if ($("login-theme-toggle")) $("login-theme-toggle").innerHTML = ico;
    if (notify) toast(state.theme === "dark" ? "已切换至深炭外观 (Obsidian Zinc)" : "已切换至浅色外观 (Alabaster)");
  }

  function toggleTheme() {
    state.theme = state.theme === "dark" ? "light" : "dark";
    applyTheme(true);
  }

  function applyRailState() {
    $("app-shell").classList.toggle("rail-collapsed", state.railCollapsed);
    localStorage.setItem(RAIL_KEY, state.railCollapsed ? "1" : "0");
  }

  function openMobileMenu() {
    $("app-sidebar").classList.add("mobile-open");
    $("sidebar-scrim").classList.remove("hidden");
  }

  function closeMobileMenu() {
    $("app-sidebar").classList.remove("mobile-open");
    $("sidebar-scrim").classList.add("hidden");
  }

  // ── Live Oscilloscope SVG Waveform (Pure Math, Zero External Chart Lib) ────

  function smoothPath(pts) {
    if (!pts.length) return "";
    if (pts.length === 1) return `M ${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)}`;
    let d = `M ${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)}`;
    for (let i = 0; i < pts.length - 1; i++) {
      const p0 = pts[i === 0 ? i : i - 1];
      const p1 = pts[i];
      const p2 = pts[i + 1];
      const p3 = pts[i + 2 < pts.length ? i + 2 : i + 1];
      const cp1x = p1[0] + (p2[0] - p0[0]) / 6;
      const cp1y = p1[1] + (p2[1] - p0[1]) / 6;
      const cp2x = p2[0] - (p3[0] - p1[0]) / 6;
      const cp2y = p2[1] - (p3[1] - p1[1]) / 6;
      d += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${p2[0].toFixed(1)} ${p2[1].toFixed(1)}`;
    }
    return d;
  }

  function renderOscilloscopeSvg(history = []) {
    const hist = history.length >= 2 ? history : [{ rx: 0, tx: 0 }, { rx: 0, tx: 0 }];
    const w = 600, h = 144, padLeft = 4, padRight = 72, padY = 12;
    let peak = 16 * 1024;
    hist.forEach((p) => {
      peak = Math.max(peak, Number(p.rx) || 0, Number(p.tx) || 0);
    });
    const maxVal = peak * 1.12;
    const plotW = w - padLeft - padRight;
    const stepX = plotW / Math.max(1, hist.length - 1);

    const mapPts = (key) =>
      hist.map((p, i) => {
        const val = Math.max(0, Number(p[key]) || 0);
        const ratio = Math.min(1, val / maxVal);
        return [padLeft + i * stepX, h - padY - ratio * (h - padY * 2)];
      });

    const rxPts = mapPts("rx");
    const txPts = mapPts("tx");
    const rxLine = smoothPath(rxPts);
    const txLine = smoothPath(txPts);
    const rxArea = `${rxLine} L ${rxPts[rxPts.length - 1][0].toFixed(1)} ${h - padY} L ${rxPts[0][0].toFixed(1)} ${h - padY} Z`;
    const txArea = `${txLine} L ${txPts[txPts.length - 1][0].toFixed(1)} ${h - padY} L ${txPts[0][0].toFixed(1)} ${h - padY} Z`;
    const lastRx = rxPts[rxPts.length - 1];
    const lastTx = txPts[txPts.length - 1];

    const y100 = padY;
    const y66 = Math.round(padY + (h - padY * 2) * 0.34);
    const y33 = Math.round(padY + (h - padY * 2) * 0.67);
    const y0 = h - padY;
    const plotEnd = w - padRight;

    return `
      <svg class="osc-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
        <defs>
          <linearGradient id="rxFillGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="var(--ok)" stop-opacity="0.22"/>
            <stop offset="100%" stop-color="var(--ok)" stop-opacity="0.0"/>
          </linearGradient>
          <linearGradient id="txFillGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="var(--accent)" stop-opacity="0.16"/>
            <stop offset="100%" stop-color="var(--accent)" stop-opacity="0.0"/>
          </linearGradient>
        </defs>
        <line x1="0" y1="${y100}" x2="${plotEnd}" y2="${y100}" stroke="var(--hairline)" stroke-width="0.8"/>
        <line x1="0" y1="${y66}" x2="${plotEnd}" y2="${y66}" stroke="var(--hairline)" stroke-width="0.8" stroke-dasharray="3 4"/>
        <line x1="0" y1="${y33}" x2="${plotEnd}" y2="${y33}" stroke="var(--hairline)" stroke-width="0.8" stroke-dasharray="3 4"/>
        <line x1="0" y1="${y0}" x2="${plotEnd}" y2="${y0}" stroke="var(--rule-strong)" stroke-width="0.9"/>
        <text x="${w - 2}" y="${y100 + 4}" text-anchor="end" fill="var(--ink-muted)" font-family="var(--font-mono)" font-size="9.5">${esc(fmtRate(maxVal))}</text>
        <text x="${w - 2}" y="${y66 + 3}" text-anchor="end" fill="var(--ink-muted)" font-family="var(--font-mono)" font-size="9.5">${esc(fmtRate(maxVal * 0.66))}</text>
        <text x="${w - 2}" y="${y33 + 3}" text-anchor="end" fill="var(--ink-muted)" font-family="var(--font-mono)" font-size="9.5">${esc(fmtRate(maxVal * 0.33))}</text>
        <text x="${w - 2}" y="${y0 + 3}" text-anchor="end" fill="var(--ink-muted)" font-family="var(--font-mono)" font-size="9.5">0 B/s</text>
        <path d="${txArea}" fill="url(#txFillGrad)"/>
        <path d="${rxArea}" fill="url(#rxFillGrad)"/>
        <path d="${txLine}" fill="none" stroke="var(--accent)" stroke-width="1.5" stroke-dasharray="4 3" stroke-linecap="round"/>
        <path d="${rxLine}" fill="none" stroke="var(--ok)" stroke-width="1.85" stroke-linecap="round"/>
        <circle cx="${lastTx[0].toFixed(1)}" cy="${lastTx[1].toFixed(1)}" r="2.6" fill="var(--accent)"/>
        <circle cx="${lastRx[0].toFixed(1)}" cy="${lastRx[1].toFixed(1)}" r="3.2" fill="var(--ok)"/>
      </svg>`;
  }

  function applySpeedSnapshot(sp) {
    if (!sp) return;
    if ($("topbar-rx")) $("topbar-rx").textContent = sp.rx_fmt || "0 B/s";
    if ($("topbar-tx")) $("topbar-tx").textContent = sp.tx_fmt || "0 B/s";

    if (state.page === "overview") {
      if ($("speed-rx-val")) $("speed-rx-val").innerHTML = splitRateHtml(sp.rx_fmt || "0 B/s");
      if ($("speed-tx-val")) $("speed-tx-val").innerHTML = splitRateHtml(sp.tx_fmt || "0 B/s");
      if ($("speed-rx-peak")) $("speed-rx-peak").textContent = sp.peak_rx_fmt || "0 B/s";
      if ($("speed-rx-total")) $("speed-rx-total").textContent = sp.total_rx_fmt || "0 B";
      if ($("speed-tx-peak")) $("speed-tx-peak").textContent = sp.peak_tx_fmt || "0 B/s";
      if ($("speed-tx-total")) $("speed-tx-total").textContent = sp.total_tx_fmt || "0 B";
      if ($("osc-live-readout")) {
        $("osc-live-readout").textContent = `RX ${sp.rx_fmt || "0 B/s"}  |  TX ${sp.tx_fmt || "0 B/s"}`;
      }
      if ($("osc-svg-box")) {
        $("osc-svg-box").innerHTML = renderOscilloscopeSvg(sp.history || []);
      }
    }
  }

  function startSpeedTicker() {
    if (state.speedTimer) clearInterval(state.speedTimer);
    state.speedTimer = setInterval(async () => {
      if ($("app-shell").classList.contains("hidden")) return;
      try {
        const res = await api("/api/net-speed");
        applySpeedSnapshot(res.data);
      } catch {
        // Ignore transient polling hiccup
      }
    }, 2000);
  }

  function updateShellTelemetry(dash) {
    if (!dash) return;
    const s = dash.system || {};
    const sum = dash.summary || {};
    if ($("task-badge")) $("task-badge").textContent = (dash.recent_tasks || []).length;
    if ($("topbar-ram")) $("topbar-ram").textContent = `${Math.round(s.mem_percent || 0)}%`;

    const envParts = [s.country || "HOST", s.bbr_enabled ? "BBR" : s.arch].filter(Boolean);
    if ($("sidebar-env-label")) $("sidebar-env-label").textContent = envParts.join(" · ");

    const sbVer = dash.cores?.["sing-box"]?.current;
    if ($("sidebar-core-ver")) $("sidebar-core-ver").textContent = sbVer ? `Sing-box v${sbVer}` : "Sing-box";

    const cnt = $("nav-proto-count");
    if (cnt) {
      cnt.textContent = sum.protocol_instances || 0;
      cnt.classList.toggle("hidden", !sum.protocol_instances);
    }
    if (dash.net_speed) applySpeedSnapshot(dash.net_speed);
  }

  // ── Modal, QR, Command Palette & Live SSE Task HUD ─────────────────────────

  function openModal(title, bodyHtml, footerHtml = "") {
    $("modal-title").textContent = title;
    $("modal-body").innerHTML = bodyHtml;
    $("modal-footer").innerHTML = footerHtml;
    $("modal-overlay").classList.remove("hidden");
  }

  const activeQrBlobs = new Set();

  function revokeQrBlobs() {
    activeQrBlobs.forEach((u) => URL.revokeObjectURL(u));
    activeQrBlobs.clear();
  }

  async function loadQrIntoImg(imgEl, text) {
    if (!imgEl || !text) return;
    try {
      const resp = await fetch(`${BASE}/api/qr`, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text }),
      });
      if (!resp.ok) return;
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      activeQrBlobs.add(url);
      imgEl.src = url;
    } catch {
      // Ignore transient QR fetch error
    }
  }

  function closeModal() {
    $("modal-overlay").classList.add("hidden");
    $("modal-body").innerHTML = "";
    $("modal-footer").innerHTML = "";
  }

  function showQR(title, link) {
    openModal(
      title,
      `<div class="qr-modal-wrap">
        <div class="qr-surface"><img id="qr-modal-img" alt="QR Code"></div>
        <div class="copy-box" style="width:100%">
          <input type="text" readonly value="${esc(link)}">
          <button type="button" class="btn btn-primary btn-sm" id="qr-copy-btn">${ICO.copy}<span>复制</span></button>
        </div>
      </div>`,
      `<button type="button" class="btn btn-secondary btn-sm" id="qr-close-btn">关闭</button>`
    );
    loadQrIntoImg($("qr-modal-img"), link);
    $("qr-copy-btn").onclick = (e) => copyText(link, e.currentTarget);
    $("qr-close-btn").onclick = closeModal;
  }

  function watchTask(taskId, title = "后台任务") {
    if (state.sse) { state.sse.close(); state.sse = null; }
    $("task-drawer").classList.remove("hidden");
    $("task-drawer-title").textContent = title;
    const st = $("task-drawer-status");
    st.className = "tag tag-accent mono";
    st.textContent = "RUNNING";
    const box = $("task-drawer-logs");
    box.innerHTML = "";

    const es = new EventSource(`${BASE}/api/tasks/${encodeURIComponent(taskId)}/stream`);
    state.sse = es;
    es.addEventListener("log", (ev) => {
      const entry = JSON.parse(ev.data);
      const div = document.createElement("div");
      div.className = `log-${entry.level || "info"}`;
      div.textContent = `[${entry.ts}] ${entry.msg}`;
      box.appendChild(div);
      box.scrollTop = box.scrollHeight;
    });
    es.addEventListener("done", (ev) => {
      const info = JSON.parse(ev.data);
      es.close();
      state.sse = null;
      if (info.status === "success") {
        st.className = "tag tag-ok mono";
        st.textContent = "DONE";
        if (info.result && info.result.protocol && info.result.port) {
          state.inspectedNodeKey = `${info.result.protocol}:${info.result.port}`;
          state.nodeStudioMode = "detail";
        }
        toast(`${title} 已完成`);
      } else {
        st.className = "tag tag-danger mono";
        st.textContent = "FAILED";
        toast(`${title} 失败：${info.error || "未知错误"}`, "err");
      }
      refreshCurrentPage();
    });
    es.onerror = () => { es.close(); state.sse = null; };
  }

  async function showTasksModal() {
    const res = await api("/api/tasks");
    const tasks = res.data || [];
    if ($("task-badge")) $("task-badge").textContent = tasks.length;
    const rows = tasks.length
      ? tasks.map((t) => `
        <tr>
          <td>
            <div style="font-weight:500">${esc(t.title)}</div>
            <div class="muted mono" style="font-size:11px">${esc(t.created_at)}</div>
          </td>
          <td><span class="tag mono ${t.status === "success" ? "tag-ok" : t.status === "failed" ? "tag-danger" : "tag-accent"}">${esc(String(t.status).toUpperCase())}</span></td>
          <td><button type="button" class="btn btn-secondary btn-xs" data-watch="${esc(t.id)}" data-title="${esc(t.title)}">查看日志</button></td>
        </tr>`).join("")
      : `<tr><td colspan="3" style="text-align:center;padding:24px" class="muted">暂无后台任务记录</td></tr>`;

    openModal(
      "后台任务队列",
      `<div class="table-wrap"><table><thead><tr><th>任务</th><th>状态</th><th>操作</th></tr></thead><tbody>${rows}</tbody></table></div>`,
      `<button type="button" class="btn btn-secondary btn-sm" id="tasks-close-btn">关闭</button>`
    );
    $("tasks-close-btn").onclick = closeModal;
    document.querySelectorAll("[data-watch]").forEach((b) => {
      b.onclick = () => { closeModal(); watchTask(b.dataset.watch, b.dataset.title); };
    });
  }

  function openCommandPalette() {
    const actions = [
      { label: "快速部署 VLESS + Reality 节点", tag: "DEPLOY", run: () => openDeployDrawer("vless") },
      { label: "快速部署 落地专用协议 (SS2022 / SOCKS5 / HTTP)", tag: "LANDING", run: () => openDeployDrawer("ss2022") },
      { label: "跳转：总览与实时网络遥测", tag: "NAV", run: () => navigate("overview") },
      { label: "跳转：节点工坊与协议编排", tag: "NAV", run: () => navigate("nodes") },
      { label: "跳转：用户配额与订阅分发", tag: "NAV", run: () => navigate("access") },
      { label: "跳转：分流矩阵、链式落地与负载均衡", tag: "NAV", run: () => navigate("routing") },
      { label: "跳转：核心引擎、BBR 加速与 TLS 证书", tag: "NAV", run: () => navigate("engine") },
      { label: "跳转：实时日志终端与面板安全设置", tag: "NAV", run: () => navigate("console") },
      { label: "查看后台任务队列", tag: "TASKS", run: () => showTasksModal() },
      { label: "切换外观主题 (深炭 Obsidian / 浅色 Alabaster)", tag: "THEME", run: () => toggleTheme() },
    ];

    const renderList = (q = "") => {
      const box = $("cmdk-list");
      const filtered = actions.filter((a) => !q || a.label.toLowerCase().includes(q.toLowerCase()));
      box.innerHTML = filtered.length
        ? filtered.map((a, idx) => `
            <button type="button" class="cmdk-item" data-cmdk="${idx}">
              <span>${esc(a.label)}</span>
              <span class="tag mono">${esc(a.tag)}</span>
            </button>`).join("")
        : `<div class="muted" style="padding:18px;text-align:center;font-size:12.5px">无匹配指令</div>`;
      box.querySelectorAll("[data-cmdk]").forEach((b) => {
        b.onclick = () => { closeModal(); filtered[Number(b.dataset.cmdk)].run(); };
      });
    };

    openModal(
      "快捷指令面板",
      `<div class="field"><input id="cmdk-input" type="text" placeholder="搜索页面、节点部署或系统操作..." autocomplete="off"></div><div id="cmdk-list" class="cmdk-list"></div>`,
      `<button type="button" class="btn btn-secondary btn-sm" id="cmdk-close-btn">关闭</button>`
    );
    $("cmdk-close-btn").onclick = closeModal;
    renderList("");
    $("cmdk-input").focus();
    $("cmdk-input").oninput = (e) => renderList(e.target.value.trim());
  }

  // ── Protocol Composer (Shared between Slide-Over Drawer & Node Studio) ─────

  async function ensureCatalog() {
    if (!state.catalog) state.catalog = (await api("/api/protocols/catalog")).data;
    return state.catalog;
  }

  function closeDeployDrawer() {
    $("deploy-drawer").classList.add("hidden");
    $("deploy-backdrop").classList.add("hidden");
  }

  async function openDeployDrawer(initialProto = "") {
    if (initialProto) state.selectedProto = initialProto;
    $("deploy-backdrop").classList.remove("hidden");
    $("deploy-drawer").classList.remove("hidden");
    await renderProtocolComposerInto($("deploy-drawer-body"), true);
  }

  async function renderProtocolComposerInto(container, isDrawer = false) {
    if (!container) return;
    const cat = await ensureCatalog();
    const vlessGroup = cat.protocols.filter((p) => !p.landing);
    const landingGroup = cat.protocols.filter((p) => p.landing);

    const meta = cat.protocols.find((p) => p.id === state.selectedProto) || cat.protocols[0];
    state.selectedProto = meta.id;
    const def = (await api(`/api/protocols/defaults/${encodeURIComponent(meta.id)}`)).data;

    const fieldLabels = {
      port: "监听端口 (随机 >= 20000)",
      sni: "伪装域名 (SNI)",
      uuid: "用户 UUID",
      password: "连接密码",
      private_key: "Reality 私钥",
      public_key: "Reality 公钥",
      short_id: "Short ID",
      path: "传输路径 (Path)",
      host: "自定义 Host 头 (可选)",
      method: "加密算法",
      username: "认证用户名",
      auth_mode: "认证方式",
      listen_addr: "监听地址 (留空双栈全局)",
    };

    const renderTile = (p) => `
      <button type="button" class="proto-tile ${p.id === meta.id ? "selected" : ""}" data-pick-proto="${esc(p.id)}">
        <div class="proto-tile-head">
          <span>${esc(p.short || p.name)}</span>
          <span class="tag mono ${p.core === "singbox" ? "tag-accent" : ""}">${p.core === "singbox" ? "SB" : "XRAY"}</span>
        </div>
        <div class="proto-tile-desc">${esc(p.transport)}</div>
      </button>`;

    const fieldsHtml = (meta.fields || []).map((f) => {
      const val = def[f] ?? "";
      const wide = ["uuid", "private_key", "public_key", "password", "listen_addr"].includes(f);
      if (f === "method") {
        const list = meta.id.includes("ss2022") ? cat.ss2022_methods : cat.ss_legacy_methods;
        return `<div class="field ${wide ? "full" : ""}"><label>${esc(fieldLabels[f])}</label><select name="${f}">${list.map((m) => `<option value="${esc(m)}" ${m === val ? "selected" : ""}>${esc(m)}</option>`).join("")}</select></div>`;
      }
      if (f === "auth_mode") {
        return `<div class="field"><label>${esc(fieldLabels[f])}</label><select name="${f}"><option value="password" selected>账号密码认证</option><option value="noauth">无认证 (仅限本机 127.0.0.1 / 内网监听)</option></select></div>`;
      }
      return `<div class="field ${wide ? "full" : ""}"><label>${esc(fieldLabels[f] || f)}</label><input name="${f}" class="mono" value="${esc(val)}" placeholder="自动生成或手动填写"></div>`;
    }).join("");

    container.innerHTML = `
      <div class="panel-head" style="margin-bottom:14px">
        <div class="panel-title">${ICO.cube}<span>部署新协议</span></div>
        <button type="button" class="btn btn-secondary btn-xs" data-regen-proto="1">${ICO.refresh}<span>随机端口与密钥</span></button>
      </div>

      <div class="composer-group-label mono">VLESS 主力系列</div>
      <div class="proto-grid-vless">${vlessGroup.map(renderTile).join("")}</div>

      <div class="composer-group-label mono">落地机专用系列</div>
      <div class="proto-grid-landing">${landingGroup.map(renderTile).join("")}</div>

      <div class="hairline-top">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:12px">
          <div>
            <div style="font-weight:600;font-size:13.5px">${esc(meta.name)}</div>
            <div class="muted" style="font-size:11.5px;margin-top:2px">${esc(meta.description)}</div>
          </div>
          <span class="tag tag-accent mono">${esc(meta.core.toUpperCase())} :${esc(def.port)}</span>
        </div>

        <form class="form-grid" data-composer-form="1">
          ${fieldsHtml}
          <div class="field full" style="margin-top:4px">
            <button type="submit" class="btn btn-primary btn-lg btn-block">部署 ${esc(meta.short || meta.name)} 实例</button>
          </div>
        </form>
        ${meta.landing ? `<div class="banner" style="margin-top:12px">落地节点部署完成后，可复制分享链接到中转机的「分流矩阵」串联为多跳出口。</div>` : ""}
      </div>
    `;

    container.querySelectorAll("[data-pick-proto]").forEach((b) => {
      b.onclick = () => {
        state.selectedProto = b.dataset.pickProto;
        renderProtocolComposerInto(container, isDrawer);
      };
    });
    container.querySelector("[data-regen-proto]").onclick = () => renderProtocolComposerInto(container, isDrawer);
    container.querySelector("[data-composer-form]").onsubmit = async (e) => {
      e.preventDefault();
      const body = { protocol: meta.id, ...Object.fromEntries(new FormData(e.target).entries()) };
      try {
        const r = await api("/api/protocols/install", { method: "POST", body });
        if (isDrawer) closeDeployDrawer();
        watchTask(r.task_id, `部署 ${meta.name}`);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // WORKSPACE 1: OVERVIEW & REAL-TIME TELEMETRY (8/4 Hero + 7/5 Operational)
  // ═══════════════════════════════════════════════════════════════════════════

  function renderResourceBar(label, pct, detail) {
    const p = Math.max(0, Math.min(100, Math.round(Number(pct) || 0)));
    const cls = p >= 88 ? "danger" : p >= 72 ? "warn" : "";
    return `
      <div class="resource-item">
        <div class="resource-head">
          <span class="secondary">${esc(label)}</span>
          <span class="mono">${esc(detail)} <strong>(${p}%)</strong></span>
        </div>
        <div class="resource-track">
          <div class="resource-fill ${cls}" style="width:${Math.max(2, p)}%"></div>
        </div>
      </div>`;
  }

  async function renderOverviewWorkspace() {
    const [dRes, pRes, subRes, rRes, certRes] = await Promise.all([
      api("/api/dashboard"),
      api("/api/protocols"),
      api("/api/subscriptions"),
      api("/api/routing"),
      api("/api/certs"),
    ]);
    const d = dRes.data;
    const protos = pRes.data || [];
    const sub = subRes.data || {};
    const routing = rRes.data || {};
    const cert = certRes.data || {};
    updateShellTelemetry(d);

    const s = d.system || {};
    const sum = d.summary || {};
    const sp = d.net_speed || {};

    const flatNodes = [];
    protos.forEach((p) => {
      (p.instances || []).forEach((inst) => {
        flatNodes.push({
          proto: p.protocol,
          name: p.name,
          short: p.short,
          core: p.core,
          active: p.service_active,
          port: inst.port,
          link: inst.share_link,
        });
      });
    });

    const inboundHtml = flatNodes.length
      ? flatNodes.slice(0, 5).map((n) => `
          <div class="flow-item" data-inspect-node="${esc(`${n.proto}:${n.port}`)}">
            <div style="display:flex;align-items:center;gap:9px;min-width:0">
              <span class="pulse-dot ${n.active ? "is-ok" : "is-danger"}"></span>
              <div style="min-width:0">
                <div style="font-weight:600;font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(n.short || n.name)}</div>
                <div class="muted mono" style="font-size:11px">${esc(n.core.toUpperCase())} · :${esc(n.port)}</div>
              </div>
            </div>
            <div class="flow-item-actions" data-stop="1">
              ${n.link ? `<button type="button" class="icon-btn icon-btn-sm" data-q-qr="${esc(n.link)}" data-q-title="${esc(n.name)} :${esc(n.port)}" title="查看二维码">${ICO.qr}</button>` : ""}
              ${n.link ? `<button type="button" class="icon-btn icon-btn-sm" data-q-copy="${esc(n.link)}" title="复制节点链接">${ICO.copy}</button>` : ""}
            </div>
          </div>`).join("")
      : `<div class="empty-composed" style="padding:20px 14px">
           ${ICO.emptyNodes}
           <p>尚未部署入站协议</p>
           <button type="button" class="btn btn-primary btn-xs" id="ov-empty-deploy">${ICO.plus}<span>部署首个节点</span></button>
         </div>`;

    const outbounds = [
      { title: "Direct 默认直连", sub: `IP 策略: ${routing.direct_ip_version || "as_is"}`, tag: "DIRECT", accent: false },
      { title: "Cloudflare WARP", sub: `${routing.warp?.mode || "disabled"} (${routing.warp?.status || "disabled"})`, tag: "WARP", accent: routing.warp?.status === "active" },
      ...(routing.chain_nodes || []).slice(0, 3).map((c) => ({
        title: c.name,
        sub: `${c.type.toUpperCase()} · ${c.server}:${c.port}`,
        tag: "CHAIN",
        accent: true,
      })),
    ];

    const cpuLoadPct = Math.min(100, Math.round(((Number((s.load_avg || [0])[0]) || 0) / Math.max(1, Number(s.cpu_cores) || 1)) * 100));

    const daemonsHtml = (d.services || []).length
      ? (d.services || []).map((sv) => `
          <div class="daemon-row">
            <div class="daemon-meta">
              <span class="pulse-dot ${sv.active ? "is-ok" : "is-danger"}"></span>
              <div style="min-width:0">
                <div class="daemon-name mono">${esc(sv.name)}</div>
                <div class="daemon-desc">${esc(sv.description)}</div>
              </div>
            </div>
            <div class="row-inline">
              <button type="button" class="btn btn-secondary btn-xs" data-svc-restart="${esc(sv.name)}">重启</button>
              <button type="button" class="btn btn-secondary btn-xs" data-goto-log="${sv.name.includes("web") ? "panel" : (sv.name.includes("reality") ? "xray-error" : "singbox")}">日志</button>
            </div>
          </div>`).join("")
      : `<div class="muted" style="font-size:12.5px;padding:8px 0">部署节点后自动托管 vless-singbox 服务</div>`;

    $("page-content").innerHTML = `
      <!-- Row 1: 8-Col Live Host Telemetry + 4-Col Client Provisioning & Resources -->
      <div class="bento-8-4 reveal">
        <section class="panel" style="display:flex;flex-direction:column;justify-content:space-between">
          <div>
            <div class="panel-head">
              <div class="panel-title">
                <span class="pulse-dot is-ok"></span>
                <span>主机实时网络遥测</span>
                <span class="tag mono">2s POLLING</span>
              </div>
              <span class="muted mono" style="font-size:11px">物理网卡总吞吐 · 已排除回环与隧道</span>
            </div>

            <div class="speed-cards-row">
              <div class="speed-card">
                <div class="speed-card-top">
                  <span class="speed-dir rx mono">${ICO.down}<span>实时下行 (RX)</span></span>
                  <span class="tag tag-ok mono">LIVE</span>
                </div>
                <div id="speed-rx-val" class="speed-readout">${splitRateHtml(sp.rx_fmt || "0 B/s")}</div>
                <div class="speed-foot mono">
                  <span>峰值 <strong id="speed-rx-peak">${esc(sp.peak_rx_fmt || "0 B/s")}</strong></span>
                  <span>累计 <strong id="speed-rx-total">${esc(sp.total_rx_fmt || "0 B")}</strong></span>
                </div>
              </div>

              <div class="speed-card">
                <div class="speed-card-top">
                  <span class="speed-dir tx mono">${ICO.up}<span>实时上行 (TX)</span></span>
                  <span class="tag tag-accent mono">LIVE</span>
                </div>
                <div id="speed-tx-val" class="speed-readout">${splitRateHtml(sp.tx_fmt || "0 B/s")}</div>
                <div class="speed-foot mono">
                  <span>峰值 <strong id="speed-tx-peak">${esc(sp.peak_tx_fmt || "0 B/s")}</strong></span>
                  <span>累计 <strong id="speed-tx-total">${esc(sp.total_tx_fmt || "0 B")}</strong></span>
                </div>
              </div>
            </div>

            <div class="oscilloscope-box">
              <div class="osc-legend mono">
                <div class="row-inline" style="gap:14px">
                  <span class="osc-key"><i class="osc-swatch rx"></i>下行速率 RX</span>
                  <span class="osc-key"><i class="osc-swatch tx"></i>上行速率 TX</span>
                </div>
                <span id="osc-live-readout" style="color:var(--accent)">RX ${esc(sp.rx_fmt || "0 B/s")}  |  TX ${esc(sp.tx_fmt || "0 B/s")}</span>
              </div>
              <div id="osc-svg-box" class="osc-svg-wrap">${renderOscilloscopeSvg(sp.history || [])}</div>
              <div class="osc-axis mono">
                <span>-48s</span>
                <span>-32s</span>
                <span>-16s</span>
                <span style="color:var(--accent)">NOW</span>
              </div>
            </div>
          </div>

          <div class="telemetry-strip mono">
            <span>系统 ${esc(s.os || "Linux")} · 运行 ${esc(fmtUptime(s.uptime_sec))}</span>
            <span class="tag ${s.bbr_enabled ? "tag-accent" : ""}">${s.bbr_enabled ? "BBR + FQ 已启用" : "BBR 未启用"}</span>
          </div>
        </section>

        <section class="panel" style="display:flex;flex-direction:column;justify-content:space-between;gap:16px">
          <div>
            <div class="panel-head">
              <div class="panel-title">${ICO.link}<span>客户端订阅速取</span></div>
              <span class="tag mono">${sub.node_count || 0} 节点</span>
            </div>
            <div class="sub-quick-list">
              <div class="sub-quick-row">
                <div class="sub-quick-left">
                  <span class="sub-code-badge mono">V2</span>
                  <div>
                    <div class="sub-quick-name">V2Ray / Shadowrocket</div>
                    <div class="sub-quick-desc mono">Base64 通用订阅</div>
                  </div>
                </div>
                <div class="row-inline" style="gap:6px">
                  <button type="button" class="icon-btn icon-btn-sm" data-q-qr="${esc(sub.urls?.v2ray || "")}" data-q-title="V2Ray 通用订阅" title="二维码">${ICO.qr}</button>
                  <button type="button" class="icon-btn icon-btn-sm" data-q-copy="${esc(sub.urls?.v2ray || "")}" title="复制订阅">${ICO.copy}</button>
                </div>
              </div>

              <div class="sub-quick-row">
                <div class="sub-quick-left">
                  <span class="sub-code-badge mono">CM</span>
                  <div>
                    <div class="sub-quick-name">Clash / Mihomo</div>
                    <div class="sub-quick-desc mono">YAML 托管配置</div>
                  </div>
                </div>
                <div class="row-inline" style="gap:6px">
                  <button type="button" class="icon-btn icon-btn-sm" data-q-qr="${esc(sub.urls?.clash || "")}" data-q-title="Clash / Mihomo 订阅" title="二维码">${ICO.qr}</button>
                  <button type="button" class="icon-btn icon-btn-sm" data-q-copy="${esc(sub.urls?.clash || "")}" title="复制订阅">${ICO.copy}</button>
                </div>
              </div>

              <div class="sub-quick-row">
                <div class="sub-quick-left">
                  <span class="sub-code-badge mono">SG</span>
                  <div>
                    <div class="sub-quick-name">Surge 托管</div>
                    <div class="sub-quick-desc mono">Conf 策略规则</div>
                  </div>
                </div>
                <div class="row-inline" style="gap:6px">
                  <button type="button" class="icon-btn icon-btn-sm" data-q-qr="${esc(sub.urls?.surge || "")}" data-q-title="Surge 托管订阅" title="二维码">${ICO.qr}</button>
                  <button type="button" class="icon-btn icon-btn-sm" data-q-copy="${esc(sub.urls?.surge || "")}" title="复制订阅">${ICO.copy}</button>
                </div>
              </div>
            </div>
          </div>

          <div class="hairline-top" style="margin-top:0">
            <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:12px">
              <span class="section-kicker mono" style="margin:0">SYSTEM HARDWARE LOAD</span>
              <span class="muted mono" style="font-size:11px">${s.cpu_cores || 1} vCPU · Load ${(s.load_avg || [0])[0]}</span>
            </div>
            <div class="resource-list">
              ${renderResourceBar("CPU 负载", cpuLoadPct, `${(s.load_avg || [0])[0]} / ${s.cpu_cores || 1}核`)}
              ${renderResourceBar("物理内存", s.mem_percent || 0, `${fmtBytes(s.mem_used)} / ${fmtBytes(s.mem_total)}`)}
              ${renderResourceBar("磁盘存储", s.disk_percent || 0, `${fmtBytes(s.disk_used)} / ${fmtBytes(s.disk_total)}`)}
            </div>
          </div>
        </section>
      </div>

      <!-- Row 2: 7-Col Inbound-to-Outbound Flow + 5-Col Daemons & Host Spec -->
      <div class="bento-7-5 reveal" style="--stagger:1">
        <section class="panel">
          <div class="panel-head">
            <div class="panel-title">${ICO.route}<span>入站至出站流量路由拓扑</span></div>
            <div class="row-inline">
              <button type="button" class="btn btn-secondary btn-xs" data-nav="nodes">节点工坊</button>
              <button type="button" class="btn btn-secondary btn-xs" data-nav="routing">分流矩阵</button>
            </div>
          </div>

          <div class="flow-grid">
            <div class="flow-col">
              <div class="flow-col-head mono"><span>1. 入站协议</span><span>${flatNodes.length} 实例</span></div>
              ${inboundHtml}
            </div>

            <div class="flow-hub">
              <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
                <div style="display:flex;align-items:center;gap:8px">
                  <span style="color:var(--accent)">${ICO.cube}</span>
                  <div>
                    <div class="section-kicker mono" style="margin:0;color:var(--accent)">ENGINE CORE</div>
                    <strong style="font-size:14px">Sing-box 调度中枢</strong>
                  </div>
                </div>
                <span class="tag tag-accent mono">v${esc(d.cores?.["sing-box"]?.current || "-")}</span>
              </div>
              <div class="hub-stats">
                <div class="hub-stat"><b>${sum.protocol_instances || 0}</b><span>监听端口</span></div>
                <div class="hub-stat"><b>${sum.users_active || 0}/${sum.users_total || 0}</b><span>活跃用户</span></div>
                <div class="hub-stat"><b>${sum.routing_rules || 0}</b><span>分流规则</span></div>
              </div>
              <div style="display:flex;align-items:center;justify-content:space-between;font-size:11.5px;color:var(--ink-muted)" class="mono">
                <span>月度累计用户流量</span>
                <strong style="color:var(--ink)">${esc(sum.traffic_used_fmt || "0 B")}</strong>
              </div>
            </div>

            <div class="flow-col">
              <div class="flow-col-head mono"><span>3. 智能出站</span><span>${outbounds.length} 通道</span></div>
              ${outbounds.map((o) => `
                <div class="flow-item" data-nav="routing">
                  <div style="min-width:0">
                    <div style="font-weight:600;font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(o.title)}</div>
                    <div class="muted mono" style="font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(o.sub)}</div>
                  </div>
                  <span class="tag mono ${o.accent ? "tag-accent" : ""}">${esc(o.tag)}</span>
                </div>`).join("")}
            </div>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <div class="panel-title">${ICO.server}<span>守护进程与主机规格</span></div>
            <span class="tag mono ${sum.services_running === sum.services_total && sum.services_total > 0 ? "tag-ok" : ""}">${sum.services_running || 0}/${sum.services_total || 0} ACTIVE</span>
          </div>

          <div class="daemon-list">${daemonsHtml}</div>

          <div class="hairline-top">
            <div class="section-kicker mono" style="margin-bottom:6px">HOST SPECIFICATION</div>
            <div class="kv-list">
              <div class="kv-row"><span>操作系统</span><span class="mono">${esc(s.os || "Linux")} (${esc(s.arch || "-")})</span></div>
              <div class="kv-row"><span>公网 IPv4</span><span class="mono">${s.ipv4 ? `${esc(s.ipv4)}${s.ipv4_is_nat ? " (NAT)" : ""}` : "未分配"}</span></div>
              <div class="kv-row"><span>公网 IPv6</span><span class="mono">${esc(s.ipv6 || "未分配")}</span></div>
              <div class="kv-row"><span>TLS 证书</span><span class="mono">${cert.exists ? esc(cert.domain || "自签证书就绪") : "未配置"}</span></div>
            </div>
          </div>
        </section>
      </div>
    `;

    bindOverviewEvents();
  }

  function bindOverviewEvents() {
    if ($("ov-empty-deploy")) $("ov-empty-deploy").onclick = () => openDeployDrawer("vless");
    document.querySelectorAll("[data-stop]").forEach((el) => {
      el.onclick = (e) => e.stopPropagation();
    });
    document.querySelectorAll("[data-nav]").forEach((el) => {
      el.onclick = () => navigate(el.dataset.nav);
    });
    document.querySelectorAll("[data-inspect-node]").forEach((el) => {
      el.onclick = () => {
        state.inspectedNodeKey = el.dataset.inspectNode;
        state.nodeStudioMode = "detail";
        navigate("nodes");
      };
    });
    document.querySelectorAll("[data-q-copy]").forEach((b) => {
      b.onclick = (e) => copyText(b.dataset.qCopy, e.currentTarget);
    });
    document.querySelectorAll("[data-q-qr]").forEach((b) => {
      b.onclick = () => showQR(b.dataset.qTitle, b.dataset.qQr);
    });
    document.querySelectorAll("[data-svc-restart]").forEach((b) => {
      b.onclick = async () => {
        try {
          const r = await api("/api/services/action", { method: "POST", body: { service: b.dataset.svcRestart, action: "restart" } });
          toast(r.message || "服务已重启");
          refreshCurrentPage();
        } catch (err) { toast(err.message, "err"); }
      };
    });
    document.querySelectorAll("[data-goto-log]").forEach((b) => {
      b.onclick = () => {
        state.lastLogSource = b.dataset.gotoLog;
        navigate("console");
      };
    });
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // WORKSPACE 2: NODE STUDIO (7/5 Split: Deployed Nodes + Inspector / Composer)
  // ═══════════════════════════════════════════════════════════════════════════

  function formatTlsModeLabel(tlsMode) {
    if (tlsMode === "reality") return "Reality (uTLS Vision)";
    if (tlsMode === "acme_tls") return "TLS (Let's Encrypt 正式证书)";
    if (tlsMode === "self_signed_tls") return "TLS (本地自签证书)";
    return "无 TLS (明文 / 内层加密)";
  }

  function buildNodeSpecRows(p, inst) {
    const proto = p.protocol;
    const rows = [
      { label: "连接地址", key: "Address", val: inst.connect_host || "-" },
      { label: "监听端口", key: "Port", val: String(inst.port || "") },
      { label: "协议类型", key: "Protocol", val: `${p.name} (${proto})` },
      { label: "运行内核", key: "Engine", val: `${String(p.core || "").toUpperCase()} (${p.service})` },
    ];

    if (inst.uuid) rows.push({ label: "用户凭证", key: "UUID", val: inst.uuid });
    if (proto === "vless" || proto === "vless-vision") {
      rows.push({ label: "流控模式", key: "Flow", val: "xtls-rprx-vision" });
    }
    rows.push({ label: "传输安全", key: "Security", val: formatTlsModeLabel(inst.tls_mode) });
    if (inst.sni) rows.push({ label: "伪装域名", key: "SNI / ServerName", val: inst.sni });
    if (inst.public_key) rows.push({ label: "Reality 公钥", key: "Public Key (pbk)", val: inst.public_key });
    if (proto === "vless" || proto === "vless-xhttp") {
      rows.push({ label: "Short ID", key: "sid", val: inst.short_id || "(空)" });
      rows.push({ label: "客户端指纹", key: "uTLS Fingerprint", val: "chrome" });
    }
    if (proto === "vless-ws" || proto === "vless-ws-notls") {
      rows.push({ label: "传输协议", key: "Network", val: "ws (WebSocket)" });
      rows.push({ label: "WebSocket 路径", key: "Path", val: inst.path || "/" });
      if (inst.host || inst.sni) rows.push({ label: "伪装 Host 头", key: "Host", val: inst.host || inst.sni });
    } else if (proto === "vless-xhttp") {
      rows.push({ label: "传输协议", key: "Network", val: "xhttp (SplitHTTP · auto)" });
      rows.push({ label: "XHTTP 路径", key: "Path", val: inst.path || "/" });
    } else if (proto === "vless" || proto === "vless-vision") {
      rows.push({ label: "传输协议", key: "Network", val: "tcp" });
    }

    if (inst.method) rows.push({ label: "加密算法", key: "Cipher Method", val: inst.method });
    if (inst.auth_mode) {
      rows.push({ label: "认证模式", key: "Auth Mode", val: inst.auth_mode === "noauth" ? "无认证 (仅内网/回环)" : "账号密码认证" });
    }
    if (inst.username && inst.auth_mode !== "noauth") {
      rows.push({ label: "认证账号", key: "Username", val: inst.username });
    }
    if (inst.password && inst.auth_mode !== "noauth") {
      rows.push({ label: "连接密码", key: "Password", val: inst.password });
    }
    if ("listen_addr" in inst) {
      rows.push({ label: "绑定监听地址", key: "Listen IP", val: inst.listen_addr || "0.0.0.0 / :: (双栈全局)" });
    }
    rows.push({ label: "UDP 转发", key: "UDP Relay", val: p.udp ? "已启用 (TCP + UDP)" : "仅 TCP" });
    return rows;
  }

  function renderWorkbenchTabsHtml(totalInst, selectedEntry, activeMode) {
    const badge = selectedEntry ? `:${selectedEntry.inst.port}` : "";
    const isDetailSide = activeMode === "detail" || activeMode === "edit";
    return `
      <div class="workbench-tabs" role="tablist" aria-label="节点工坊操作面板">
        <button type="button" class="workbench-tab ${isDetailSide ? "is-active" : ""}" data-wb-tab="detail" ${totalInst === 0 ? "disabled" : ""}>
          ${ICO.detail}
          <span>节点详情</span>
          ${badge ? `<span class="tag tag-accent mono">${esc(badge)}</span>` : ""}
        </button>
        <button type="button" class="workbench-tab ${activeMode === "create" ? "is-active" : ""}" data-wb-tab="create">
          ${ICO.plus}
          <span>新增节点</span>
        </button>
      </div>`;
  }

  function renderNodeInspectorInto(container, entry, totalInst) {
    const { p, inst } = entry;
    const specRows = buildNodeSpecRows(p, inst);
    const fmtTabs = [
      { id: "uri", label: "分享链接 & 二维码" },
      ...(inst.clash_snippet ? [{ id: "clash", label: "Clash / Mihomo" }] : []),
      ...(inst.client_json_snippet ? [{ id: "json", label: inst.client_json_label?.includes("Xray") ? "Xray JSON" : "Sing-box JSON" }] : []),
      ...(inst.surge_snippet ? [{ id: "surge", label: "Surge" }] : []),
    ];
    if (!fmtTabs.some((t) => t.id === state.detailFormatTab)) {
      state.detailFormatTab = "uri";
    }

    let snippetBody = "";
    if (state.detailFormatTab === "uri") {
      snippetBody = `
        <div class="inline-qr-box" style="margin-top:0">
          ${inst.share_link ? `<div class="qr-surface"><img data-qr-src="${esc(inst.share_link)}" alt="Node QR"></div>` : ""}
          <div style="flex:1;min-width:190px;display:flex;flex-direction:column;gap:8px">
            <div class="section-kicker mono" style="margin:0;color:var(--accent)">SHARE URI</div>
            <div class="uri-full-box">${esc(inst.share_link || "暂无分享链接")}</div>
            <div class="row-inline">
              ${inst.share_link ? `<button type="button" class="btn btn-primary btn-xs" data-ins-copy="${esc(inst.share_link)}">${ICO.copy}<span>复制分享链接</span></button>` : ""}
              ${inst.share_link ? `<button type="button" class="btn btn-secondary btn-xs" data-pop-qr="${esc(inst.share_link)}" data-pop-title="${esc(p.name)} :${esc(inst.port)}">${ICO.qr}<span>放大二维码</span></button>` : ""}
            </div>
          </div>
        </div>`;
    } else if (state.detailFormatTab === "clash") {
      snippetBody = `
        <div style="display:flex;flex-direction:column;gap:8px">
          <pre class="snippet-code-box">${esc(inst.clash_snippet)}</pre>
          <div style="display:flex;justify-content:flex-end">
            <button type="button" class="btn btn-primary btn-xs" data-ins-copy="${esc(inst.clash_snippet)}">${ICO.copy}<span>复制 Clash YAML 节点片段</span></button>
          </div>
        </div>`;
    } else if (state.detailFormatTab === "json") {
      snippetBody = `
        <div style="display:flex;flex-direction:column;gap:8px">
          <pre class="snippet-code-box">${esc(inst.client_json_snippet)}</pre>
          <div style="display:flex;justify-content:flex-end">
            <button type="button" class="btn btn-primary btn-xs" data-ins-copy="${esc(inst.client_json_snippet)}">${ICO.copy}<span>复制 ${esc(inst.client_json_label || "JSON")}</span></button>
          </div>
        </div>`;
    } else if (state.detailFormatTab === "surge") {
      snippetBody = `
        <div style="display:flex;flex-direction:column;gap:8px">
          <pre class="snippet-code-box">${esc(inst.surge_snippet)}</pre>
          <div style="display:flex;justify-content:flex-end">
            <button type="button" class="btn btn-primary btn-xs" data-ins-copy="${esc(inst.surge_snippet)}">${ICO.copy}<span>复制 Surge 节点行</span></button>
          </div>
        </div>`;
    }

    const usersPreview = inst.users_preview || [];
    const usersSection = p.multiuser
      ? `
        <div class="inspector-section-title">
          <span>关联多用户通行证 (${usersPreview.length})</span>
          <button type="button" class="btn btn-secondary btn-xs" id="btn-ins-goto-users">${ICO.users}<span>管理用户</span></button>
        </div>
        ${usersPreview.length
          ? `<div class="inspector-user-list">
              ${usersPreview.map((u) => `
                <div class="inspector-user-row">
                  <div class="row-inline" style="gap:8px;min-width:0">
                    <span class="pulse-dot ${u.enabled ? "is-ok" : "is-danger"}"></span>
                    <strong class="mono" style="font-size:12px">${esc(u.name)}</strong>
                    <span class="muted mono" style="font-size:11px">${esc(u.used_fmt)} / ${esc(u.quota_fmt)}</span>
                  </div>
                  ${u.share_link ? `<button type="button" class="btn btn-secondary btn-xs" data-ins-copy="${esc(u.share_link)}">${ICO.copy}<span>链接</span></button>` : ""}
                </div>`).join("")}
             </div>`
          : `<div class="muted" style="font-size:12px;padding:8px 10px;border:1px dashed var(--hairline);border-radius:var(--radius-sm)">当前仅使用节点默认主 UUID；如需按人分配独立流量配额，可前往「用户与订阅」签发子用户。</div>`
        }`
      : "";

    const plainSheet = [
      `[${p.name} · :${inst.port}]`,
      ...specRows.map((r) => `${r.label} (${r.key}): ${r.val}`),
      ...(inst.share_link ? [`分享链接: ${inst.share_link}`] : []),
    ].join("\n");

    container.innerHTML = `
      ${renderWorkbenchTabsHtml(totalInst, entry, "detail")}

      <div class="inspector-hero">
        <div class="inspector-hero-top">
          <div>
            <div class="row-inline" style="gap:7px;margin-bottom:4px">
              <strong style="font-size:15px">${esc(p.name)}</strong>
              <span class="tag mono ${p.core === "singbox" ? "tag-accent" : ""}">${esc(p.core.toUpperCase())}</span>
              <span class="tag mono ${p.service_active ? "tag-ok" : "tag-danger"}">${p.service_active ? "ACTIVE" : "STOPPED"}</span>
            </div>
            <div class="muted mono" style="font-size:11.5px">${esc(inst.connect_host || "-")} : ${esc(inst.port)} · ${esc(p.transport)}</div>
          </div>
          <span class="port-hero"><small>PORT</small>${esc(inst.port)}</span>
        </div>
        <div class="inspector-actions">
          <button type="button" class="btn btn-primary btn-xs" id="btn-ins-edit">${ICO.edit}<span>编辑节点参数</span></button>
          <button type="button" class="btn btn-secondary btn-xs" id="btn-ins-copy-sheet">${ICO.copy}<span>复制参数清单</span></button>
          ${inst.share_link ? `<button type="button" class="btn btn-secondary btn-xs" data-pop-qr="${esc(inst.share_link)}" data-pop-title="${esc(p.name)} :${esc(inst.port)}">${ICO.qr}<span>二维码</span></button>` : ""}
        </div>
      </div>

      <div class="inspector-section-title">
        <span>核心连接参数明细</span>
        <span class="mono">SPECIFICATION</span>
      </div>
      <div class="inspector-spec-list">
        ${specRows.map((r) => `
          <div class="inspector-spec-row">
            <div class="inspector-spec-key">
              <span>${esc(r.label)}</span>
              <small>${esc(r.key)}</small>
            </div>
            <div class="inspector-spec-val">${esc(r.val)}</div>
            <button type="button" class="icon-btn icon-btn-sm" data-ins-copy="${esc(r.val)}" title="复制 ${esc(r.label)}">${ICO.copy}</button>
          </div>`).join("")}
      </div>

      <div class="inspector-section-title">
        <span>客户端导入与配置片段</span>
        <span class="mono">CLIENT EXPORT</span>
      </div>
      <div class="snippet-tabs">
        ${fmtTabs.map((t) => `<button type="button" class="snippet-tab ${t.id === state.detailFormatTab ? "is-active" : ""}" data-fmt-tab="${esc(t.id)}">${esc(t.label)}</button>`).join("")}
      </div>
      ${snippetBody}

      ${usersSection}
    `;

    $("btn-ins-edit").onclick = () => {
      state.nodeStudioMode = "edit";
      renderNodesWorkspace();
    };
    $("btn-ins-copy-sheet").onclick = (e) => copyText(plainSheet, e.currentTarget);
    if ($("btn-ins-goto-users")) {
      $("btn-ins-goto-users").onclick = () => navigate("access");
    }
    container.querySelectorAll("[data-fmt-tab]").forEach((b) => {
      b.onclick = () => {
        state.detailFormatTab = b.dataset.fmtTab;
        renderNodeInspectorInto(container, entry, totalInst);
        bindWorkbenchTabEvents(container, entry, totalInst);
        container.querySelectorAll("img[data-qr-src]").forEach((img) => loadQrIntoImg(img, img.dataset.qrSrc));
      };
    });
    container.querySelectorAll("[data-ins-copy]").forEach((b) => {
      b.onclick = (e) => copyText(b.dataset.insCopy, e.currentTarget);
    });
    container.querySelectorAll("[data-pop-qr]").forEach((b) => {
      b.onclick = () => showQR(b.dataset.popTitle, b.dataset.popQr);
    });
  }

  async function renderNodeEditorInto(container, entry, totalInst) {
    const { p, inst } = entry;
    const cat = await ensureCatalog();
    const meta = cat.protocols.find((x) => x.id === p.protocol) || { id: p.protocol, name: p.name, short: p.short, fields: p.fields || [] };

    const fieldLabels = {
      port: "监听端口 (1 - 65535)",
      sni: "伪装域名 (SNI)",
      uuid: "默认主用户 UUID",
      password: "连接密码",
      public_key: "Reality 公钥 (与服务端私钥配对)",
      short_id: "Short ID",
      path: "传输路径 (Path)",
      host: "自定义 Host 头 (可选)",
      method: "加密算法",
      username: "认证用户名",
      auth_mode: "认证方式",
      listen_addr: "监听地址 (留空双栈全局)",
    };

    const isReality = (meta.fields || []).includes("private_key");
    const editableFields = (meta.fields || []).filter((f) => f !== "private_key");

    const fieldsHtml = editableFields.map((f) => {
      const val = inst[f] ?? "";
      const wide = ["uuid", "public_key", "password", "listen_addr"].includes(f);
      if (f === "method") {
        const list = meta.id.includes("ss2022") ? cat.ss2022_methods : cat.ss_legacy_methods;
        return `<div class="field ${wide ? "full" : ""}"><label>${esc(fieldLabels[f])}</label><select name="${f}">${list.map((m) => `<option value="${esc(m)}" ${m === val ? "selected" : ""}>${esc(m)}</option>`).join("")}</select></div>`;
      }
      if (f === "auth_mode") {
        const curMode = val || "password";
        return `<div class="field"><label>${esc(fieldLabels[f])}</label><select name="${f}"><option value="password" ${curMode === "password" ? "selected" : ""}>账号密码认证</option><option value="noauth" ${curMode === "noauth" ? "selected" : ""}>无认证 (仅限本机 127.0.0.1 / 内网监听)</option></select></div>`;
      }
      if (f === "public_key" && isReality) {
        return `
          <div class="field full">
            <label>${esc(fieldLabels[f])}</label>
            <input type="hidden" name="private_key" value="">
            <div class="form-row">
              <input name="public_key" class="mono" readonly value="${esc(val)}">
              <button type="button" class="btn btn-secondary btn-xs" id="btn-regen-reality-keys">${ICO.refresh}<span>轮换密钥对</span></button>
            </div>
          </div>`;
      }
      return `<div class="field ${wide ? "full" : ""}"><label>${esc(fieldLabels[f] || f)}</label><input name="${f}" class="mono" value="${esc(val)}"></div>`;
    }).join("");

    container.innerHTML = `
      ${renderWorkbenchTabsHtml(totalInst, entry, "edit")}

      <div class="panel-head" style="margin-bottom:12px">
        <div class="panel-title">${ICO.edit}<span>修改节点参数 · ${esc(p.short || p.name)} (:${esc(inst.port)})</span></div>
        <button type="button" class="btn btn-secondary btn-xs" id="btn-cancel-edit">返回详情</button>
      </div>

      <form class="form-grid" id="node-edit-form">
        ${fieldsHtml}
        <div class="field full row-inline" style="justify-content:flex-end;margin-top:6px">
          <button type="button" class="btn btn-secondary btn-sm" id="btn-cancel-edit-2">取消</button>
          <button type="submit" class="btn btn-primary btn-sm">保存修改并热重载服务</button>
        </div>
      </form>
    `;

    const goBack = () => {
      state.nodeStudioMode = "detail";
      renderNodesWorkspace();
    };
    $("btn-cancel-edit").onclick = goBack;
    $("btn-cancel-edit-2").onclick = goBack;

    if ($("btn-regen-reality-keys")) {
      $("btn-regen-reality-keys").onclick = async () => {
        try {
          const fresh = (await api(`/api/protocols/defaults/${encodeURIComponent(p.protocol)}`)).data;
          const form = $("node-edit-form");
          form.private_key.value = fresh.private_key || "";
          form.public_key.value = fresh.public_key || "";
          toast("已生成新 Reality 密钥对，点击保存后生效");
        } catch (err) {
          toast(err.message, "err");
        }
      };
    }

    $("node-edit-form").onsubmit = async (e) => {
      e.preventDefault();
      const raw = Object.fromEntries(new FormData(e.target).entries());
      if (!raw.private_key) delete raw.private_key;
      const body = {
        protocol: p.protocol,
        mode: "replace",
        replace_port: Number(inst.port),
        ...raw,
      };
      try {
        const r = await api("/api/protocols/install", { method: "POST", body });
        watchTask(r.task_id, `更新 ${p.name} (:${body.port || inst.port})`);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  }

  function bindWorkbenchTabEvents(container, selectedEntry, totalInst) {
    container.querySelectorAll("[data-wb-tab]").forEach((b) => {
      b.onclick = () => {
        const targetTab = b.dataset.wbTab;
        if (targetTab === "detail" && totalInst === 0) return;
        state.nodeStudioMode = targetTab;
        renderNodesWorkspace();
      };
    });
  }

  async function renderNodesWorkspace() {
    const [pRes, dashRes] = await Promise.all([api("/api/protocols"), api("/api/dashboard")]);
    updateShellTelemetry(dashRes.data);
    const list = pRes.data || [];

    const nodeMap = new Map();
    list.forEach((p) => {
      (p.instances || []).forEach((inst) => {
        nodeMap.set(`${p.protocol}:${inst.port}`, { p, inst });
      });
    });
    const totalInst = nodeMap.size;

    if (totalInst === 0) {
      state.nodeStudioMode = "create";
      state.inspectedNodeKey = "";
    } else {
      if (!state.inspectedNodeKey || !nodeMap.has(state.inspectedNodeKey)) {
        state.inspectedNodeKey = nodeMap.keys().next().value;
      }
      if (!["detail", "create", "edit"].includes(state.nodeStudioMode)) {
        state.nodeStudioMode = "detail";
      }
    }

    const selectedEntry = state.inspectedNodeKey ? nodeMap.get(state.inspectedNodeKey) : null;
    const isInspectActive = state.nodeStudioMode === "detail" || state.nodeStudioMode === "edit";

    const nodesHtml = list.length
      ? `<div class="node-stack">${list.map((p) => {
          const instHtml = (p.instances || []).map((inst) => {
            const key = `${p.protocol}:${inst.port}`;
            const isSelected = isInspectActive && state.inspectedNodeKey === key;
            const isOpen = state.openQrs.has(key);
            return `
              <div class="node-inst node-inst-clickable ${isSelected ? "is-selected" : ""}" data-select-node="${esc(key)}">
                <div class="node-inst-top">
                  <div class="row-inline">
                    <span class="port-hero"><small>PORT</small>${esc(inst.port)}</span>
                    ${inst.sni ? `<span class="tag mono">SNI ${esc(inst.sni)}</span>` : ""}
                    ${inst.method ? `<span class="tag mono">${esc(inst.method)}</span>` : ""}
                    ${inst.path ? `<span class="tag mono">${esc(inst.path)}</span>` : ""}
                    ${p.multiuser ? `<span class="tag tag-accent mono">${inst.user_count || 0} 用户</span>` : ""}
                    ${isSelected ? `<span class="tag tag-accent mono">检视中</span>` : ""}
                  </div>
                  <div class="row-inline" data-stop-node="1">
                    <button type="button" class="btn ${isSelected ? "btn-primary" : "btn-secondary"} btn-xs" data-inspect-btn="${esc(key)}">${ICO.detail}<span>详情</span></button>
                    ${inst.share_link ? `<button type="button" class="btn ${isOpen ? "btn-primary" : "btn-secondary"} btn-xs" data-toggle-qr="${esc(key)}">${ICO.qr}<span>${isOpen ? "收起码" : "二维码"}</span></button>` : ""}
                    ${inst.share_link ? `<button type="button" class="btn btn-secondary btn-xs" data-copy-link="${esc(inst.share_link)}">${ICO.copy}<span>复制链接</span></button>` : ""}
                    <button type="button" class="btn btn-danger btn-xs" data-del-proto="${esc(p.protocol)}" data-del-port="${esc(inst.port)}">${ICO.trash}<span>卸载</span></button>
                  </div>
                </div>
                <div class="node-inst-subline mono">
                  <span>连接地址 ${esc(inst.connect_host || "-")}:${esc(inst.port)} · ${esc(formatTlsModeLabel(inst.tls_mode))}</span>
                  <span style="color:var(--accent)">点击查看完整参数 / Clash / JSON</span>
                </div>
                ${inst.share_link ? `<div class="copy-box" data-stop-node="1"><input type="text" readonly value="${esc(inst.share_link)}"></div>` : ""}
                ${isOpen && inst.share_link ? `
                  <div class="inline-qr-box" data-stop-node="1">
                    <div class="qr-surface"><img data-qr-src="${esc(inst.share_link)}" alt="Node QR"></div>
                    <div style="flex:1;min-width:180px">
                      <div class="section-kicker mono" style="color:var(--accent)">CLIENT PROVISIONING</div>
                      <div style="font-weight:600;margin-bottom:4px">${esc(p.name)} (:${esc(inst.port)})</div>
                      <p class="muted" style="font-size:12px;margin-bottom:10px">使用 Shadowrocket、v2rayN、Clash Meta 或 Hiddify 直接扫码导入，或在右侧「节点详情」查看分项参数。</p>
                      <button type="button" class="btn btn-secondary btn-xs" data-pop-qr="${esc(inst.share_link)}" data-pop-title="${esc(p.name)} :${esc(inst.port)}">放大二维码</button>
                    </div>
                  </div>` : ""}
              </div>`;
          }).join("");

          return `
            <article class="node-card">
              <div class="node-card-head">
                <div class="row-inline">
                  <strong style="font-size:14px">${esc(p.name)}</strong>
                  <span class="tag mono ${p.core === "singbox" ? "tag-accent" : ""}">${esc(p.core.toUpperCase())}</span>
                  <span class="muted mono" style="font-size:11.5px">${esc(p.transport)}</span>
                </div>
                <span class="tag mono ${p.service_active ? "tag-ok" : "tag-danger"}">
                  <span class="pulse-dot ${p.service_active ? "is-ok" : "is-danger"}"></span>
                  <span>${p.service_active ? "ACTIVE" : "STOPPED"}</span>
                </span>
              </div>
              ${instHtml}
            </article>`;
        }).join("")}</div>`
      : `<div class="panel">
           <div class="empty-composed">
             ${ICO.emptyNodes}
             <h4>尚未部署任何代理节点</h4>
             <p>请在右侧协议编排器中选择 VLESS 主力系列或 SS2022 / SOCKS5 / HTTP 落地协议，系统将自动分配随机高位端口与密钥。</p>
           </div>
         </div>`;

    $("page-content").innerHTML = `
      <div class="ws-header reveal">
        <div>
          <h2 class="ws-title">节点工坊</h2>
          <p class="ws-sub">Sing-box 原生驱动 VLESS 主力与落地机协议共存管理；点击任一节点即可在右侧检视完整连接参数、客户端配置片段与修改参数。</p>
        </div>
        <div class="row-inline">
          <span class="tag mono">${totalInst} ACTIVE INSTANCES</span>
          ${totalInst > 0 ? `<button type="button" class="btn ${state.nodeStudioMode === "create" ? "btn-secondary" : "btn-primary"} btn-sm" id="btn-studio-new">${ICO.plus}<span>新增节点</span></button>` : ""}
        </div>
      </div>

      <div class="bento-7-5 reveal" style="--stagger:1">
        <div>${nodesHtml}</div>
        <div class="panel sticky-panel" id="inline-composer-card"></div>
      </div>
    `;

    const selectAndInspectNode = (key, scrollOnNarrow = false) => {
      state.inspectedNodeKey = key;
      state.nodeStudioMode = "detail";
      renderNodesWorkspace().then(() => {
        if (scrollOnNarrow && window.innerWidth <= 1080) {
          $("inline-composer-card")?.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      });
    };

    if ($("btn-studio-new")) {
      $("btn-studio-new").onclick = () => {
        state.nodeStudioMode = "create";
        renderNodesWorkspace().then(() => {
          if (window.innerWidth <= 1080) {
            $("inline-composer-card")?.scrollIntoView({ behavior: "smooth", block: "start" });
          }
        });
      };
    }

    document.querySelectorAll("[data-stop-node]").forEach((el) => {
      el.onclick = (e) => e.stopPropagation();
    });
    document.querySelectorAll("[data-select-node]").forEach((el) => {
      el.onclick = () => selectAndInspectNode(el.dataset.selectNode, false);
    });
    document.querySelectorAll("[data-inspect-btn]").forEach((b) => {
      b.onclick = () => selectAndInspectNode(b.dataset.inspectBtn, true);
    });

    document.querySelectorAll("[data-copy-link]").forEach((b) => {
      b.onclick = (e) => copyText(b.dataset.copyLink, e.currentTarget);
    });
    document.querySelectorAll("[data-pop-qr]").forEach((b) => {
      b.onclick = () => showQR(b.dataset.popTitle, b.dataset.popQr);
    });
    document.querySelectorAll("[data-toggle-qr]").forEach((b) => {
      b.onclick = () => {
        const k = b.dataset.toggleQr;
        if (state.openQrs.has(k)) state.openQrs.delete(k);
        else state.openQrs.add(k);
        renderNodesWorkspace();
      };
    });
    document.querySelectorAll("[data-del-proto]").forEach((b) => {
      b.onclick = async () => {
        const proto = b.dataset.delProto;
        const port = Number(b.dataset.delPort);
        if (!confirm(`确认卸载 ${proto} (端口 :${port})？此操作将立即停止监听该端口。`)) return;
        try {
          await api(`/api/protocols/${encodeURIComponent(proto)}?port=${encodeURIComponent(port)}`, { method: "DELETE" });
          if (state.inspectedNodeKey === `${proto}:${port}`) {
            state.inspectedNodeKey = "";
          }
          toast(`已卸载 ${proto} :${port}`);
          renderNodesWorkspace();
        } catch (err) {
          toast(err.message, "err");
        }
      };
    });

    const workbenchEl = $("inline-composer-card");
    if (state.nodeStudioMode === "detail" && selectedEntry) {
      renderNodeInspectorInto(workbenchEl, selectedEntry, totalInst);
      bindWorkbenchTabEvents(workbenchEl, selectedEntry, totalInst);
    } else if (state.nodeStudioMode === "edit" && selectedEntry) {
      await renderNodeEditorInto(workbenchEl, selectedEntry, totalInst);
      bindWorkbenchTabEvents(workbenchEl, selectedEntry, totalInst);
    } else {
      const composerHost = document.createElement("div");
      workbenchEl.innerHTML = renderWorkbenchTabsHtml(totalInst, selectedEntry, "create");
      workbenchEl.appendChild(composerHost);
      bindWorkbenchTabEvents(workbenchEl, selectedEntry, totalInst);
      await renderProtocolComposerInto(composerHost, false);
    }

    revokeQrBlobs();
    document.querySelectorAll("img[data-qr-src]").forEach((img) => {
      loadQrIntoImg(img, img.dataset.qrSrc);
    });
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // WORKSPACE 3: USERS & SUBSCRIPTIONS (Monthly Quota + Express Subs)
  // ═══════════════════════════════════════════════════════════════════════════

  function buildResetDayOptions(selectedDay = 1) {
    const sel = Number(selectedDay ?? 1);
    const todayDay = Math.min(28, new Date().getDate());
    const opts = [
      `<option value="1" ${sel === 1 ? "selected" : ""}>每月 1 号自动重置 (推荐)</option>`,
    ];
    if (todayDay !== 1 && todayDay !== 15) {
      opts.push(`<option value="${todayDay}" ${sel === todayDay ? "selected" : ""}>按今日账单日 (每月 ${todayDay} 号)</option>`);
    }
    opts.push(`<option value="15" ${sel === 15 ? "selected" : ""}>每月 15 号自动重置</option>`);
    opts.push(`<option value="0" ${sel === 0 ? "selected" : ""}>不自动重置 (单次总配额)</option>`);
    for (let d = 2; d <= 28; d++) {
      if (d === 15 || d === todayDay) continue;
      opts.push(`<option value="${d}" ${sel === d ? "selected" : ""}>每月 ${d} 号自动重置</option>`);
    }
    return opts.join("");
  }

  function openEditUserModal(u) {
    openModal(
      `编辑用户配额 · ${u.name}`,
      `<form id="edit-user-form" class="form-grid">
        <div class="field">
          <label>流量配额 GB (0 表示不限)</label>
          <input type="number" step="0.5" min="0" name="quota_gb" value="${esc(u.quota_gb || 0)}">
        </div>
        <div class="field">
          <label>每月自动重置日</label>
          <select name="reset_day">${buildResetDayOptions(u.reset_day ?? 0)}</select>
        </div>
        <div class="field">
          <label>到期日期 (留空长期有效)</label>
          <input type="date" name="expire_date" value="${esc(u.expire_date || "")}">
        </div>
        <div class="field">
          <label>专属分流出口</label>
          <select name="routing">
            <option value="default" ${u.routing === "default" ? "selected" : ""}>跟随全局分流</option>
            <option value="direct" ${u.routing === "direct" ? "selected" : ""}>强制直连 (Direct)</option>
            <option value="warp" ${u.routing === "warp" ? "selected" : ""}>强制 WARP</option>
          </select>
        </div>
      </form>`,
      `<button type="button" class="btn btn-secondary btn-sm" id="edit-u-cancel">取消</button>
       <button type="button" class="btn btn-primary btn-sm" id="edit-u-save">保存修改</button>`
    );
    $("edit-u-cancel").onclick = closeModal;
    $("edit-u-save").onclick = async () => {
      const f = $("edit-user-form");
      try {
        await api(`/api/users/${encodeURIComponent(u.protocol)}/${encodeURIComponent(u.name)}`, {
          method: "PUT",
          body: {
            quota_gb: Number(f.quota_gb.value || 0),
            reset_day: Number(f.reset_day.value || 0),
            expire_date: f.expire_date.value.trim(),
            routing: f.routing.value,
          },
        });
        closeModal();
        toast(`用户 ${u.name} 配置已更新`);
        renderAccessWorkspace();
      } catch (err) { toast(err.message, "err"); }
    };
  }

  async function renderAccessWorkspace() {
    const [subRes, uRes, dashRes] = await Promise.all([
      api("/api/subscriptions"),
      api("/api/users"),
      api("/api/dashboard"),
    ]);
    updateShellTelemetry(dashRes.data);
    const sub = subRes.data;
    const ud = uRes.data;
    const users = ud.users || [];
    state.usersCache = users;
    const tg = ud.telegram || {};
    const globalResetDay = Number(ud.monthly_reset_day || 0);

    const subItem = (title, formatTag, url) => `
      <div class="panel" style="padding:14px 16px">
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px">
          <strong style="font-size:13.5px">${esc(title)}</strong>
          <span class="tag tag-accent mono">${esc(formatTag)}</span>
        </div>
        <div class="copy-box" style="margin-bottom:10px"><input type="text" readonly value="${esc(url)}"></div>
        <div class="row-inline">
          <button type="button" class="btn btn-primary btn-xs" data-sub-copy="${esc(url)}">${ICO.copy}<span>复制订阅</span></button>
          <button type="button" class="btn btn-secondary btn-xs" data-sub-qr="${esc(url)}" data-sub-title="${esc(title)}">${ICO.qr}<span>二维码</span></button>
        </div>
      </div>`;

    const usersHtml = users.length
      ? `<div class="user-list">${users.map((u, idx) => {
          const rDay = Number(u.reset_day || 0);
          const resetTag = rDay > 0
            ? `<span class="tag tag-accent mono">每月 ${rDay} 号重置</span>`
            : globalResetDay > 0
              ? `<span class="tag mono">全局每月 ${globalResetDay} 号重置</span>`
              : `<span class="tag mono">单次配额</span>`;
          const fillCls = u.percent >= 95 || u.quota_exceeded ? "danger" : u.percent >= 80 ? "warn" : "";
          const pct = u.quota > 0 ? Math.min(100, Math.max(2, u.percent)) : 6;
          return `
            <div class="user-card">
              <div class="user-card-head">
                <div class="user-ident">
                  <span class="user-monogram mono">${esc(String(u.name || "U").charAt(0).toUpperCase())}</span>
                  <div style="min-width:0">
                    <div style="font-weight:600;font-size:13.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(u.name)}</div>
                    <div class="muted mono" style="font-size:11px">${esc(u.protocol_name)} · :${esc(u.port)}</div>
                  </div>
                </div>
                <span class="tag mono ${u.enabled ? "tag-ok" : "tag-danger"}">${u.enabled ? "ACTIVE" : (u.quota_exceeded ? "QUOTA FULL" : "DISABLED")}</span>
              </div>

              <div class="row-inline" style="gap:6px">
                ${resetTag}
                ${u.expire_date ? `<span class="tag tag-warn mono">到期 ${esc(u.expire_date)}</span>` : `<span class="tag mono">长期有效</span>`}
                ${u.routing && u.routing !== "default" ? `<span class="tag mono">出口 ${esc(u.routing)}</span>` : ""}
              </div>

              <div>
                <div class="user-quota-meta mono">
                  <span>已用 <strong>${esc(u.used_fmt)}</strong></span>
                  <span class="muted">配额 ${esc(u.quota_fmt)}</span>
                </div>
                <div class="resource-track">
                  <div class="resource-fill ${fillCls}" style="width:${pct}%"></div>
                </div>
              </div>

              <div class="row-inline hairline-top" style="margin-top:2px;padding-top:10px;gap:6px">
                ${u.share_link ? `<button type="button" class="btn btn-primary btn-xs" data-uqr="${esc(u.share_link)}" data-utitle="用户 ${esc(u.name)}">${ICO.qr}<span>扫码</span></button>` : ""}
                ${u.share_link ? `<button type="button" class="btn btn-secondary btn-xs" data-ucopy="${esc(u.share_link)}">${ICO.copy}<span>节点</span></button>` : ""}
                ${u.sub_urls?.v2ray ? `<button type="button" class="btn btn-secondary btn-xs" data-ucopy="${esc(u.sub_urls.v2ray)}" title="仅包含该用户节点的独立隔离订阅链接">${ICO.link}<span>独立订阅</span></button>` : ""}
                <button type="button" class="btn btn-secondary btn-xs" data-uedit="${idx}">${ICO.edit}<span>编辑</span></button>
                <button type="button" class="btn btn-secondary btn-xs" data-utoggle="${esc(u.protocol)}|${esc(u.name)}|${u.enabled ? "0" : "1"}">${u.enabled ? "停用" : "启用"}</button>
                <button type="button" class="btn btn-secondary btn-xs" data-ureset="${esc(u.protocol)}|${esc(u.name)}">清零</button>
                <button type="button" class="btn btn-danger btn-xs" data-udel="${esc(u.protocol)}|${esc(u.name)}">删除</button>
              </div>
            </div>`;
        }).join("")}</div>
        <div class="guardian-strip">
          <span>Sing-box 流量守护已开启：后台每 4 秒同步连接增量，到达重置日自动清零并恢复超额暂停用户。</span>
          <span class="mono muted">127.0.0.1:19090</span>
        </div>`
      : `<div class="empty-composed">
           ${ICO.users}
           <h4>暂无多用户通行证</h4>
           <p>部署任意 VLESS 系列协议后，可在右侧签发带独立 UUID、流量配额与每月自动重置周期的用户凭证。</p>
         </div>`;

    const protoOpts = (ud.multiuser_protocols || []).map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join("");

    $("page-content").innerHTML = `
      <div class="ws-header reveal">
        <div>
          <h2 class="ws-title">用户与订阅</h2>
          <p class="ws-sub">聚合 ${sub.node_count || 0} 个有效节点 · 支持 Sing-box 多用户连接级流量统计与每月自动重置。</p>
        </div>
        <div class="row-inline">
          <button type="button" class="btn btn-secondary btn-sm" id="btn-regen-sub">${ICO.refresh}<span>刷新订阅</span></button>
          <button type="button" class="btn btn-warn btn-sm" id="btn-reset-sub">重置订阅 UUID</button>
        </div>
      </div>

      <div class="sub-bar-grid reveal" style="--stagger:1">
        ${subItem("V2Ray / Shadowrocket", "BASE64", sub.urls.v2ray)}
        ${subItem("Clash / Mihomo / Stash", "YAML", sub.urls.clash)}
        ${subItem("Surge 托管配置", "CONF", sub.urls.surge)}
      </div>

      <div class="bento-7-5 reveal" style="--stagger:2">
        <section class="panel">
          <div class="panel-head">
            <div class="panel-title">${ICO.users}<span>多用户配额通行证 (${users.length})</span></div>
            <div class="row-inline">
              <button type="button" class="btn btn-secondary btn-xs" id="btn-sync-traffic">同步流量</button>
              <button type="button" class="btn btn-secondary btn-xs" id="btn-check-expire">执行重置与到期检查</button>
            </div>
          </div>
          ${usersHtml}
        </section>

        <div class="form-stack">
          <section class="panel">
            <div class="panel-head">
              <div class="panel-title">${ICO.plus}<span>签发新用户</span></div>
              <span class="tag tag-accent mono">MONTHLY RESET</span>
            </div>
            ${protoOpts ? `
              <form id="inline-user-form" class="form-grid">
                <div class="field"><label>所属 VLESS 协议</label><select name="protocol">${protoOpts}</select></div>
                <div class="field"><label>用户名</label><input name="name" type="text" required placeholder="例如 alice"></div>
                <div class="field"><label>月度配额 GB (0 不限)</label><input type="number" step="0.5" min="0" name="quota_gb" value="100"></div>
                <div class="field"><label>每月自动重置</label><select name="reset_day">${buildResetDayOptions(1)}</select></div>
                <div class="field"><label>到期日期 (可选)</label><input type="date" name="expire_date"></div>
                <div class="field"><label>专属分流出口</label><select name="routing"><option value="default">跟随全局</option><option value="direct">强制直连</option><option value="warp">强制 WARP</option></select></div>
                <div class="field full" style="margin-top:4px">
                  <button type="submit" class="btn btn-primary btn-block">创建用户通行证</button>
                </div>
              </form>` : `<div class="muted" style="font-size:12.5px">请先在「节点工坊」部署任意 VLESS 协议后再签发多用户。</div>`}
          </section>

          <details class="accordion">
            <summary>全局月度重置兜底策略 ${globalResetDay > 0 ? `(每月 ${globalResetDay} 号)` : "(按单用户设置)"}</summary>
            <div class="accordion-body">
              <form id="global-reset-form" class="form-stack">
                <div class="field">
                  <label>统一重置日（对未指定重置日的用户生效）</label>
                  <select name="monthly_reset_day">
                    <option value="0" ${globalResetDay === 0 ? "selected" : ""}>0 — 仅按每个用户独立设置</option>
                    ${Array.from({ length: 28 }, (_, i) => i + 1).map((day) => `<option value="${day}" ${globalResetDay === day ? "selected" : ""}>每月 ${day} 号全局统一清零</option>`).join("")}
                  </select>
                </div>
                <div style="display:flex;justify-content:flex-end">
                  <button type="submit" class="btn btn-primary btn-sm">保存策略</button>
                </div>
              </form>
            </div>
          </details>

          <details class="accordion">
            <summary>合并外部节点分享链接 (${(sub.external_links || []).length})</summary>
            <div class="accordion-body">
              <form id="ext-nodes-form" class="form-stack">
                <div class="field">
                  <label>外部节点链接（每行一条）</label>
                  <textarea name="links" placeholder="粘贴外部 vless:// / ss:// / socks5:// 链接...">${esc((sub.external_links || []).join("\n"))}</textarea>
                </div>
                <div style="display:flex;justify-content:flex-end">
                  <button type="submit" class="btn btn-primary btn-sm">保存并刷新订阅</button>
                </div>
              </form>
            </div>
          </details>

          <details class="accordion">
            <summary>Telegram 流量超限与到期推送</summary>
            <div class="accordion-body">
              <form id="tg-form" class="form-grid">
                <div class="field full">
                  <label class="switch-row"><span>启用 Telegram 机器人通知</span><input type="checkbox" name="enabled" ${tg.enabled ? "checked" : ""}></label>
                </div>
                <div class="field"><label>Bot Token</label><input name="bot_token" type="password" class="mono" value="" autocomplete="off" placeholder="${tg.bot_token_configured ? `已配置 (${esc(tg.bot_token_masked || "****")})，留空保持不变` : "123456:ABC..."}"></div>
                <div class="field"><label>Chat ID</label><input name="chat_id" type="text" class="mono" value="${esc(tg.chat_id || "")}"></div>
                <div class="field full row-inline" style="justify-content:flex-end">
                  <button type="button" class="btn btn-secondary btn-sm" id="btn-tg-test">测试推送</button>
                  <button type="submit" class="btn btn-primary btn-sm">保存配置</button>
                </div>
              </form>
            </div>
          </details>
        </div>
      </div>
    `;

    document.querySelectorAll("[data-sub-copy]").forEach((b) => { b.onclick = (e) => copyText(b.dataset.subCopy, e.currentTarget); });
    document.querySelectorAll("[data-sub-qr]").forEach((b) => { b.onclick = () => showQR(b.dataset.subTitle, b.dataset.subQr); });
    $("btn-regen-sub").onclick = async () => { await api("/api/subscriptions/regenerate", { method: "POST" }); toast("订阅文件已重新生成"); };
    $("btn-reset-sub").onclick = async () => {
      if (!confirm("重置后旧订阅链接将立即失效，确认继续？")) return;
      await api("/api/subscriptions/reset-uuid", { method: "POST" });
      toast("订阅 UUID 已重置");
      renderAccessWorkspace();
    };
    if ($("inline-user-form")) {
      $("inline-user-form").onsubmit = async (e) => {
        e.preventDefault();
        try {
          await api("/api/users", { method: "POST", body: Object.fromEntries(new FormData(e.target).entries()) });
          toast("用户通行证已签发");
          renderAccessWorkspace();
        } catch (err) { toast(err.message, "err"); }
      };
    }
    $("global-reset-form").onsubmit = async (e) => {
      e.preventDefault();
      await api("/api/traffic/settings", { method: "POST", body: { monthly_reset_day: Number(e.target.monthly_reset_day.value) } });
      toast("全局月度重置策略已保存");
      renderAccessWorkspace();
    };
    $("btn-sync-traffic").onclick = async () => {
      const r = await api("/api/traffic/sync", { method: "POST" });
      toast(r.data.message || "流量已同步");
      renderAccessWorkspace();
    };
    $("btn-check-expire").onclick = async () => {
      const r = await api("/api/traffic/check-expire", { method: "POST" });
      toast(`检查完成（月度重置 ${r.data.monthly_reset || 0} 人，到期停用 ${r.data.expired_disabled || 0} 人）`);
      renderAccessWorkspace();
    };
    $("ext-nodes-form").onsubmit = async (e) => {
      e.preventDefault();
      const links = e.target.links.value.split("\n").map((x) => x.trim()).filter(Boolean);
      await api("/api/subscriptions/external", { method: "POST", body: { links, subs: sub.external_subs || [] } });
      toast("外部节点已合并至订阅");
      renderAccessWorkspace();
    };
    $("tg-form").onsubmit = async (e) => {
      e.preventDefault();
      const f = e.target;
      const body = { enabled: f.enabled.checked, chat_id: f.chat_id.value.trim() };
      if (f.bot_token.value.trim()) body.bot_token = f.bot_token.value.trim();
      try {
        await api("/api/telegram", { method: "POST", body });
        toast("Telegram 通知配置已保存");
        renderAccessWorkspace();
      } catch (err) { toast(err.message, "err"); }
    };
    $("btn-tg-test").onclick = async () => {
      try { const r = await api("/api/telegram/test", { method: "POST" }); toast(r.message || "测试消息已发送"); }
      catch (err) { toast(err.message, "err"); }
    };

    document.querySelectorAll("[data-uqr]").forEach((b) => { b.onclick = () => showQR(b.dataset.utitle, b.dataset.uqr); });
    document.querySelectorAll("[data-ucopy]").forEach((b) => { b.onclick = (e) => copyText(b.dataset.ucopy, e.currentTarget); });
    document.querySelectorAll("[data-uedit]").forEach((b) => {
      b.onclick = () => {
        const u = state.usersCache[Number(b.dataset.uedit)];
        if (u) openEditUserModal(u);
      };
    });
    document.querySelectorAll("[data-utoggle]").forEach((b) => {
      b.onclick = async () => {
        const [p, n, en] = b.dataset.utoggle.split("|");
        await api(`/api/users/${encodeURIComponent(p)}/${encodeURIComponent(n)}`, { method: "PUT", body: { enabled: en === "1" } });
        renderAccessWorkspace();
      };
    });
    document.querySelectorAll("[data-ureset]").forEach((b) => {
      b.onclick = async () => {
        const [p, n] = b.dataset.ureset.split("|");
        await api(`/api/users/${encodeURIComponent(p)}/${encodeURIComponent(n)}`, { method: "PUT", body: { reset_used: true } });
        toast(`已清零 ${n} 当月已用流量`);
        renderAccessWorkspace();
      };
    });
    document.querySelectorAll("[data-udel]").forEach((b) => {
      b.onclick = async () => {
        const [p, n] = b.dataset.udel.split("|");
        if (!confirm(`确认删除用户 ${n}？`)) return;
        await api(`/api/users/${encodeURIComponent(p)}/${encodeURIComponent(n)}`, { method: "DELETE" });
        toast(`已删除用户 ${n}`);
        renderAccessWorkspace();
      };
    });
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // WORKSPACE 4: ROUTING MATRIX (Presets, Chain Preview/Import, Balancers, WARP, Multi-IP)
  // ═══════════════════════════════════════════════════════════════════════════

  async function renderRoutingWorkspace() {
    const [rRes, dashRes] = await Promise.all([api("/api/routing"), api("/api/dashboard")]);
    updateShellTelemetry(dashRes.data);
    const d = rRes.data;
    const w = d.warp || {};
    const activeTypes = new Set((d.rules || []).map((r) => r.type));
    const chainNodes = d.chain_nodes || [];
    const balancers = d.balancer_groups || [];
    const ipRouting = d.ip_routing || { enabled: false, rules: [] };

    const outOpts = [
      ...chainNodes.map((n) => `<option value="chain:${esc(n.name)}">链式落地: ${esc(n.name)}</option>`),
      ...balancers.map((g) => `<option value="balancer:${esc(g.name)}">负载均衡: ${esc(g.name)}</option>`),
      `<option value="warp">Cloudflare WARP</option>`,
      `<option value="direct">直连 (direct)</option>`,
      `<option value="block">拦截屏蔽 (block)</option>`,
    ].join("");

    const presetChips = [
      ...(d.presets || []).map((p) => `<button type="button" class="preset-chip ${activeTypes.has(p.id) ? "is-active" : ""}" data-preset="${esc(p.id)}">${activeTypes.has(p.id) ? ICO.ok : ICO.plus}<span>${esc(p.name)}</span></button>`),
      `<button type="button" class="preset-chip ${activeTypes.has("all") ? "is-active" : ""}" data-preset="all">${activeTypes.has("all") ? ICO.ok : ICO.plus}<span>全局默认流量 (ALL)</span></button>`,
    ].join("");

    const ruleRows = (d.rules || []).map((r) => `
      <tr>
        <td><strong>${esc(r.type)}</strong></td>
        <td class="mono">${esc(r.domains || "ALL 全局流量")}</td>
        <td><span class="tag tag-accent mono">${esc(r.outbound)}</span></td>
        <td><span class="tag mono">${esc(r.ip_version || "prefer_ipv4")}</span></td>
        <td><button type="button" class="btn btn-danger btn-xs" data-del-rule="${esc(r.id)}">移除</button></td>
      </tr>`).join("");

    const chainRows = chainNodes.map((n) => `
      <tr>
        <td><strong>${esc(n.name)}</strong></td>
        <td><span class="tag mono">${esc(n.type)}</span></td>
        <td class="mono">${esc(n.server)}:${esc(n.port)}</td>
        <td>${n.via_warp ? '<span class="tag tag-accent mono">WARP 前置</span>' : '<span class="muted">直连落地</span>'}</td>
        <td><button type="button" class="btn btn-danger btn-xs" data-del-chain="${esc(n.name)}">删除</button></td>
      </tr>`).join("");

    const balRows = balancers.map((g) => `
      <tr>
        <td><strong>${esc(g.name)}</strong></td>
        <td><span class="tag mono">${esc(g.strategy)}</span></td>
        <td class="mono">${esc((g.nodes || []).join(", "))}</td>
        <td><button type="button" class="btn btn-danger btn-xs" data-del-bal="${esc(g.name)}">删除</button></td>
      </tr>`).join("");

    const ipLines = (ipRouting.rules || []).map((r) => `${r.inbound_ip} -> ${r.outbound_ip}`).join("\n");

    $("page-content").innerHTML = `
      <div class="ws-header reveal">
        <div>
          <h2 class="ws-title">分流矩阵</h2>
          <p class="ws-sub">Sing-box 精准域名分流、多协议落地链接批量解析导入、负载均衡池、Cloudflare WARP 与多 IP 路由。</p>
        </div>
        <span class="tag mono">${(d.rules || []).length} 条规则 · ${chainNodes.length} 个落地</span>
      </div>

      <!-- Preset & Custom Routing Rules -->
      <section class="panel reveal" style="--stagger:1">
        <div class="panel-head">
          <div class="panel-title">${ICO.route}<span>一键分流规则（先选择目标出口，再点击规则生效）</span></div>
          <div class="row-inline">
            <select id="rt-outbound" class="input-compact">${outOpts}</select>
            <select id="rt-ipver" class="input-compact">
              ${[["prefer_ipv4", "优先 IPv4"], ["prefer_ipv6", "优先 IPv6"], ["ipv4_only", "仅 IPv4"], ["ipv6_only", "仅 IPv6"]].map(([k, l]) => `<option value="${k}" ${(d.direct_ip_version === k || (!["prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"].includes(d.direct_ip_version) && k === "prefer_ipv4")) ? "selected" : ""}>${l}</option>`).join("")}
            </select>
            ${(d.rules || []).length ? `<button type="button" class="btn btn-danger btn-xs" id="btn-clear-rules">清空全部</button>` : ""}
          </div>
        </div>

        <div class="preset-grid">${presetChips}</div>

        <form id="custom-rule-form" class="form-row hairline-top">
          <input name="domains" type="text" class="mono" required placeholder="输入自定义域名后缀或 IP/CIDR，逗号分隔，例如 openai.com, 1.1.1.1/32">
          <button type="submit" class="btn btn-primary btn-sm">添加自定义规则</button>
        </form>

        ${ruleRows ? `<div class="table-wrap" style="margin-top:14px"><table><thead><tr><th>规则类型</th><th>匹配目标</th><th>分流出口</th><th>IP 栈</th><th>操作</th></tr></thead><tbody>${ruleRows}</tbody></table></div>` : ""}
      </section>

      <!-- 7/5 Asymmetric Split: Chain Importer & Balancers (Left) | WARP, Direct IP, Multi-IP (Right) -->
      <div class="bento-7-5 reveal" style="--stagger:2">
        <div class="form-stack">
          <section class="panel">
            <div class="panel-head">
              <div class="panel-title">${ICO.link}<span>粘贴分享链接导入落地机</span></div>
              <span class="tag mono">SS / SS2022 / SOCKS5 / HTTP / VLESS / VMess / Trojan</span>
            </div>

            <form id="chain-link-form" class="form-stack">
              <div class="field">
                <label>节点链接或 Base64 订阅内容（支持单条或多行批量）</label>
                <textarea name="links" rows="3" required placeholder="ss://...#香港SS2022&#10;socks5://user:pass@1.2.3.4:26000#日本落地"></textarea>
              </div>
              <div class="form-grid">
                <div class="field"><label>自定义节点名（留空自动取 #备注）</label><input name="name" type="text" placeholder="可选"></div>
                <div class="field"><label>双层链式转发</label><label class="switch-row"><span>先经过 WARP 再连落地</span><input type="checkbox" name="via_warp"></label></div>
              </div>
              <div class="row-inline" style="justify-content:flex-end">
                <button type="button" class="btn btn-secondary btn-sm" id="btn-chain-preview">预览解析结果</button>
                <button type="submit" class="btn btn-primary btn-sm">解析并导入落地节点</button>
              </div>
            </form>

            <div id="chain-preview-area" class="hidden"></div>

            ${chainRows ? `<div class="table-wrap" style="margin-top:14px"><table><thead><tr><th>名称</th><th>协议</th><th>服务器</th><th>链路</th><th>操作</th></tr></thead><tbody>${chainRows}</tbody></table></div>` : ""}
          </section>

          <section class="panel">
            <div class="panel-head">
              <div class="panel-title">${ICO.activity}<span>落地负载均衡池</span></div>
              <span class="tag mono">${balancers.length} 组</span>
            </div>
            ${chainNodes.length ? `
              <form id="balancer-form" class="form-grid">
                <div class="field"><label>分组名称</label><input name="name" type="text" required placeholder="例如 hk-pool"></div>
                <div class="field">
                  <label>调度策略</label>
                  <select name="strategy">
                    <option value="leastPing">最低延迟优先 (leastPing)</option>
                    <option value="roundRobin">轮询均衡 (roundRobin)</option>
                    <option value="random">随机分配 (random)</option>
                  </select>
                </div>
                <div class="field full">
                  <label>勾选加入分组的落地节点</label>
                  <div class="preset-grid">
                    ${chainNodes.map((n) => `<label class="preset-chip"><input type="checkbox" name="nodes" value="${esc(n.name)}" style="width:14px;height:14px;accent-color:var(--accent)"><span>${esc(n.name)}</span></label>`).join("")}
                  </div>
                </div>
                <div class="field full" style="display:flex;justify-content:flex-end">
                  <button type="submit" class="btn btn-primary btn-sm">保存负载均衡池</button>
                </div>
              </form>` : `<div class="muted" style="font-size:12.5px">请先导入至少 1 个落地节点后再创建负载均衡分组。</div>`}
            ${balRows ? `<div class="table-wrap" style="margin-top:14px"><table><thead><tr><th>组名</th><th>策略</th><th>成员节点</th><th>操作</th></tr></thead><tbody>${balRows}</tbody></table></div>` : ""}
          </section>
        </div>

        <div class="form-stack">
          <section class="panel">
            <div class="panel-head">
              <div class="panel-title">${ICO.shield}<span>Cloudflare WARP 出站</span></div>
              <span class="tag mono ${w.status === "disabled" ? "" : "tag-ok"}">${esc(w.mode)} · ${esc(w.status)}</span>
            </div>
            <div class="kv-list" style="margin-bottom:14px">
              <div class="kv-row"><span>Endpoint</span><span class="mono">${esc(w.endpoint || "未配置")}</span></div>
              <div class="kv-row"><span>内网 IPv4</span><span class="mono">${esc(w.address_v4 || "-")}</span></div>
            </div>
            <div class="row-inline">
              <button type="button" class="btn btn-primary btn-sm" id="btn-warp-wgcf">一键注册 WGCF</button>
              <button type="button" class="btn btn-secondary btn-sm" id="btn-warp-official">官方 SOCKS5</button>
              <button type="button" class="btn btn-danger btn-sm" id="btn-warp-disable">关闭</button>
            </div>
          </section>

          <section class="panel">
            <div class="panel-head">
              <div class="panel-title">${ICO.route}<span>默认直连 IP 栈策略</span></div>
            </div>
            <form id="direct-ip-form" class="form-row">
              <select name="mode">
                ${[["as_is", "系统默认 (AsIs)"], ["prefer_ipv4", "优先 IPv4 (prefer_ipv4)"], ["prefer_ipv6", "优先 IPv6 (prefer_ipv6)"], ["ipv4_only", "仅 IPv4 (ipv4_only)"], ["ipv6_only", "仅 IPv6 (ipv6_only)"]].map(([k, l]) => `<option value="${k}" ${d.direct_ip_version === k ? "selected" : ""}>${l}</option>`).join("")}
              </select>
              <button type="submit" class="btn btn-primary btn-sm">保存</button>
            </form>
          </section>

          <details class="accordion" ${ipRouting.enabled ? "open" : ""}>
            <summary>多 IP 进出同源路由 (${(ipRouting.rules || []).length} 条)</summary>
            <div class="accordion-body">
              <form id="ipr-form" class="form-stack">
                <label class="switch-row"><span>启用多 IP 出站绑定</span><input type="checkbox" name="enabled" ${ipRouting.enabled ? "checked" : ""}></label>
                <div class="field">
                  <label>映射规则（每行一条：入站IP -> 出站IP）</label>
                  <textarea name="rules" rows="3" placeholder="203.0.113.42 -> 203.0.113.43">${esc(ipLines)}</textarea>
                </div>
                <div style="display:flex;justify-content:flex-end">
                  <button type="submit" class="btn btn-primary btn-sm">保存多 IP 路由</button>
                </div>
              </form>
            </div>
          </details>
        </div>
      </div>
    `;

    document.querySelectorAll("[data-preset]").forEach((b) => {
      b.onclick = async () => {
        const t = b.dataset.preset;
        const outbound = t === "ads" ? "block" : $("rt-outbound").value;
        await api("/api/routing/rules", { method: "POST", body: { type: t, outbound, ip_version: $("rt-ipver").value } });
        toast(`规则 ${t} 已路由至 ${outbound}`);
        renderRoutingWorkspace();
      };
    });
    $("custom-rule-form").onsubmit = async (e) => {
      e.preventDefault();
      await api("/api/routing/rules", { method: "POST", body: { type: "custom", domains: e.target.domains.value.trim(), outbound: $("rt-outbound").value, ip_version: $("rt-ipver").value } });
      toast("自定义分流规则已添加");
      renderRoutingWorkspace();
    };
    if ($("btn-clear-rules")) {
      $("btn-clear-rules").onclick = async () => {
        if (!confirm("确认清空全部分流规则？")) return;
        await api("/api/routing/rules/clear", { method: "POST" });
        toast("分流规则已清空");
        renderRoutingWorkspace();
      };
    }
    document.querySelectorAll("[data-del-rule]").forEach((b) => {
      b.onclick = async () => {
        await api(`/api/routing/rules/${encodeURIComponent(b.dataset.delRule)}`, { method: "DELETE" });
        renderRoutingWorkspace();
      };
    });

    $("btn-chain-preview").onclick = async () => {
      const f = $("chain-link-form");
      const links = f.links.value.trim();
      if (!links) { toast("请先粘贴节点分享链接", "err"); return; }
      try {
        const r = await api("/api/routing/chain/parse", { method: "POST", body: { links, name: f.name.value.trim(), via_warp: f.via_warp.checked } });
        const nodes = r.data.nodes || [];
        const errs = r.data.errors || [];
        const box = $("chain-preview-area");
        box.className = "parse-preview-box";
        box.innerHTML = `
          <div style="font-weight:600;margin-bottom:6px">解析完成：识别到 ${nodes.length} 个有效节点${errs.length ? `，${errs.length} 条无法识别` : ""}</div>
          ${nodes.map((n) => `<div class="mono" style="font-size:11.5px;margin-top:3px">${esc(n.name)} · ${esc(n.type.toUpperCase())} · ${esc(n.server)}:${esc(n.port)}</div>`).join("")}
          ${errs.map((e) => `<div style="color:var(--danger);font-size:11.5px;margin-top:3px">${esc(e)}</div>`).join("")}
        `;
      } catch (err) { toast(err.message, "err"); }
    };

    $("chain-link-form").onsubmit = async (e) => {
      e.preventDefault();
      const f = e.target;
      try {
        const r = await api("/api/routing/chain/import", { method: "POST", body: { links: f.links.value, name: f.name.value.trim(), via_warp: f.via_warp.checked } });
        toast(`成功导入 ${(r.data.imported || []).length} 个落地节点`);
        renderRoutingWorkspace();
      } catch (err) { toast(err.message, "err"); }
    };
    document.querySelectorAll("[data-del-chain]").forEach((b) => {
      b.onclick = async () => {
        await api(`/api/routing/chain/${encodeURIComponent(b.dataset.delChain)}`, { method: "DELETE" });
        renderRoutingWorkspace();
      };
    });

    if ($("balancer-form")) {
      $("balancer-form").onsubmit = async (e) => {
        e.preventDefault();
        const f = e.target;
        const nodes = Array.from(f.querySelectorAll('input[name="nodes"]:checked')).map((el) => el.value);
        if (!nodes.length) { toast("请至少勾选 1 个落地节点", "err"); return; }
        try {
          await api("/api/routing/balancer", { method: "POST", body: { name: f.name.value.trim(), strategy: f.strategy.value, nodes } });
          toast("负载均衡池已保存");
          renderRoutingWorkspace();
        } catch (err) { toast(err.message, "err"); }
      };
    }
    document.querySelectorAll("[data-del-bal]").forEach((b) => {
      b.onclick = async () => {
        await api(`/api/routing/balancer/${encodeURIComponent(b.dataset.delBal)}`, { method: "DELETE" });
        renderRoutingWorkspace();
      };
    });

    $("btn-warp-wgcf").onclick = async () => { const r = await api("/api/routing/warp/wgcf", { method: "POST", body: {} }); watchTask(r.task_id, "注册 WARP (WGCF)"); };
    $("btn-warp-official").onclick = async () => { await api("/api/routing/warp/mode", { method: "POST", body: { mode: "official" } }); toast("已切换至官方 SOCKS5 模式"); renderRoutingWorkspace(); };
    $("btn-warp-disable").onclick = async () => { await api("/api/routing/warp/mode", { method: "POST", body: { mode: "disabled" } }); toast("已关闭 WARP 出站"); renderRoutingWorkspace(); };
    $("direct-ip-form").onsubmit = async (e) => {
      e.preventDefault();
      await api("/api/routing/direct-ip", { method: "POST", body: { mode: e.target.mode.value } });
      toast("直连 IP 栈策略已保存");
    };
    $("ipr-form").onsubmit = async (e) => {
      e.preventDefault();
      const f = e.target;
      const rules = f.rules.value.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => {
        const [a, b] = l.split(/->|=>|,|\s+/).filter(Boolean);
        return { inbound_ip: a, outbound_ip: b || a };
      });
      await api("/api/routing/ip-routing", { method: "POST", body: { enabled: f.enabled.checked, rules } });
      toast("多 IP 路由已保存并重载");
      renderRoutingWorkspace();
    };
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // WORKSPACE 5: ENGINE, BBR, CERTIFICATES & RAW CONFIGS (7/5 Split)
  // ═══════════════════════════════════════════════════════════════════════════

  async function renderEngineWorkspace(checkRemote = false) {
    const [bRes, cRes, certRes, sRes, dashRes] = await Promise.all([
      api("/api/bbr"),
      api(`/api/cores?check=${checkRemote ? 1 : 0}`),
      api("/api/certs"),
      api("/api/services"),
      api("/api/dashboard"),
    ]);
    updateShellTelemetry(dashRes.data);
    const b = bRes.data;
    const c = cRes.data;
    const cert = certRes.data;
    const svcs = sRes.data || [];

    const coreRow = (key, title, role, info) => `
      <div class="core-row">
        <div class="core-row-top">
          <div class="row-inline">
            <strong style="font-size:13.5px">${esc(title)}</strong>
            <span class="tag ${key === "sing-box" ? "tag-accent" : ""}">${esc(role)}</span>
          </div>
          <span class="tag mono ${info?.installed ? "tag-ok" : ""}">${info?.current ? "v" + esc(info.current) : "未安装"}</span>
        </div>
        <div class="muted mono" style="font-size:11.5px">远程稳定版: ${esc(info?.latest_stable || "点击检查获取")} · 预发布版: ${esc(info?.latest_pre || "-")}</div>
        <div class="row-inline">
          <button type="button" class="btn btn-primary btn-xs" data-upd-core="${key}" data-chan="stable">安装 / 更新稳定版</button>
          <button type="button" class="btn btn-secondary btn-xs" data-upd-core="${key}" data-chan="prerelease">更新预发布版</button>
        </div>
      </div>`;

    $("page-content").innerHTML = `
      <div class="ws-header reveal">
        <div>
          <h2 class="ws-title">引擎与证书</h2>
          <p class="ws-sub">Sing-box 主力核心与 Xray 辅助核心版本管理、Linux BBR 内核拥塞控制、ACME 双栈证书与原始配置检视。</p>
        </div>
        <button type="button" class="btn btn-primary btn-sm" id="btn-rebuild-all">${ICO.refresh}<span>重建配置并平滑重启</span></button>
      </div>

      <div class="bento-7-5 reveal" style="--stagger:1">
        <div class="form-stack">
          <section class="panel">
            <div class="panel-head">
              <div class="panel-title">${ICO.cpu}<span>代理核心版本管理</span></div>
              <button type="button" class="btn btn-secondary btn-xs" id="btn-check-ver">检查远程最新版本</button>
            </div>
            <div class="form-stack">
              ${coreRow("sing-box", "Sing-box", "主力核心", c["sing-box"])}
              ${coreRow("xray", "Xray-core", "XHTTP 辅助", c.xray)}
            </div>
          </section>

          <section class="panel">
            <div class="panel-head">
              <div class="panel-title">${ICO.server}<span>守护进程控制与原始配置</span></div>
              <div class="row-inline">
                <button type="button" class="btn btn-secondary btn-xs" data-raw="singbox">singbox.json</button>
                <button type="button" class="btn btn-secondary btn-xs" data-raw="db">db.json</button>
                <button type="button" class="btn btn-secondary btn-xs" data-raw="xray">config.json</button>
              </div>
            </div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>服务名</th><th>职责</th><th>状态</th><th>控制</th></tr></thead>
                <tbody>
                  ${svcs.map((s) => `
                    <tr>
                      <td class="mono"><strong>${esc(s.name)}</strong></td>
                      <td>${esc(s.description)}</td>
                      <td><span class="tag mono ${s.active ? "tag-ok" : "tag-danger"}">${esc(String(s.state).toUpperCase())}</span></td>
                      <td>
                        <div class="row-inline" style="gap:6px">
                          <button type="button" class="btn btn-secondary btn-xs" data-sa="${esc(s.name)}|start">启动</button>
                          <button type="button" class="btn btn-secondary btn-xs" data-sa="${esc(s.name)}|restart">重启</button>
                          <button type="button" class="btn btn-danger btn-xs" data-sa="${esc(s.name)}|stop">停止</button>
                        </div>
                      </td>
                    </tr>`).join("")}
                </tbody>
              </table>
            </div>
            <pre id="raw-cfg-box" class="terminal-box hidden" style="margin-top:12px;max-height:320px"></pre>
          </section>
        </div>

        <div class="form-stack">
          <section class="panel">
            <div class="panel-head">
              <div class="panel-title">${ICO.gauge}<span>BBR + FQ 网络拥塞优化</span></div>
              <span class="tag mono ${b.enabled ? "tag-ok" : "tag-warn"}">${b.enabled ? "ENABLED" : "INACTIVE"}</span>
            </div>
            <div class="kv-list" style="margin-bottom:14px">
              <div class="kv-row"><span>拥塞算法</span><span class="mono">${esc(b.congestion_control || "-")}</span></div>
              <div class="kv-row"><span>队列调度器</span><span class="mono">${esc(b.qdisc || "-")}</span></div>
              <div class="kv-row"><span>接收缓冲上限</span><span class="mono">${esc(fmtBytes(b.rmem_max))}</span></div>
            </div>
            <div class="row-inline">
              <button type="button" class="btn btn-primary btn-sm" id="btn-bbr-on">${b.enabled ? "重新写入调优" : "一键开启 BBR"}</button>
              ${b.enabled ? `<button type="button" class="btn btn-danger btn-sm" id="btn-bbr-off">关闭 BBR 优化</button>` : ""}
            </div>
          </section>

          <section class="panel">
            <div class="panel-head">
              <div class="panel-title">${ICO.shield}<span>TLS / Let's Encrypt 证书金库</span></div>
              <span class="tag mono ${cert.exists ? "tag-ok" : ""}">${cert.exists ? "READY" : "NONE"}</span>
            </div>
            <div class="kv-list" style="margin-bottom:14px">
              <div class="kv-row"><span>绑定域名</span><span class="mono">${esc(cert.domain || (cert.exists ? "自签证书" : "-"))}</span></div>
              <div class="kv-row"><span>签发机构</span><span class="mono">${esc(cert.issuer || "-")}</span></div>
              <div class="kv-row"><span>过期时间</span><span class="mono">${esc(cert.not_after || "-")}</span></div>
            </div>

            <form id="acme-form" class="form-stack">
              <div class="field">
                <label>申请免费 ACME 真实证书（自动支持 IPv4 / IPv6 验证）</label>
                <div class="form-row">
                  <input name="domain" type="text" class="mono" required placeholder="输入已解析到本机的域名">
                  <button type="submit" class="btn btn-primary btn-sm">申请 ACME</button>
                </div>
              </div>
            </form>

            <form id="selfcert-form" class="form-stack hairline-top">
              <div class="field">
                <label>生成本地自签证书（用于伪装或测试）</label>
                <div class="form-row">
                  <input name="sni" type="text" class="mono" value="www.bing.com" required>
                  <button type="submit" class="btn btn-secondary btn-sm">生成自签</button>
                </div>
              </div>
            </form>
          </section>
        </div>
      </div>
    `;

    $("btn-rebuild-all").onclick = async () => {
      await api("/api/services/action", { method: "POST", body: { service: "all", action: "rebuild" } });
      toast("配置已重建并重启活跃服务");
      renderEngineWorkspace();
    };
    $("btn-check-ver").onclick = () => renderEngineWorkspace(true);
    $("btn-bbr-on").onclick = async () => {
      try { const r = await api("/api/bbr/enable", { method: "POST" }); toast(r.message || "BBR 已开启"); renderEngineWorkspace(); }
      catch (err) { toast(err.message, "err"); }
    };
    if ($("btn-bbr-off")) {
      $("btn-bbr-off").onclick = async () => {
        try { const r = await api("/api/bbr/disable", { method: "POST" }); toast(r.message || "已移除 BBR 优化"); renderEngineWorkspace(); }
        catch (err) { toast(err.message, "err"); }
      };
    }
    document.querySelectorAll("[data-upd-core]").forEach((b) => {
      b.onclick = async () => {
        const r = await api("/api/cores/update", { method: "POST", body: { core: b.dataset.updCore, channel: b.dataset.chan } });
        watchTask(r.task_id, `更新 ${b.dataset.updCore}`);
      };
    });
    $("acme-form").onsubmit = async (e) => {
      e.preventDefault();
      try {
        const r = await api("/api/certs/acme", { method: "POST", body: { domain: e.target.domain.value.trim() } });
        watchTask(r.task_id, "申请 ACME 证书");
      } catch (err) { toast(err.message, "err"); }
    };
    $("selfcert-form").onsubmit = async (e) => {
      e.preventDefault();
      try {
        const r = await api("/api/certs/self-signed", { method: "POST", body: { sni: e.target.sni.value.trim() } });
        toast(r.message || "自签证书已生成");
        renderEngineWorkspace();
      } catch (err) { toast(err.message, "err"); }
    };
    document.querySelectorAll("[data-sa]").forEach((b) => {
      b.onclick = async () => {
        const [service, action] = b.dataset.sa.split("|");
        try {
          const r = await api("/api/services/action", { method: "POST", body: { service, action } });
          toast(r.message || "操作已执行");
          renderEngineWorkspace();
        } catch (err) { toast(err.message, "err"); }
      };
    });
    document.querySelectorAll("[data-raw]").forEach((b) => {
      b.onclick = async () => {
        const r = await api(`/api/config/raw?file=${b.dataset.raw}`);
        const pre = $("raw-cfg-box");
        pre.classList.remove("hidden");
        pre.textContent = r.data.content;
      };
    });
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // WORKSPACE 6: LIVE LOGS & SECURITY VAULT (7/5 Split)
  // ═══════════════════════════════════════════════════════════════════════════

  async function renderConsoleWorkspace() {
    const [sRes, dashRes] = await Promise.all([api("/api/settings"), api("/api/dashboard")]);
    updateShellTelemetry(dashRes.data);
    const s = sRes.data;

    $("page-content").innerHTML = `
      <div class="ws-header reveal">
        <div>
          <h2 class="ws-title">日志与安全</h2>
          <p class="ws-sub">实时检索核心运行日志流，管理面板安全入口、登录凭据与 HTTPS 加密设置。</p>
        </div>
      </div>

      <div class="bento-7-5 reveal" style="--stagger:1">
        <section class="panel">
          <div class="panel-head">
            <div class="panel-title">${ICO.terminal}<span>实时核心日志流</span></div>
            <div class="row-inline">
              <select id="log-src" class="input-compact">
                <option value="singbox" ${state.lastLogSource === "singbox" ? "selected" : ""}>Sing-box 主力日志</option>
                <option value="panel" ${state.lastLogSource === "panel" ? "selected" : ""}>Web 面板日志</option>
                <option value="xray-error" ${state.lastLogSource === "xray-error" ? "selected" : ""}>Xray 辅助日志</option>
                <option value="expire" ${state.lastLogSource === "expire" ? "selected" : ""}>月度重置与到期日志</option>
              </select>
              <input id="log-q" type="text" class="input-compact" placeholder="关键字过滤..." style="width:136px">
              <label class="row-inline" style="font-size:12px;cursor:pointer;color:var(--ink-secondary)">
                <input type="checkbox" id="log-auto" style="width:14px;height:14px;accent-color:var(--accent)">
                <span>自动追踪</span>
              </label>
              <button type="button" class="btn btn-secondary btn-xs" id="log-load-btn">${ICO.refresh}<span>刷新</span></button>
            </div>
          </div>
          <pre id="log-view-box" class="terminal-box" style="min-height:440px">正在读取日志...</pre>
        </section>

        <div class="form-stack">
          <section class="panel">
            <div class="panel-head">
              <div class="panel-title">${ICO.shield}<span>面板访问与安全设置</span></div>
            </div>
            <form id="settings-form" class="form-grid">
              <div class="field"><label>面板标题</label><input name="title" type="text" value="${esc(s.title)}"></div>
              <div class="field"><label>管理员账号</label><input name="username" type="text" value="${esc(s.username)}"></div>
              <div class="field"><label>当前密码 (修改账号/密码必填)</label><input name="current_password" type="password" autocomplete="current-password" placeholder="仅修改账号或密码时填写"></div>
              <div class="field"><label>新密码 (留空不改)</label><input name="new_password" type="password" autocomplete="new-password" placeholder="至少 8 位字符"></div>
              <div class="field"><label>监听地址 (0.0.0.0 或 127.0.0.1)</label><input name="host" type="text" class="mono" value="${esc(s.host || "0.0.0.0")}"></div>
              <div class="field"><label>监听端口</label><input name="port" type="number" class="mono" value="${esc(s.port)}"></div>
              <div class="field full">
                <label>安全入口路径 (Base Path)</label>
                <input name="base_path" type="text" class="mono" value="${esc(s.base_path)}">
              </div>
              <div class="field full">
                <label>对外节点连接地址（域名 / IPv6 / IPv4；留空自动探测）</label>
                <input name="node_address" type="text" class="mono" value="${esc(s.node_address || "")}" placeholder="例如 node.example.com">
              </div>
              <div class="field full">
                <label class="switch-row"><span>启用面板 HTTPS 加密监听</span><input type="checkbox" name="tls_enabled" ${s.tls_enabled ? "checked" : ""}></label>
              </div>
              <div class="field"><label>证书路径 (.crt)</label><input name="tls_cert" type="text" class="mono" value="${esc(s.tls_cert || "/etc/vless-reality/certs/server.crt")}"></div>
              <div class="field"><label>私钥路径 (.key)</label><input name="tls_key" type="text" class="mono" value="${esc(s.tls_key || "/etc/vless-reality/certs/server.key")}"></div>
              <div class="field full">
                <label class="switch-row"><span>信任本机反代 X-Forwarded-* 头（仅在 Nginx/Caddy 反代后开启）</span><input type="checkbox" name="trust_proxy_headers" ${s.trust_proxy_headers ? "checked" : ""}></label>
              </div>
              <div class="field full" style="margin-top:4px">
                <button type="submit" class="btn btn-primary btn-block">保存安全设置</button>
              </div>
            </form>
          </section>

          <details class="accordion">
            <summary style="color:var(--danger)">危险操作：完全卸载所有代理节点</summary>
            <div class="accordion-body">
              <form id="uninstall-form" class="form-stack">
                <label class="switch-row"><span>卸载后保留 Web 面板继续运行</span><input type="checkbox" name="keep_panel" checked></label>
                <div class="field">
                  <label>输入 UNINSTALL 确认卸载</label>
                  <input name="confirm" type="text" class="mono" placeholder="UNINSTALL" required>
                </div>
                <div style="display:flex;justify-content:flex-end">
                  <button type="submit" class="btn btn-danger btn-sm">确认卸载全部代理</button>
                </div>
              </form>
            </div>
          </details>
        </div>
      </div>
    `;

    const loadLogs = async () => {
      state.lastLogSource = $("log-src").value;
      const r = await api(`/api/logs?source=${encodeURIComponent(state.lastLogSource)}&lines=160&q=${encodeURIComponent($("log-q").value.trim())}`);
      const box = $("log-view-box");
      if (box) {
        box.textContent = (r.data.lines || []).join("\n") || "(暂无日志输出)";
        box.scrollTop = box.scrollHeight;
      }
    };
    $("log-load-btn").onclick = loadLogs;
    $("log-src").onchange = loadLogs;
    $("log-q").oninput = loadLogs;
    $("log-auto").onchange = (e) => {
      if (state.logTimer) { clearInterval(state.logTimer); state.logTimer = null; }
      if (e.target.checked) state.logTimer = setInterval(loadLogs, 3000);
    };
    await loadLogs();

    $("settings-form").onsubmit = async (e) => {
      e.preventDefault();
      const f = e.target;
      try {
        const r = await api("/api/settings", {
          method: "POST",
          body: {
            title: f.title.value.trim(),
            username: f.username.value.trim(),
            current_password: f.current_password.value,
            new_password: f.new_password.value,
            host: f.host.value.trim(),
            port: Number(f.port.value),
            node_address: f.node_address.value.trim(),
            base_path: f.base_path.value.trim(),
            tls_enabled: f.tls_enabled.checked,
            tls_cert: f.tls_cert.value.trim(),
            tls_key: f.tls_key.value.trim(),
            trust_proxy_headers: f.trust_proxy_headers.checked,
          },
        });
        toast(r.message || "安全设置已保存");
      } catch (err) { toast(err.message, "err"); }
    };
    $("uninstall-form").onsubmit = async (e) => {
      e.preventDefault();
      const f = e.target;
      try {
        const r = await api("/api/uninstall", { method: "POST", body: { confirm: f.confirm.value.trim(), keep_panel: f.keep_panel.checked } });
        watchTask(r.task_id, "完全卸载代理节点");
      } catch (err) { toast(err.message, "err"); }
    };
  }

  // ── Navigation, Layout-Matched Skeleton Loaders & Bootstrap ────────────────

  function clearPageTimers() {
    if (state.logTimer) { clearInterval(state.logTimer); state.logTimer = null; }
  }

  function renderSkeletonFor(page) {
    if (page === "overview") {
      return `
        <div class="bento-8-4">
          <div class="skeleton-block" style="height:360px"></div>
          <div class="skeleton-block" style="height:360px"></div>
        </div>
        <div class="bento-7-5">
          <div class="skeleton-block" style="height:240px"></div>
          <div class="skeleton-block" style="height:240px"></div>
        </div>`;
    }
    return `
      <div class="skeleton-block" style="height:56px"></div>
      <div class="bento-7-5">
        <div class="skeleton-block" style="height:340px"></div>
        <div class="skeleton-block" style="height:340px"></div>
      </div>`;
  }

  function showLogin() {
    clearPageTimers();
    if (state.speedTimer) { clearInterval(state.speedTimer); state.speedTimer = null; }
    closeMobileMenu();
    $("app-shell").classList.add("hidden");
    $("login-view").classList.remove("hidden");
  }

  function showApp(username, title, demoMode) {
    state.demoMode = !!demoMode;
    $("login-view").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    const u = username || "admin";
    $("topbar-user").textContent = u;
    $("topbar-avatar").textContent = u.charAt(0).toUpperCase();
    const fullTitle = title || "VLESS-Web";
    const shortBrand = fullTitle.split(/\s+/)[0] || "VLESS-Web";
    $("brand-title").textContent = shortBrand;
    $("brand-title").title = fullTitle;
    document.title = `${fullTitle} · 遥测控制台`;
    $("demo-pill").classList.toggle("hidden", !demoMode);
    applyRailState();
    startSpeedTicker();
    navigate(state.page);
  }

  function navigate(page) {
    clearPageTimers();
    closeMobileMenu();
    state.page = PAGE_TITLES[page] ? page : "overview";
    if ($("topbar-page-title")) $("topbar-page-title").textContent = PAGE_TITLES[state.page];
    document.querySelectorAll("#primary-nav .nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.page === state.page);
    });
    $("page-content").innerHTML = renderSkeletonFor(state.page);
    refreshCurrentPage();
  }

  async function refreshCurrentPage() {
    const map = {
      overview: renderOverviewWorkspace,
      nodes: renderNodesWorkspace,
      access: renderAccessWorkspace,
      routing: renderRoutingWorkspace,
      engine: renderEngineWorkspace,
      console: renderConsoleWorkspace,
    };
    try {
      await (map[state.page] || renderOverviewWorkspace)();
    } catch (err) {
      $("page-content").innerHTML = `<div class="banner banner-danger">加载工作区失败：${esc(err.message)}</div>`;
    }
  }

  async function init() {
    applyTheme(false);

    $("login-theme-toggle").onclick = toggleTheme;
    $("btn-theme").onclick = toggleTheme;

    $("toggle-pass-vis").onclick = () => {
      const inp = $("login-pass");
      const show = inp.type === "password";
      inp.type = show ? "text" : "password";
      $("toggle-pass-vis").innerHTML = show ? ICO.eyeOff : ICO.eye;
    };

    $("btn-collapse-rail").onclick = (e) => {
      e.stopPropagation();
      state.railCollapsed = !state.railCollapsed;
      applyRailState();
    };
    $("sidebar-home-btn").onclick = () => navigate("overview");
    $("btn-mobile-menu").onclick = openMobileMenu;
    $("sidebar-scrim").onclick = closeMobileMenu;

    $("btn-quick-deploy").onclick = () => openDeployDrawer();
    $("deploy-close").onclick = closeDeployDrawer;
    $("deploy-backdrop").onclick = closeDeployDrawer;

    $("btn-cmdk").onclick = openCommandPalette;
    $("btn-tasks-drawer").onclick = showTasksModal;
    $("modal-close").onclick = closeModal;
    $("modal-overlay").onclick = (e) => { if (e.target.id === "modal-overlay") closeModal(); };
    $("task-drawer-close").onclick = () => $("task-drawer").classList.add("hidden");

    $("btn-refresh").onclick = () => {
      const ico = $("btn-refresh").querySelector(".refresh-ico");
      if (ico) { ico.classList.remove("spinning"); void ico.offsetWidth; ico.classList.add("spinning"); }
      refreshCurrentPage();
    };

    $("btn-logout").onclick = async () => {
      if (!confirm("确认退出当前管理会话？")) return;
      await api("/api/auth/logout", { method: "POST" }).catch(() => {});
      showLogin();
    };

    document.querySelectorAll("#primary-nav .nav-item").forEach((b) => {
      b.onclick = () => navigate(b.dataset.page);
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeModal();
        closeDeployDrawer();
        closeMobileMenu();
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k" && !$("app-shell").classList.contains("hidden")) {
        e.preventDefault();
        openCommandPalette();
      }
    });

    $("login-form").onsubmit = async (e) => {
      e.preventDefault();
      $("login-error").classList.add("hidden");
      const btn = $("login-submit-btn");
      btn.disabled = true;
      try {
        await api("/api/auth/login", {
          method: "POST",
          body: { username: $("login-user").value.trim(), password: $("login-pass").value },
        });
        const me = await api("/api/auth/me");
        showApp(me.username, me.title, me.demo_mode);
      } catch (err) {
        $("login-error").textContent = err.message;
        $("login-error").classList.remove("hidden");
      } finally {
        btn.disabled = false;
      }
    };

    try {
      const me = await api("/api/auth/me");
      if ($("login-brand-name")) $("login-brand-name").textContent = me.title || "VLESS-Web";
      $("demo-banner-login").classList.toggle("hidden", !me.demo_mode);
      if (me.authenticated) showApp(me.username, me.title, me.demo_mode);
      else showLogin();
    } catch {
      showLogin();
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
