/* BECETTI SOC — shared client library: API, icons, SVG charts, live stream. */
(function (global) {
  "use strict";

  // ------------------------------------------------------------------ helpers
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const num = (n) => (n == null ? "—" : Number(n).toLocaleString("en-US"));
  const compact = (n) => {
    if (n == null) return "—";
    const a = Math.abs(n);
    if (a >= 1e9) return (n / 1e9).toFixed(1) + "B";
    if (a >= 1e6) return (n / 1e6).toFixed(1) + "M";
    if (a >= 1e3) return (n / 1e3).toFixed(1) + "k";
    return String(n);
  };
  const bytes = (n) => {
    if (n == null) return "—";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    let v = n;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return `${v.toFixed(v < 10 && i > 0 ? 1 : 0)} ${units[i]}`;
  };
  const time = (iso, withDate = false) => {
    if (!iso) return "—";
    const d = new Date(iso);
    if (isNaN(d)) return String(iso);
    const hh = String(d.getHours()).padStart(2, "0");
    const mm = String(d.getMinutes()).padStart(2, "0");
    const ss = String(d.getSeconds()).padStart(2, "0");
    if (withDate) return `${d.getMonth() + 1}/${d.getDate()} ${hh}:${mm}:${ss}`;
    return `${hh}:${mm}:${ss}`;
  };
  const ago = (iso) => {
    if (!iso) return "—";
    const s = (Date.now() - new Date(iso).getTime()) / 1000;
    if (isNaN(s)) return "—";
    if (s < 60) return `${Math.max(0, Math.round(s))}s ago`;
    if (s < 3600) return `${Math.round(s / 60)}m ago`;
    if (s < 86400) return `${Math.round(s / 3600)}h ago`;
    return `${Math.round(s / 86400)}d ago`;
  };
  const debounce = (fn, ms = 220) => {
    let t;
    return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
  };

  // -------------------------------------------------------------------- icons
  const ICONS = {
    shield: '<path d="M12 3l7 3v6c0 4.2-2.9 7.6-7 9-4.1-1.4-7-4.8-7-9V6l7-3z"/>',
    dashboard: '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/>',
    engines: '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M19.1 4.9L17 7M7 17l-2.1 2.1"/>',
    findings: '<path d="M10.3 3.9l-7 12.1A1.6 1.6 0 004.7 18h14.6a1.6 1.6 0 001.4-2.4l-7-12.1a1.6 1.6 0 00-2.8 0z"/><path d="M12 9v4M12 16.5v.01"/>',
    activity: '<path d="M3 12h3.5l2.5-7 4 14 2.5-7H21"/>',
    network: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 3 2.5 15 0 18M12 3c-2.5 3-2.5 15 0 18"/>',
    rules: '<path d="M6 3h9l4 4v14H6z"/><path d="M9 9h6M9 13h6M9 17h4"/>',
    attack: '<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3.4"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/>',
    telemetry: '<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6"/><path d="M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/>',
    scan: '<path d="M4 8V5a1 1 0 011-1h3M20 8V5a1 1 0 00-1-1h-3M4 16v3a1 1 0 001 1h3M20 16v3a1 1 0 01-1 1h-3M3 12h18"/>',
    search: '<circle cx="11" cy="11" r="7"/><path d="M16.5 16.5L21 21"/>',
    moon: '<path d="M20 14.5A8.5 8.5 0 019.5 4a7 7 0 1010.5 10.5z"/>',
    sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M19.1 4.9l-1.4 1.4M6.3 17.7l-1.4 1.4"/>',
    refresh: '<path d="M20 11a8 8 0 10-2.3 5.7M20 5v6h-6"/>',
    close: '<path d="M6 6l12 12M18 6L6 18"/>',
    chevron: '<path d="M9 6l6 6-6 6"/>',
    download: '<path d="M12 3v12M7 11l5 5 5-5M4 20h16"/>',
    cpu: '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/>',
    alert: '<circle cx="12" cy="12" r="9"/><path d="M12 7.5v5M12 16v.01"/>',
    check: '<path d="M5 13l4 4L19 7"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 000 18 15 15 0 000-18z"/>',
    layers: '<path d="M12 3l9 5-9 5-9-5 9-5z"/><path d="M3 13l9 5 9-5M3 17.5l9 5 9-5"/>',
    terminal: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M13 15h4"/>',
    file: '<path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5"/>',
    lock: '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 018 0v3"/>',
    search2: '<circle cx="11" cy="11" r="7"/><path d="M16.5 16.5L21 21"/>',
    filter: '<path d="M3 5h18l-7 8v6l-4 2v-8z"/>',
    bell: '<path d="M18 9a6 6 0 10-12 0c0 6-3 7-3 7h18s-3-1-3-7z"/><path d="M10.5 20a2 2 0 003 0"/>',
    palette: '<circle cx="12" cy="12" r="9"/><circle cx="9" cy="9" r="1.2"/><circle cx="15" cy="9" r="1.2"/><circle cx="9.5" cy="15" r="1.2"/>',
    play: '<path d="M7 4l13 8-13 8z"/>',
    target: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4.5"/><circle cx="12" cy="12" r="1"/>',
    bolt: '<path d="M13 2L4 14h6l-1 8 9-12h-6z"/>',
  };

  function icon(name, size = 15, cls = "") {
    const body = ICONS[name] || ICONS.shield;
    return `<svg class="${cls}" viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
  }

  // --------------------------------------------------------------------- API
  async function api(path, opts = {}) {
    const res = await fetch(path, {
      headers: { "Content-Type": "application/json" },
      cache: "no-store",
      ...opts,
      body: opts.body && typeof opts.body !== "string" ? JSON.stringify(opts.body) : opts.body,
    });
    if (!res.ok) {
      let detail = "";
      try { detail = (await res.json()).error || ""; } catch (e) { /* ignore */ }
      throw new Error(`${res.status} ${detail || res.statusText}`);
    }
    return res.json();
  }

  // ------------------------------------------------------------- tooltips
  let tipEl = null;
  function ensureTip() {
    if (!tipEl) {
      tipEl = document.createElement("div");
      tipEl.className = "chart-tip";
      document.body.appendChild(tipEl);
    }
    return tipEl;
  }
  function showTip(html, x, y) {
    const el = ensureTip();
    el.innerHTML = html;
    el.style.left = `${x}px`;
    el.style.top = `${y}px`;
    el.style.opacity = "1";
  }
  function hideTip() { if (tipEl) tipEl.style.opacity = "0"; }

  function attachHover(svg, nodes, formatter) {
    nodes.forEach((n) => {
      n.addEventListener("mousemove", (ev) => {
        showTip(formatter(n.__data), ev.clientX, ev.clientY);
        n.style.opacity = "1";
      });
      n.addEventListener("mouseleave", () => { hideTip(); n.style.opacity = ""; });
    });
  }

  // ----------------------------------------------------------------- colours
  // Spec palette: Critical #EF4444 · Major/High #F59E0B · Minor #10B981 · Info #06B6D4
  const SEV_COLORS = { critical: "#ef4444", high: "#f59e0b", medium: "#eab308", low: "#10b981", info: "#06b6d4" };
  const ENGINE_COLORS = {
    defender: "#2ee6ff", yara: "#7b61ff", clamav: "#34d399", eventlog: "#ffb84d",
    sysmon: "#ff7ab6", sigma: "#a06bff", osquery: "#4cc9f0", zeek: "#ffd166",
  };
  const PALETTE = ["#3b82f6", "#8b6ff0", "#06b6d4", "#10b981", "#eab308", "#f59e0b", "#ef4444", "#a78bfa"];

  // -------------------------------------------------------------- SVG charts
  const SVGNS = "http://www.w3.org/2000/svg";

  function svgEl(name, attrs = {}) {
    const el = document.createElementNS(SVGNS, name);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    return el;
  }

  /**
   * Smooth-ish area/line chart.
   * series: [{ key, color, values: number[], fill?: bool }]
   */
  function areaChart(host, { series, labels, height = 170, yTicks = 4, baseline = true, maxY = null, formatY = num }) {
    host.innerHTML = "";
    const w = Math.max(240, host.clientWidth || 420);
    const h = height;
    const pad = { t: 12, r: 8, b: 20, l: 34 };
    const iw = w - pad.l - pad.r;
    const ih = h - pad.t - pad.b;
    const n = labels.length || 1;
    let max = maxY;
    if (max == null) {
      max = Math.max(1, ...series.flatMap((s) => s.values));
      max = Math.ceil(max * 1.15);
    }
    const svg = svgEl("svg", { class: "chart", width: "100%", height: h, viewBox: `0 0 ${w} ${h}`, preserveAspectRatio: "none" });

    // grid + y axis
    for (let i = 0; i <= yTicks; i++) {
      const y = pad.t + (ih * i) / yTicks;
      svg.appendChild(svgEl("line", { class: "grid-line", x1: pad.l, x2: w - pad.r, y1: y, y2: y }));
      const val = max - (max * i) / yTicks;
      const t = svgEl("text", { class: "axis-text", x: pad.l - 6, y: y + 3, "text-anchor": "end" });
      t.textContent = formatY(Math.round(val));
      svg.appendChild(t);
    }

    // x labels (sparse)
    const step = Math.max(1, Math.ceil(n / 7));
    labels.forEach((lab, i) => {
      if (i % step !== 0 && i !== n - 1) return;
      const x = pad.l + (iw * i) / Math.max(1, n - 1);
      const t = svgEl("text", { class: "axis-text", x, y: h - 5, "text-anchor": "middle" });
      t.textContent = lab;
      svg.appendChild(t);
    });

    const xAt = (i) => pad.l + (iw * i) / Math.max(1, n - 1);
    const yAt = (v) => pad.t + ih - (clamp(v, 0, max) / max) * ih;

    series.forEach((s, si) => {
      if (!s.values.length) return;
      const pts = s.values.map((v, i) => [xAt(i), yAt(v)]);
      // smooth path (monotone-ish catmull-rom → bezier)
      let d = `M ${pts[0][0]} ${pts[0][1]}`;
      for (let i = 0; i < pts.length - 1; i++) {
        const p0 = pts[i - 1] || pts[i];
        const p1 = pts[i];
        const p2 = pts[i + 1];
        const p3 = pts[i + 2] || p2;
        const c1x = p1[0] + (p2[0] - p0[0]) / 6.2;
        const c1y = p1[1] + (p2[1] - p0[1]) / 6.2;
        const c2x = p2[0] - (p3[0] - p1[0]) / 6.2;
        const c2y = p2[1] - (p3[1] - p1[1]) / 6.2;
        d += ` C ${c1x} ${c1y}, ${c2x} ${c2y}, ${p2[0]} ${p2[1]}`;
      }
      const gid = `grad-${s.key}-${si}-${Math.random().toString(36).slice(2, 7)}`;
      if (s.fill !== false) {
        const defs = svgEl("defs");
        const lg = svgEl("linearGradient", { id: gid, x1: "0", y1: "0", x2: "0", y2: "1" });
        lg.appendChild(svgEl("stop", { offset: "0%", "stop-color": s.color, "stop-opacity": "0.34" }));
        lg.appendChild(svgEl("stop", { offset: "100%", "stop-color": s.color, "stop-opacity": "0.01" }));
        defs.appendChild(lg);
        svg.appendChild(defs);
        svg.appendChild(svgEl("path", {
          d: `${d} L ${pts[pts.length - 1][0]} ${pad.t + ih} L ${pts[0][0]} ${pad.t + ih} Z`,
          fill: `url(#${gid})`, stroke: "none",
        }));
      }
      svg.appendChild(svgEl("path", { d, class: "series-line", stroke: s.color }));
      s.values.forEach((v, i) => {
        const c = svgEl("circle", { cx: xAt(i), cy: yAt(v), r: 8, fill: "transparent", style: "cursor:crosshair" });
        c.__data = { label: labels[i], value: v, key: s.key, color: s.color };
        c.addEventListener("mousemove", (ev) => showTip(
          `<div class="t">${esc(labels[i])}</div><div class="row"><span>${esc(s.key)}</span><b style="color:${s.color}">${formatY(v)}</b></div>`,
          ev.clientX, ev.clientY,
        ));
        c.addEventListener("mouseleave", hideTip);
        svg.appendChild(c);
      });
    });

    if (baseline) svg.appendChild(svgEl("line", { class: "grid-line", x1: pad.l, x2: w - pad.r, y1: pad.t + ih, y2: pad.t + ih }));
    host.appendChild(svg);
  }

  function barChart(host, { values, labels, height = 150, color = "#2ee6ff", colors = null, format = num }) {
    host.innerHTML = "";
    const w = Math.max(220, host.clientWidth || 380);
    const h = height;
    const pad = { t: 8, r: 4, b: 18, l: 28 };
    const iw = w - pad.l - pad.r;
    const ih = h - pad.t - pad.b;
    const n = values.length || 1;
    const max = Math.max(1, ...values) * 1.1;
    const svg = svgEl("svg", { class: "chart", width: "100%", height: h, viewBox: `0 0 ${w} ${h}`, preserveAspectRatio: "none" });
    for (let i = 0; i <= 3; i++) {
      const y = pad.t + (ih * i) / 3;
      svg.appendChild(svgEl("line", { class: "grid-line", x1: pad.l, x2: w - pad.r, y1: y, y2: y }));
      const t = svgEl("text", { class: "axis-text", x: pad.l - 5, y: y + 3, "text-anchor": "end" });
      t.textContent = compact(Math.round(max - (max * i) / 3));
      svg.appendChild(t);
    }
    const bw = (iw / n) * 0.62;
    values.forEach((v, i) => {
      const x = pad.l + (iw * i) / n + (iw / n - bw) / 2;
      const bh = Math.max(1, (v / max) * ih);
      const gid = `barg-${i}-${Math.random().toString(36).slice(2, 6)}`;
      const defs = svgEl("defs");
      const lg = svgEl("linearGradient", { id: gid, x1: "0", y1: "0", x2: "0", y2: "1" });
      const c = colors ? colors[i % colors.length] : color;
      lg.appendChild(svgEl("stop", { offset: "0%", "stop-color": c, "stop-opacity": "0.95" }));
      lg.appendChild(svgEl("stop", { offset: "100%", "stop-color": c, "stop-opacity": "0.25" }));
      defs.appendChild(lg); svg.appendChild(defs);
      const r = Math.min(4, bw / 2);
      const rect = svgEl("rect", {
        x, y: pad.t + ih - bh, width: bw, height: bh, rx: r,
        fill: `url(#${gid})`, style: "cursor:pointer",
      });
      rect.addEventListener("mousemove", (ev) => showTip(
        `<div class="t">${esc(labels[i] ?? i)}</div><div class="row"><span>value</span><b style="color:${c}">${format(v)}</b></div>`,
        ev.clientX, ev.clientY));
      rect.addEventListener("mouseleave", hideTip);
      svg.appendChild(rect);
    });
    labels.forEach((lab, i) => {
      const step = Math.max(1, Math.ceil(n / 8));
      if (i % step !== 0) return;
      const t = svgEl("text", { class: "axis-text", x: pad.l + (iw * i) / n + iw / n / 2, y: h - 4, "text-anchor": "middle" });
      t.textContent = lab;
      svg.appendChild(t);
    });
    host.appendChild(svg);
  }

  function donutChart(host, { segments, size = 132, thickness = 13, centerLabel = "", centerValue = "" }) {
    host.innerHTML = "";
    const total = segments.reduce((a, s) => a + s.value, 0);
    const r = size / 2;
    const ir = r - thickness;
    const svg = svgEl("svg", { class: "chart", width: size, height: size, viewBox: `0 0 ${size} ${size}` });
    const g = svgEl("g", { transform: `translate(${r},${r}) rotate(-90)` });
    const circ = 2 * Math.PI * ((r + ir) / 2);
    if (total <= 0) {
      g.appendChild(svgEl("circle", { r: (r + ir) / 2, fill: "none", stroke: "rgba(120,150,220,.16)", "stroke-width": thickness }));
    } else {
      let offset = 0;
      segments.forEach((s) => {
        const frac = s.value / total;
        const arc = svgEl("circle", {
          r: (r + ir) / 2, fill: "none", stroke: s.color, "stroke-width": thickness,
          "stroke-dasharray": `${Math.max(0, frac * circ - 1.5)} ${circ}`, "stroke-dashoffset": -offset,
          "stroke-linecap": "butt", style: "cursor:pointer;transition:stroke-width .15s",
        });
        arc.addEventListener("mousemove", (ev) => {
          arc.setAttribute("stroke-width", thickness + 3);
          showTip(`<div class="row"><span style="color:${s.color}">${esc(s.label)}</span><b>${num(s.value)}</b></div><div class="t">${((s.value / total) * 100).toFixed(1)}%</div>`, ev.clientX, ev.clientY);
        });
        arc.addEventListener("mouseleave", () => { arc.setAttribute("stroke-width", thickness); hideTip(); });
        g.appendChild(arc);
        offset += frac * circ;
      });
    }
    svg.appendChild(g);
    host.appendChild(svg);
    if (centerValue !== "" || centerLabel) {
      const c = document.createElement("div");
      c.className = "gauge";
      c.style.position = "absolute";
      host.style.position = "relative";
      host.appendChild(c);
    }
    host.dataset.centerValue = centerValue;
    host.dataset.centerLabel = centerLabel;
    const overlay = document.createElement("div");
    overlay.className = "donut-center";
    overlay.style.cssText = `position:absolute;inset:0;display:grid;place-content:center;text-align:center;pointer-events:none`;
    overlay.innerHTML = `<b>${esc(centerValue)}</b><span>${esc(centerLabel)}</span>`;
    host.appendChild(overlay);
  }

  function gauge(host, { value, max = 100, size = 128, label = "", color = "#2ee6ff", color2 = "#7b61ff", suffix = "" }) {
    host.innerHTML = "";
    host.style.position = "relative";
    const stroke = 11;
    const r = size / 2 - stroke;
    const cx = size / 2;
    const cy = size / 2;
    const start = Math.PI * 0.75;
    const sweep = Math.PI * 1.5;
    const frac = clamp(value / max, 0, 1);
    const svg = svgEl("svg", { width: size, height: size, viewBox: `0 0 ${size} ${size}`, class: "chart" });
    const arcPath = (t0, t1) => {
      const a0 = start + sweep * t0;
      const a1 = start + sweep * t1;
      const x0 = cx + r * Math.cos(a0);
      const y0 = cy + r * Math.sin(a0);
      const x1 = cx + r * Math.cos(a1);
      const y1 = cy + r * Math.sin(a1);
      const large = a1 - a0 > Math.PI ? 1 : 0;
      return `M ${x0} ${y0} A ${r} ${r} 0 ${large} 1 ${x1} ${y1}`;
    };
    const gid = `g-${Math.random().toString(36).slice(2, 7)}`;
    const defs = svgEl("defs");
    const lg = svgEl("linearGradient", { id: gid, x1: "0", y1: "1", x2: "1", y2: "0" });
    lg.appendChild(svgEl("stop", { offset: "0%", "stop-color": color }));
    lg.appendChild(svgEl("stop", { offset: "100%", "stop-color": color2 }));
    defs.appendChild(lg); svg.appendChild(defs);
    svg.appendChild(svgEl("path", { d: arcPath(0, 1), fill: "none", stroke: "rgba(120,150,220,.15)", "stroke-width": stroke, "stroke-linecap": "round" }));
    if (frac > 0.002) {
      svg.appendChild(svgEl("path", { d: arcPath(0, frac), fill: "none", stroke: `url(#${gid})`, "stroke-width": stroke, "stroke-linecap": "round" }));
    }
    host.appendChild(svg);
    const center = document.createElement("div");
    center.className = "center";
    center.innerHTML = `<b>${value}${suffix}</b><span>${esc(label)}</span>`;
    host.appendChild(center);
  }

  function sparkline(host, values, color = "#2ee6ff", height = 34) {
    host.innerHTML = "";
    const w = Math.max(60, host.clientWidth || 120);
    const h = height;
    if (!values.length) values = [0, 0];
    const max = Math.max(1, ...values);
    const pts = values.map((v, i) => [ (w * i) / Math.max(1, values.length - 1), h - 3 - (v / max) * (h - 8) ]);
    let d = `M ${pts[0][0]} ${pts[0][1]}`;
    for (let i = 1; i < pts.length; i++) d += ` L ${pts[i][0]} ${pts[i][1]}`;
    const svg = svgEl("svg", { width: "100%", height: h, viewBox: `0 0 ${w} ${h}`, preserveAspectRatio: "none", class: "chart" });
    const gid = `sp-${Math.random().toString(36).slice(2, 7)}`;
    const defs = svgEl("defs");
    const lg = svgEl("linearGradient", { id: gid, x1: "0", y1: "0", x2: "0", y2: "1" });
    lg.appendChild(svgEl("stop", { offset: "0%", "stop-color": color, "stop-opacity": "0.42" }));
    lg.appendChild(svgEl("stop", { offset: "100%", "stop-color": color, "stop-opacity": "0" }));
    defs.appendChild(lg); svg.appendChild(defs);
    svg.appendChild(svgEl("path", { d: `${d} L ${w} ${h} L 0 ${h} Z`, fill: `url(#${gid})` }));
    svg.appendChild(svgEl("path", { d, fill: "none", stroke: color, "stroke-width": 1.8, "stroke-linecap": "round" }));
    host.appendChild(svg);
  }

  // ------------------------------------------------------------------- live
  /* Stacked bars: each label is one bucket, each series one band of the bar.
     A tooltip lists every series for the hovered bucket with its exact value. */
  function stackedBars(host, { labels, series, height = 190, format = num }) {
    host.innerHTML = "";
    const w = Math.max(240, host.clientWidth || 520);
    const h = height;
    const pad = { t: 10, r: 6, b: 20, l: 34 };
    const iw = w - pad.l - pad.r, ih = h - pad.t - pad.b;
    const n = Math.max(1, labels.length);
    const totals = labels.map((_, i) => series.reduce((a, s) => a + (s.values[i] || 0), 0));
    const max = Math.max(1, ...totals) * 1.12;
    const svg = svgEl("svg", { class: "chart", width: "100%", height: h, viewBox: `0 0 ${w} ${h}`, preserveAspectRatio: "none" });
    for (let i = 0; i <= 3; i++) {
      const y = pad.t + (ih * i) / 3;
      svg.appendChild(svgEl("line", { class: "grid-line", x1: pad.l, x2: w - pad.r, y1: y, y2: y }));
      const t = svgEl("text", { class: "axis-text", x: pad.l - 6, y: y + 3.5, "text-anchor": "end" });
      t.textContent = compact(Math.round(max - (max * i) / 3));
      svg.appendChild(t);
    }
    const slot = iw / n;
    const bw = Math.max(3, slot * 0.58);
    labels.forEach((lab, i) => {
      let y = pad.t + ih;
      series.forEach((s) => {
        const v = s.values[i] || 0;
        if (v <= 0) return;
        const bh = (v / max) * ih;
        y -= bh;
        const rect = svgEl("rect", {
          x: pad.l + slot * i + (slot - bw) / 2, y, width: bw, height: Math.max(1, bh),
          rx: Math.min(2, bw / 3), fill: s.color, "fill-opacity": "0.92", style: "cursor:pointer",
        });
        rect.addEventListener("mousemove", (ev) => showTip(
          `<div class="t">${esc(lab)}</div>` +
          series.map((k) => `<div class="row"><span>${esc(k.key)}</span><b style="color:${k.color}">${format(k.values[i] || 0)}</b></div>`).join("") +
          `<div class="row"><span>total</span><b>${format(totals[i])}</b></div>`, ev.clientX, ev.clientY));
        rect.addEventListener("mouseleave", hideTip);
        svg.appendChild(rect);
      });
    });
    const step = Math.max(1, Math.ceil(n / 10));
    labels.forEach((lab, i) => {
      if (i % step) return;
      const t = svgEl("text", { class: "axis-text", x: pad.l + slot * i + slot / 2, y: h - 5, "text-anchor": "middle" });
      t.textContent = lab;
      svg.appendChild(t);
    });
    host.appendChild(svg);
  }

  /* Several rings sharing one centre, each ring normalised on its own total.
     Used for engine-family readiness: an engine that reported nothing is a
     visible gap in its ring, not a full ring with muted colours. */
  function rings(host, { rings: list, size = 150, thickness = 9, gap = 5 }) {
    host.innerHTML = "";
    const r0 = size / 2;
    const svg = svgEl("svg", { class: "chart", width: size, height: size, viewBox: `0 0 ${size} ${size}` });
    const g = svgEl("g", { transform: `translate(${r0},${r0}) rotate(-90)` });
    svg.appendChild(g);
    list.forEach((ring, idx) => {
      const radius = r0 - 4 - idx * (thickness + gap);
      if (radius <= 4) return;
      const c = 2 * Math.PI * radius;
      const total = ring.segments.reduce((a, s) => a + s.value, 0) || 1;
      let offset = 0;
      ring.segments.forEach((seg) => {
        const frac = seg.value / total;
        if (frac <= 0) return;
        const arc = svgEl("circle", {
          cx: 0, cy: 0, r: radius, fill: "none", stroke: seg.color,
          "stroke-width": thickness, "stroke-linecap": "butt",
          "stroke-dasharray": `${Math.max(0.5, c * frac - 1.5)} ${c}`,
          "stroke-dashoffset": `${-c * offset}`, "stroke-opacity": "0.95",
        });
        arc.addEventListener("mousemove", (ev) => showTip(
          `<div class="t">${esc(ring.label)}</div><div class="row"><span>${esc(seg.label)}</span><b style="color:${seg.color}">${seg.value}</b></div>`,
          ev.clientX, ev.clientY));
        arc.addEventListener("mouseleave", hideTip);
        g.appendChild(arc);
        offset += frac;
      });
      if (total === 0) {
        g.appendChild(svgEl("circle", { cx: 0, cy: 0, r: radius, fill: "none", stroke: "var(--border-strong)", "stroke-width": thickness, "stroke-dasharray": "2 5" }));
      }
    });
    host.appendChild(svg);
  }

  function subscribe(onEvent) {
    if (!("EventSource" in global)) return null;
    let es;
    let retry = 0;
    const connect = () => {
      es = new EventSource("/api/stream");
      es.addEventListener("hello", (e) => { retry = 0; onEvent("hello", JSON.parse(e.data)); });
      ["metrics", "findings", "engine"].forEach((type) => {
        es.addEventListener(type, (e) => {
          try { onEvent(type, JSON.parse(e.data)); } catch (err) { /* ignore */ }
        });
      });
      es.onerror = () => {
        es.close();
        retry = Math.min(retry + 1, 6);
        setTimeout(connect, 1500 * retry);
      };
    };
    connect();
    return { close: () => es && es.close() };
  }

  // -------------------------------------------------------------------- toast
  function toast(message, kind = "") {
    let wrap = $(".toast-wrap");
    if (!wrap) {
      wrap = document.createElement("div");
      wrap.className = "toast-wrap";
      document.body.appendChild(wrap);
    }
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.innerHTML = `${icon(kind === "err" ? "alert" : "check", 14)}<span>${esc(message)}</span>`;
    wrap.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  global.BSO = {
    $, $$, esc, num, compact, bytes, time, ago, clamp, debounce,
    icon, api, subscribe, toast,
    SEV_COLORS, ENGINE_COLORS, PALETTE, stackedBars, rings,
    charts: { areaChart, barChart, donutChart, gauge, sparkline, stackedBars, rings },
  };
})(window);
