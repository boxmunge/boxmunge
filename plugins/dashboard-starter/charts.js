/* SPDX-License-Identifier: Apache-2.0 */
/* Live canvas charts. One animation loop draws every mounted chart; series are the store's
   metrics arrays (fixed length, newest last, null where the box could not measure).
   A new 2 s sample slides in quickly (SLIDE_MS) and the line then rests; charts in a group share a hover cursor. */
"use strict";
(() => {
  const metrics = BM.store.metrics;
  const charts = new Set(), readouts = new Set();
  const colors = {};
  const hover = {group: null, frac: 0, dirty: false};
  let live = true, frozenAt = 0, frozen = new WeakMap();
  // While paused, every chart and readout shows the series as they were at the pause.
  const view = arr => { if (live || !arr) return arr; if (!frozen.has(arr)) frozen.set(arr, arr.slice()); return frozen.get(arr); };
  const pick = s => view(typeof s === "function" ? s() : s);
  const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const dpr = () => Math.min(window.devicePixelRatio || 1, 2);

  function readColors() {
    const cs = getComputedStyle(document.documentElement);
    for (const k of ["series-1", "series-2", "series-3", "series-4", "series-5", "series-6", "text-3", "stale", "surface-solid"])
      colors[k] = cs.getPropertyValue("--bm-" + k).trim();
    hover.dirty = true;
  }
  function rgba(hex, a) {
    const h = String(hex || "#888888").replace("#", "");
    const full = h.length === 3 ? h.split("").map(c => c + c).join("") : h.slice(0, 6);
    const n = parseInt(full, 16) || 0;
    return `rgba(${n >> 16 & 255},${n >> 8 & 255},${n & 255},${a})`;
  }
  const ro = new ResizeObserver(es => { for (const e of es) size(e.target); });
  function size(c) {
    const r = c.getBoundingClientRect(), k = dpr();
    c._w = r.width; c._h = r.height;
    c.width = Math.max(1, Math.round(r.width * k)); c.height = Math.max(1, Math.round(r.height * k));
  }
  const SLIDE_MS = 220;   // a new sample slides in this fast, then the line rests until the next one
  function frac(now) {
    if (!live || reduced) return 1;
    return Math.min(1, Math.max(0, (now - metrics.lastAt) / SLIDE_MS));
  }
  const at = (arr, i) => arr[Math.max(0, Math.min(arr.length - 1, i))];
  /** The value under x, for the current scroll offset (null when unmeasured). */
  function valueAt(arr, f, x, w, win) {
    const step = w / (win - 1), k = (w - x) / step - f, n = arr.length;
    if (k <= -f) return arr[n - 1];
    const i = n - 2 - k, i0 = Math.max(0, Math.floor(i)), t = i - i0;
    const a = at(arr, i0), b = at(arr, i0 + 1);
    if (a == null || b == null) return a ?? b;
    return a + (b - a) * t;
  }
  function visibleRange(series, win) {
    let lo = Infinity, hi = -Infinity;
    for (const s of series) for (let i = s.length - win; i < s.length; i++) { const v = s[i]; if (v != null) { lo = Math.min(lo, v); hi = Math.max(hi, v); } }
    return [lo, hi];
  }
  function draw(c, now) {
    const d = c._def, w = c._w, h = c._h; if (!w || !h) return;
    const ctx = c.getContext("2d"), k = dpr();
    ctx.setTransform(k, 0, 0, k, 0, 0); ctx.clearRect(0, 0, w, h);
    const series = d.series.map(pick).filter(Boolean);
    if (!series.length) return;
    const f = frac(now), win = d.win || metrics.N, step = w / (win - 1), pad = d.kind === "spark" ? 2 : 4;
    const dim = typeof d.dim === "function" ? d.dim() : !!d.dim;
    let lo = 0, top;
    const [vlo, vhi] = visibleRange(series, win);
    if (d.range && Number.isFinite(vlo)) {               // sparkline shape: scale to the visible range, eased
      const span = Math.max(vhi - vlo, Math.abs(vhi) * 0.04, 1e-6);
      d.lo = d.lo ?? vlo; d.hi = d.hi ?? vhi + span;
      d.lo += (vlo - span * 0.25 - d.lo) * 0.08; d.hi += (vhi + span * 0.25 - d.hi) * 0.08;
      lo = d.lo; top = d.hi;
    } else if (d.max) top = Math.max(d.max(), 1e-6);
    else {                                                // autoscale, eased so the axis never jumps
      const want = Math.max(Number.isFinite(vhi) ? vhi * 1.25 : 1, d.floor || 1e-6);
      d.m = d.m ?? want; d.m += (want - d.m) * 0.06; top = d.m;
    }
    const y = v => h - pad - ((v - lo) / (top - lo || 1)) * (h - pad * 2);
    if (d.kind === "strip") {
      ctx.strokeStyle = rgba(colors["text-3"], 0.14); ctx.lineWidth = 1; ctx.setLineDash([2, 3]);
      ctx.beginPath(); ctx.moveTo(0, Math.round(h / 2) + .5); ctx.lineTo(w, Math.round(h / 2) + .5); ctx.stroke(); ctx.setLineDash([]);
    }
    if (d.limit) {
      const lim = d.limit();
      if (lim != null && lim <= top) {
        const ly = Math.round(y(lim)) + .5;
        ctx.strokeStyle = rgba(colors["text-3"], 0.55); ctx.setLineDash([3, 3]);
        ctx.beginPath(); ctx.moveTo(0, ly); ctx.lineTo(w, ly); ctx.stroke(); ctx.setLineDash([]);
      }
    }
    series.forEach((s, si) => {
      const col = colors[d.color[si]] || colors["series-1"], n = s.length;
      const last = s[n - 1], prev = s[n - 2];
      const head = last == null ? null : prev == null ? last : prev + (last - prev) * f;
      ctx.beginPath();
      let pen = false, x0 = null, xl = null;
      for (let kk = win - 1; kk >= 0; kk--) {
        const i = n - 2 - kk; if (i < 0) continue;
        const v = s[i], x = w - (kk + f) * step;
        if (x < -step) continue;
        if (v == null) { pen = false; continue; }
        if (!pen) { ctx.moveTo(x, y(v)); pen = true; x0 ??= x; } else ctx.lineTo(x, y(v));
        xl = x;
      }
      if (head != null && pen) { ctx.lineTo(w, y(head)); xl = w; }
      ctx.lineWidth = d.kind === "spark" ? 1.25 : 1.5; ctx.lineJoin = "round";
      ctx.strokeStyle = dim ? rgba(colors.stale, .6) : col; ctx.stroke();
      if (si === 0 && !dim && x0 != null && xl != null && d.fill !== false) {
        ctx.lineTo(xl, h); ctx.lineTo(x0, h); ctx.closePath();
        const g = ctx.createLinearGradient(0, 0, 0, h);
        g.addColorStop(0, rgba(col, d.kind === "spark" ? .22 : .30)); g.addColorStop(1, rgba(col, 0));
        ctx.fillStyle = g; ctx.fill();
      }
      if (!dim && head != null) {                       // the living head
        const hy = y(head);
        if (d.kind === "strip" && live && !reduced) {
          const ph = (now % 2000) / 2000;
          ctx.beginPath(); ctx.arc(w - 3.5, hy, 2.5 + ph * 6, 0, 7); ctx.fillStyle = rgba(col, .35 * (1 - ph)); ctx.fill();
        }
        ctx.beginPath(); ctx.arc(w - (d.kind === "spark" ? 2 : 3.5), hy, d.kind === "spark" ? 1.75 : 2.75, 0, 7); ctx.fillStyle = col; ctx.fill();
      }
    });
    if (d.group && hover.group === d.group) {
      const x = Math.round(hover.frac * w) + .5;
      ctx.strokeStyle = rgba(colors["text-3"], .7); ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke();
      series.forEach((s, si) => {
        const v = valueAt(s, f, x, w, win); if (v == null) return;
        ctx.beginPath(); ctx.arc(x, y(v), 3.25, 0, 7); ctx.fillStyle = colors[d.color[si]] || colors["series-1"]; ctx.fill();
        ctx.lineWidth = 1.5; ctx.strokeStyle = colors["surface-solid"] || "#000"; ctx.stroke();
      });
    }
  }
  let lastFrame = 0;
  function frame(now) {
    requestAnimationFrame(frame);
    if (document.hidden) return;
    if ((reduced || !live) && now - lastFrame < 500 && !hover.dirty) return;
    lastFrame = now; hover.dirty = false;
    for (const c of charts) {
      if (!c.isConnected) { charts.delete(c); ro.unobserve(c); continue; }
      if (c.offsetParent !== null) draw(c, now);
    }
  }

  /** Mount a chart. def: {kind: "strip"|"spark", group?, series: [array | () => array], color: [token],
      max?: () => number, floor?, limit?: () => number, dim?: () => boolean, win?, range?, fill?} */
  function mount(canvas, def) {
    canvas._def = def; charts.add(canvas); ro.observe(canvas); size(canvas);
    canvas.setAttribute("role", canvas.getAttribute("role") || "img");
  }
  /** A text readout bound to series. format(values) returns markup built with BM.ui.esc. */
  function readout(el, {group, series, format}) {
    el._ro = {group, series, format}; readouts.add(el); render(el, series.map(s => last(pick(s))));
  }
  const last = arr => { if (!arr) return null; for (let i = arr.length - 1; i >= Math.max(0, arr.length - 3); i--) if (arr[i] != null) return arr[i]; return null; };
  function render(el, values) { BM.ui.patch(el, el._ro.format(values)); }
  function updateReadouts() {
    for (const el of readouts) {
      if (!el.isConnected) { readouts.delete(el); continue; }
      if (hover.group && el._ro.group === hover.group) continue;
      render(el, el._ro.series.map(s => last(pick(s))));
    }
    for (const t of document.querySelectorAll(".strip-f .t")) if (!hover.group) t.textContent = live ? "now" : "paused";
  }
  function onHover(e, c) {
    const r = c.getBoundingClientRect(), g = c.dataset.group, f = frac(performance.now());
    hover.group = g; hover.frac = Math.min(1, Math.max(0, (e.clientX - r.left) / r.width)); hover.dirty = true;
    const w = c._w, x = hover.frac * w, win = c._def.win || metrics.N;
    for (const el of readouts) if (el._ro.group === g && el.isConnected) render(el, el._ro.series.map(s => { const a = pick(s); return a ? valueAt(a, f, x, w, win) : null; }));
    const secs = Math.round(((w - x) / (w / (win - 1)) + f) * metrics.interval);
    for (const t of document.querySelectorAll(`.strip-f[data-group="${g}"] .t`)) t.textContent = secs < 3 ? "now" : `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")} ago`;
  }
  function offHover() { hover.group = null; hover.dirty = true; updateReadouts(); }
  document.addEventListener("pointermove", e => {
    const c = e.target.closest?.("canvas[data-group]");
    if (c && c._def) onHover(e, c); else if (hover.group) offHover();
  });

  BM.on("metrics", updateReadouts);
  BM.on("theme", () => requestAnimationFrame(readColors));
  function setLive(on) { live = on; frozen = new WeakMap(); if (!on) frozenAt = performance.now(); hover.dirty = true; updateReadouts(); }
  function start() { readColors(); requestAnimationFrame(frame); }

  BM.charts = {mount, readout, start, setLive, readColors, get live() { return live; }, get frozenAt() { return frozenAt; }};
})();
