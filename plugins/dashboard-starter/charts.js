/* SPDX-License-Identifier: Apache-2.0 */
/* Live canvas charts; series are the store's metrics arrays (fixed length, newest last, null where
   the box could not measure). Charts draw on demand: once per 2 s sample, plus a short axis ease
   when the range changes, and otherwise only when size, theme, hover or visibility changes.
   No frame is requested while nothing moves or the tab is hidden: on the glass panels every
   frame recomposites the blurred page, so idle frames are what heats a laptop.
   Charts in a group share a hover cursor. */
"use strict";
(() => {
  const metrics = BM.store.metrics;
  const charts = new Set(), readouts = new Set();
  const colors = {};
  const hover = {group: null, frac: 0};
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
    invalidate();
  }
  function rgba(hex, a) {
    const h = String(hex || "#888888").replace("#", "");
    const full = h.length === 3 ? h.split("").map(c => c + c).join("") : h.slice(0, 6);
    const n = parseInt(full, 16) || 0;
    return `rgba(${n >> 16 & 255},${n >> 8 & 255},${n & 255},${a})`;
  }
  // Size the backing store once per resize; showing a hidden screen resizes from 0, which redraws it.
  const ro = new ResizeObserver(es => { for (const e of es) size(e.target); schedule(); });
  // Charts scrolled out of view are not drawn; they redraw when they scroll back in.
  const io = new IntersectionObserver(es => { for (const e of es) { e.target._seen = e.isIntersecting; if (e.isIntersecting) e.target._dirty = true; } schedule(); });
  function size(c) {
    const r = c.getBoundingClientRect(), k = dpr();
    c._w = r.width; c._h = r.height; c._dirty = true;
    const W = Math.max(1, Math.round(r.width * k)), H = Math.max(1, Math.round(r.height * k));
    if (c.width !== W) c.width = W;
    if (c.height !== H) c.height = H;
  }
  // A window dragged to a display of another density changes the scale without changing the layout: resize again.
  function watchDpr() {
    matchMedia(`(resolution: ${window.devicePixelRatio}dppx)`).addEventListener("change", () => {
      for (const c of charts) size(c);
      schedule(); watchDpr();
    }, {once: true});
  }
  /** Ease cur toward want over dt ms (time-based, so 60 and 120 Hz look alike); snaps once within
      0.5 % of the axis span, or when `done` (the ease has run EASE_MAX_MS). Returns [value, settled]. */
  const EASE = 0.12, EASE_MAX_MS = 700;   // share of the gap closed per 60 Hz frame; longest ease
  function ease(cur, want, dt, span, done) {
    if (cur == null || done || reduced || !Number.isFinite(cur)) return [want, true];
    const next = cur + (want - cur) * (1 - (1 - EASE) ** (Math.min(dt, 100) / (1000 / 60)));
    return Math.abs(want - next) <= Math.abs(span) * 0.005 ? [want, true] : [next, false];
  }
  const at = (arr, i) => arr[Math.max(0, Math.min(arr.length - 1, i))];
  /** The value under x; the newest sample sits at the right edge (null when unmeasured). */
  function valueAt(arr, x, w, win) {
    const back = (w - x) / (w / (win - 1)), n = arr.length;
    if (back <= 0) return arr[n - 1];
    const i = n - 1 - back, i0 = Math.max(0, Math.floor(i)), t = i - i0;
    const a = at(arr, i0), b = at(arr, i0 + 1);
    if (a == null || b == null) return a ?? b;
    return a + (b - a) * t;
  }
  function visibleRange(series, win) {
    let lo = Infinity, hi = -Infinity;
    for (const s of series) for (let i = s.length - win; i < s.length; i++) { const v = s[i]; if (v != null) { lo = Math.min(lo, v); hi = Math.max(hi, v); } }
    return [lo, hi];
  }
  /** Draw one chart; returns true while its axis is still easing (it wants another frame). */
  function draw(c, now) {
    const d = c._def, w = c._w, h = c._h; if (!w || !h) return false;
    const ctx = c.getContext("2d"), k = dpr();
    ctx.setTransform(k, 0, 0, k, 0, 0); ctx.clearRect(0, 0, w, h);
    const series = d.series.map(pick).filter(Boolean);
    if (!series.length) return false;
    const win = d.win || metrics.N, step = w / (win - 1), pad = d.kind === "spark" ? 2 : 4;
    const dim = typeof d.dim === "function" ? d.dim() : !!d.dim;
    const dt = d.t == null ? Infinity : now - d.t; d.t = now;
    const [vlo, vhi] = visibleRange(series, win);
    const target = vlo + "|" + vhi;                      // new data moves the target: ease for a fresh span
    if (!c._easing || d.target !== target) { d.easeFrom = now; d.target = target; }
    const done = now - d.easeFrom >= EASE_MAX_MS;
    let lo = 0, top, easing = false;
    if (d.range && Number.isFinite(vlo)) {               // sparkline shape: scale to the visible range, eased
      const span = Math.max(vhi - vlo, Math.abs(vhi) * 0.04, 1e-6);
      const [l, ls] = ease(d.lo, vlo - span * 0.25, dt, span, done), [hi, hs] = ease(d.hi, vhi + span * 0.25, dt, span, done);
      d.lo = l; d.hi = hi; easing = !ls || !hs;
      lo = d.lo; top = d.hi;
    } else if (d.max) top = Math.max(d.max(), 1e-6);
    else {                                                // autoscale, eased so the axis never jumps
      const want = Math.max(Number.isFinite(vhi) ? vhi * 1.25 : 1, d.floor || 1e-6);
      const [m, ms] = ease(d.m, want, dt, want, done); d.m = m; easing = !ms; top = d.m;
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
      const head = s[n - 1];
      ctx.beginPath();
      let pen = false, x0 = null, xl = null;
      for (let j = win; j >= 0; j--) {                  // j samples back from the newest, left to right
        const i = n - 1 - j; if (i < 0) continue;
        const v = s[i], x = w - j * step;
        if (v == null) { pen = false; continue; }
        if (!pen) { ctx.moveTo(x, y(v)); pen = true; x0 ??= x; } else ctx.lineTo(x, y(v));
        xl = x;
      }
      ctx.lineWidth = d.kind === "spark" ? 1.25 : 1.5; ctx.lineJoin = "round";
      ctx.strokeStyle = dim ? rgba(colors.stale, .6) : col; ctx.stroke();
      if (si === 0 && !dim && x0 != null && xl != null && d.fill !== false) {
        ctx.lineTo(xl, h); ctx.lineTo(x0, h); ctx.closePath();
        ctx.fillStyle = fillOf(c, ctx, col, h); ctx.fill();
      }
      if (!dim && head != null) {                       // the living head
        const hy = y(head);
        ctx.beginPath(); ctx.arc(w - (d.kind === "spark" ? 2 : 3.5), hy, d.kind === "spark" ? 1.75 : 2.75, 0, 7); ctx.fillStyle = col; ctx.fill();
      }
    });
    if (d.group && hover.group === d.group) {
      const x = Math.round(hover.frac * w) + .5;
      ctx.strokeStyle = rgba(colors["text-3"], .7); ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke();
      series.forEach((s, si) => {
        const v = valueAt(s, x, w, win); if (v == null) return;
        ctx.beginPath(); ctx.arc(x, y(v), 3.25, 0, 7); ctx.fillStyle = colors[d.color[si]] || colors["series-1"]; ctx.fill();
        ctx.lineWidth = 1.5; ctx.strokeStyle = colors["surface-solid"] || "#000"; ctx.stroke();
      });
    }
    return easing;
  }
  /** The area fill gradient, cached per chart until its colour or height changes. */
  function fillOf(c, ctx, col, h) {
    const key = col + "|" + h + "|" + c._def.kind;
    if (c._fillKey !== key) {
      const g = ctx.createLinearGradient(0, 0, 0, h);
      g.addColorStop(0, rgba(col, c._def.kind === "spark" ? .22 : .30)); g.addColorStop(1, rgba(col, 0));
      c._fill = g; c._fillKey = key;
    }
    return c._fill;
  }

  /* ---------- on-demand frames ---------- */
  let raf = 0;
  function schedule() { if (!raf && !document.hidden && charts.size) raf = requestAnimationFrame(frame); }
  /** Mark charts for a redraw (all, or one hover group) and ask for a frame. */
  function invalidate(group) {
    for (const c of charts) if (!group || c._def.group === group) c._dirty = true;
    schedule();
  }
  // An easing axis redraws at up to 30 fps: smooth at this size, half the frames of 60 Hz.
  const EASE_FRAME_MS = 1000 / 30 - 2;
  let lastDraw = -Infinity;
  function frame(now) {
    raf = 0;
    if (document.hidden) return;                          // visibilitychange redraws on return
    const easeDue = now - lastDraw >= EASE_FRAME_MS;
    let again = false, drew = false;
    for (const c of charts) {
      if (!c.isConnected) { charts.delete(c); ro.unobserve(c); io.unobserve(c); continue; }
      if (!c._seen || c.offsetParent === null) continue;  // stays dirty; drawn when shown again
      if (c._dirty || (c._easing && easeDue)) { c._dirty = false; c._easing = draw(c, now); drew = true; }
      again ||= c._easing;
    }
    if (drew) lastDraw = now;
    if (again) schedule();
  }

  /** Mount a chart. def: {kind: "strip"|"spark", group?, series: [array | () => array], color: [token],
      max?: () => number, floor?, limit?: () => number, dim?: () => boolean, win?, range?, fill?} */
  function mount(canvas, def) {
    canvas._def = def; canvas._seen = true; charts.add(canvas); ro.observe(canvas); io.observe(canvas); size(canvas); schedule();
    canvas.setAttribute("role", canvas.getAttribute("role") || "img");
  }
  /** A text readout bound to series. format(values) returns markup built with BM.ui.esc. */
  function readout(el, {group, series, format}) {
    el._ro = {group, series, format}; readouts.add(el); render(el, series.map(s => last(pick(s))));
  }
  const last = arr => { if (!arr) return null; for (let i = arr.length - 1; i >= Math.max(0, arr.length - 3); i--) if (arr[i] != null) return arr[i]; return null; };
  function render(el, values) { BM.ui.patch(el, el._ro.format(values)); }
  function updateReadouts() {
    if (document.hidden) return;                          // caught up on visibilitychange
    for (const el of readouts) {
      if (!el.isConnected) { readouts.delete(el); continue; }
      if (hover.group && el._ro.group === hover.group) continue;
      render(el, el._ro.series.map(s => last(pick(s))));
    }
    const word = live ? "now" : "paused";
    if (!hover.group) for (const t of document.querySelectorAll(".strip-f .t")) if (t.textContent !== word) t.textContent = word;
  }
  function onHover(e, c) {
    const r = c.getBoundingClientRect(), g = c.dataset.group;
    hover.group = g; hover.frac = Math.min(1, Math.max(0, (e.clientX - r.left) / r.width)); invalidate(g);
    const w = c._w, x = hover.frac * w, win = c._def.win || metrics.N;
    for (const el of readouts) if (el._ro.group === g && el.isConnected) render(el, el._ro.series.map(s => { const a = pick(s); return a ? valueAt(a, x, w, win) : null; }));
    const secs = Math.round(((w - x) / (w / (win - 1)) + 1) * metrics.interval);
    for (const t of document.querySelectorAll(`.strip-f[data-group="${g}"] .t`)) t.textContent = secs < 3 ? "now" : `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")} ago`;
  }
  function offHover() { const g = hover.group; hover.group = null; invalidate(g); updateReadouts(); }
  document.addEventListener("pointermove", e => {
    const c = e.target.closest?.("canvas[data-group]");
    if (c && c._def) onHover(e, c); else if (hover.group) offHover();
  });

  // The pointer left the window from a chart: no pointermove follows, so drop the hover line and cursor here.
  document.addEventListener("mouseout", e => { if (!e.relatedTarget && hover.group) offHover(); });
  BM.on("metrics", () => { updateReadouts(); invalidate(); });
  // A snapshot or preference can dim a chart or swap its series (a project stopped, staging down).
  BM.on("snapshot", () => invalidate());
  BM.on("prefs", () => invalidate());
  BM.on("theme", () => requestAnimationFrame(readColors));
  matchMedia("(prefers-color-scheme: dark)").addEventListener?.("change", () => requestAnimationFrame(readColors));
  document.addEventListener("visibilitychange", () => { if (!document.hidden) { updateReadouts(); invalidate(); } });
  function setLive(on) { live = on; frozen = new WeakMap(); if (!on) frozenAt = performance.now(); updateReadouts(); invalidate(); }
  function start() { readColors(); watchDpr(); }

  BM.charts = {mount, readout, start, setLive, readColors, get live() { return live; }, get frozenAt() { return frozenAt; }};
})();
