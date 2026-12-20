/* SPDX-License-Identifier: Apache-2.0 */
/* Box screen "By project" donuts: SVG rings, legends, the one active item the three charts share, pointer,
   touch and keyboard, the period picker and the ring tween. The figures come from share-model.js; home.js
   decides when to read and calls update(). Colours are CSS variables set with CSSOM (the CSP has no inline styles). */
"use strict";
(() => {
  const {esc, ic, tip} = BM.ui;
  const SM = BM.shareModel, NS = "http://www.w3.org/2000/svg";
  const CHARTS = [["mem", "Memory"], ["web", "Traffic"], ["cpu", "CPU"]];
  const PERIODS = ["24h", "7d", "30d"];
  const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const TWEEN_MS = 220, JITTER = 1.5, GRACE_MS = 120;
  const loadPeriod = () => { try { const p = localStorage.getItem("bm.sharePeriod"); return PERIODS.includes(p) ? p : "24h"; } catch { return "24h"; } };
  const savePeriod = p => { try { localStorage.setItem("bm.sharePeriod", p); } catch { /* this browser keeps no prefs */ } };

  const charts = new Map();
  let root = null, panel = null, active = null, sticky = false, grace = 0, pointer = "mouse", period = "24h", onPeriod = null, colors = new Map();

  function figure(k, label) {
    const defs = k !== "web" ? `<defs><pattern id="sh-hatch-${k}" patternUnits="userSpaceOnUse" width="4" height="4" patternTransform="rotate(45)">
      <rect width="4" height="4" class="sh-hb"/><line x1="0" y1="0" x2="0" y2="4" class="sh-hl"/></pattern></defs>` : "";
    return `<figure class="sh-cell" data-chart="${k}" data-state="loading" aria-labelledby="sh-${k}-h" aria-describedby="sh-${k}-sum">
      <div class="sh-h"><span class="lbl" id="sh-${k}-h">${label}</span><span class="meta"></span></div>
      <div class="problem" hidden>${ic("warn")}<span class="grow"></span></div>
      <div class="sh-body">
        <div class="sh-ring"><svg viewBox="0 0 136 136" aria-hidden="true" focusable="false">${defs}
          <circle class="sh-track" cx="68" cy="68" r="${SM.R}"/><g class="sh-arcs" transform="rotate(-90 68 68)"></g>
          <g class="sh-hits" transform="rotate(-90 68 68)"></g></svg><div class="sh-mid" aria-hidden="true"></div></div>
        <div class="sh-side"><div class="sh-skel"><span class="skel"></span><span class="skel"></span><span class="skel"></span></div>
          <ol class="sh-legend" aria-label="${label} by project"></ol><div class="sh-notes"></div></div>
      </div><p class="sr" id="sh-${k}-sum"></p></figure>`;
  }

  /** Build the section inside `section`; returns the remembered period. onPeriod(p) runs when the owner picks one. */
  function mount(section, opts) {
    root = section; onPeriod = opts.onPeriod; period = loadPeriod();
    section.innerHTML = `<div class="sec-h"><h2>By project</h2><span class="meta sh-hint">${ic("finger", "sm")}Hover a project to compare</span>
      <div class="seg sh-period" role="radiogroup" aria-label="Period for traffic and CPU"${tip("Traffic and CPU over this period. Memory is always now.")}>${PERIODS.map(p =>
        `<button type="button" class="btn sm" role="radio" data-w="${p}">${SM.PERIOD[p]}</button>`).join("")}</div></div>
      <div class="panel share" id="h-share"><div class="sh-grid">${CHARTS.map(([k, l]) => figure(k, l)).join("")}</div></div>`;
    panel = section.querySelector("#h-share");
    for (const [k] of CHARTS) {
      const fig = panel.querySelector(`[data-chart="${k}"]`), q = s => fig.querySelector(s);
      charts.set(k, {k, fig, svg: q("svg"), arcs: q(".sh-arcs"), hits: q(".sh-hits"), mid: q(".sh-mid"), legend: q(".sh-legend"), notes: q(".sh-notes"),
        skel: q(".sh-skel"), body: q(".sh-body"), problem: q(".problem"), sum: q(".sr"), meta: q(".sh-h .meta"),
        model: null, els: new Map(), geo: new Map(), gone: new Set(), raf: 0, expanded: new Set(), focusKey: null, entered: false, busy: "", logged: false});
    }
    wire(); paintPeriod();
    return period;
  }

  /* ---------- one chart ---------- */
  function update(k, model, {entry = false} = {}) {
    const ch = charts.get(k);
    ch.model = model; ch.fig.dataset.state = model.state;
    ch.fig.classList.toggle("is-stale", !!model.stale);
    BM.ui.patch(ch.meta, (model.meta || []).map(metaPart).join(""));
    const bad = model.state === "off" || model.state === "mismatch";
    ch.problem.hidden = !bad; ch.body.hidden = bad;
    if (bad) {
      BM.ui.patch(ch.problem.querySelector(".grow"), esc(model.problem));
      if (model.state === "mismatch" && !ch.logged) { ch.logged = true; console.error("By project:", model.problem); }
      ch.sum.textContent = model.problem;
      return;
    }
    ch.skel.hidden = model.state !== "loading";
    ch.legend.hidden = model.state !== "ok";
    const ok = model.state === "ok";
    draw(ch, ok ? model.items : []);
    syncRows(ch, ch.legend, ok ? model.items : []);
    rove(ch);
    BM.ui.patch(ch.notes, (ok ? model.notes : model.state === "collecting" ? [{icon: "stale", text: model.note}] : []).map(note).join(""));
    ch.sum.textContent = model.summary || "";
    paintActive(ch);
    if (ok && !ch.entered) { ch.entered = true; if (entry && !reduced && inView(ch.fig)) enter(ch); }
  }
  const metaPart = m => {
    const body = `${m.icon ? ic(m.icon, "sm") : ""}${esc(m.text)}`;
    if (m.tag) return `<span class="tag c-${m.tag}">${esc(m.text)}</span>`;
    return m.chip ? `<span class="chip"${tip(m.tip)}>${body}</span>` : `<span class="mt"${tip(m.tip)}>${body}</span>`;
  };
  const note = n => `<div class="tline${n.tone ? ` c-${n.tone}` : ""}"${tip(n.tip)}>${ic(n.icon, "sm")}<span>${esc(n.text)}</span></div>`;
  const val = v => `${esc(v.n)}${v.u ? `<small>${esc(v.u)}</small>` : ""}`;
  function inView(el) { const r = el.getBoundingClientRect(); return r.bottom > 0 && r.top < innerHeight; }
  function enter(ch) {
    for (const el of [ch.svg, ch.legend, ch.mid]) {
      el.classList.add("sh-in");
      el.addEventListener("animationend", () => el.classList.remove("sh-in"), {once: true});
    }
  }

  /* ---------- ring: arcs keyed by item, tweened between geometries ---------- */
  function circle(cls, key) {
    const c = document.createElementNS(NS, "circle");
    for (const [a, v] of [["cx", 68], ["cy", 68], ["r", SM.R], ["class", cls], ["data-key", key]]) c.setAttribute(a, v);
    return c;
  }
  function draw(ch, items) {
    const geo = SM.geometry(items.map(i => i.value)), to = new Map();
    items.forEach((it, i) => {
      to.set(it.key, geo[i]);
      let e = ch.els.get(it.key);
      if (!e) { e = {arc: circle("sh-arc", it.key), hit: circle("sh-hit", it.key)}; ch.arcs.append(e.arc); ch.hits.append(e.hit); ch.els.set(it.key, e); }
      const cls = `k-${it.kind}`;
      e.arc.setAttribute("class", `sh-arc ${cls}`); e.hit.setAttribute("class", `sh-hit ${cls}`);
      if (it.color) e.arc.style.setProperty("--c", it.color); else e.arc.style.removeProperty("--c");
    });
    const from = new Map(ch.geo);
    for (const [key, g] of to) if (!from.has(key)) from.set(key, {...g, arc: 0, len: 0});
    ch.gone = new Set();
    for (const [key, g] of from) if (!to.has(key)) { to.set(key, {...g, arc: 0, len: 0}); ch.gone.add(key); }
    let moved = 0;
    for (const [key, b] of to) { const a = from.get(key); moved = Math.max(moved, Math.abs(a.off - b.off), Math.abs(a.len - b.len)); }
    cancelAnimationFrame(ch.raf);
    if (reduced || document.hidden || !ch.geo.size || moved < JITTER) { settle(ch, to); return; }
    const t0 = performance.now();
    const step = now => {
      const t = Math.min(1, (now - t0) / TWEEN_MS), e = 1 - (1 - t) ** 4;
      if (t >= 1 || document.hidden) { settle(ch, to); return; }
      const cur = new Map();
      for (const [key, b] of to) { const a = from.get(key); cur.set(key, {start: a.start + (b.start - a.start) * e, arc: a.arc + (b.arc - a.arc) * e, off: a.off + (b.off - a.off) * e, len: a.len + (b.len - a.len) * e}); }
      place(ch, cur); ch.geo = cur;
      ch.raf = requestAnimationFrame(step);
    };
    ch.raf = requestAnimationFrame(step);
  }
  function place(ch, geo) {
    for (const [key, g] of geo) {
      const e = ch.els.get(key);
      e.arc.setAttribute("stroke-dasharray", `${g.len.toFixed(2)} ${SM.C.toFixed(2)}`); e.arc.setAttribute("stroke-dashoffset", (-g.off).toFixed(2));
      e.hit.setAttribute("stroke-dasharray", `${g.arc.toFixed(2)} ${SM.C.toFixed(2)}`); e.hit.setAttribute("stroke-dashoffset", (-g.start).toFixed(2));
    }
  }
  function settle(ch, to) {
    place(ch, to);
    for (const key of ch.gone) { const e = ch.els.get(key); e.arc.remove(); e.hit.remove(); ch.els.delete(key); to.delete(key); }
    ch.gone = new Set(); ch.geo = to;
  }

  /* ---------- legend: keyed rows, so a sample every 2 s never drops focus or hover ---------- */
  const rowTag = it => it.kind === "project" ? "a" : it.kind === "other" || (it.kind === "system" && it.children) ? "button" : "div";
  function makeRow(ch, it, tag) {
    const li = document.createElement("li"), row = document.createElement(tag);
    li._tag = tag; row.className = "sh-row"; row.tabIndex = -1;
    if (tag === "button") { row.type = "button"; row.setAttribute("aria-controls", `sh-${ch.k}-${it.kind}-kids`); }
    row.innerHTML = `<i class="sw"></i><span class="nm"></span><span class="v"></span><span class="pc"></span>`;
    li.append(row);
    return li;
  }
  function syncRows(ch, ol, items, kid = false) {
    const map = ol._rows || (ol._rows = new Map()), keep = new Set(items.map(i => i.key));
    for (const [key, li] of map) if (!keep.has(key)) { li.remove(); map.delete(key); }
    let prev = null;
    for (const it of items) {
      const tag = rowTag(it);
      let li = map.get(it.key);
      if (!li || li._tag !== tag) { const n = makeRow(ch, it, tag); if (li) li.replaceWith(n); li = n; map.set(it.key, li); }
      fill(ch, li.firstElementChild, it, kid);
      const want = prev ? prev.nextElementSibling : ol.firstElementChild;
      if (want !== li) ol.insertBefore(li, want);
      prev = li;
      let kids = li.querySelector(":scope > ol");
      if (it.children) {
        if (!kids) { kids = document.createElement("ol"); kids.className = "sh-kids"; kids.id = `sh-${ch.k}-${it.kind}-kids`; li.append(kids); }
        kids.hidden = !ch.expanded.has(it.key);
        syncRows(ch, kids, it.children, true);
      } else if (kids) kids.remove();
    }
  }
  function fill(ch, row, it, kid) {
    row.dataset.key = it.key;
    row.className = `sh-row k-${it.kind}${kid ? " kid" : ""}`;
    if (row.tagName === "A") row.href = BM.router.href(it.name);
    if (row.tagName === "BUTTON") row.setAttribute("aria-expanded", String(ch.expanded.has(it.key)));
    const t = it.tip || "";
    if ((row.getAttribute("data-tip") || "") !== t) { if (t) row.setAttribute("data-tip", t); else row.removeAttribute("data-tip"); BM.ui.refreshTip(row); }
    const sw = row.firstElementChild;
    if (it.color) sw.style.setProperty("--c", it.color); else sw.style.removeProperty("--c");
    const [nm, v, pc] = row.querySelectorAll(".nm,.v,.pc");
    BM.ui.patch(nm, `<span class="t">${esc(it.label)}</span>${row.tagName === "BUTTON" ? ic("chev", "sm") : ""}`);
    BM.ui.patch(v, val(it.v) + (it.extra ? `<small class="x"> · ${esc(it.extra)}</small>` : ""));
    BM.ui.patch(pc, `${esc(it.pctText)}<span class="sr"> ${esc(ch.model.basis)}</span>`);
  }
  const rows = ch => [...ch.legend.querySelectorAll(".sh-row")].filter(r => !r.closest("ol[hidden]"));
  /** One tab stop per legend: the last focused row, else the first. */
  function rove(ch) {
    const list = rows(ch), cur = list.find(r => r.dataset.key === ch.focusKey) || list[0];
    for (const r of ch.legend.querySelectorAll(".sh-row")) r.tabIndex = r === cur ? 0 : -1;
  }
  function toggle(ch, key, open = !ch.expanded.has(key)) {
    if (open) ch.expanded.add(key); else ch.expanded.delete(key);
    syncRows(ch, ch.legend, ch.model.items); rove(ch); paintActive(ch);
  }

  /* ---------- the active item, shared by all three charts ---------- */
  function setActive(key) {
    clearTimeout(grace);
    if (key === active) return;
    active = key;
    for (const ch of charts.values()) paintActive(ch);
  }
  function paintActive(ch) {
    const m = ch.model, rel = active && m?.state === "ok" ? m.lookup.get(active) || null : null;
    ch.fig.classList.toggle("dim", !!rel);
    for (const [key, e] of ch.els) e.arc.classList.toggle("on", !!rel && rel.slice === key);
    for (const r of ch.legend.querySelectorAll(".sh-row")) r.classList.toggle("on", !!rel && (r.dataset.key === active || r.dataset.key === rel.slice));
    let html = "";
    if (m?.state === "collecting") html = `${ic("stale")}<span class="l2 sm">Collecting</span>`;
    else if (m?.state === "ok" && rel) html = `<span class="l1 nm">${esc(rel.label)}</span><span class="l2">${val(rel.v)}</span>
      <span class="l3">${esc(rel.pct)}${rel.basis ? `<span class="b"> ${esc(m.basis)}</span>` : ""}</span>`;
    else if (m?.state === "ok") html = `<span class="l1">${esc(m.rest.l1)}</span><span class="l2">${val(m.rest.v)}</span><span class="l3">${esc(ch.busy || m.rest.l3)}</span>`;
    BM.ui.patch(ch.mid, html);
  }
  const later = () => { if (sticky) return; clearTimeout(grace); grace = setTimeout(() => setActive(null), GRACE_MS); };

  /* ---------- events ---------- */
  function wire() {
    panel.addEventListener("pointerdown", e => { pointer = e.pointerType || "mouse"; }, true);
    panel.addEventListener("pointerover", e => {
      if (e.pointerType === "touch" || sticky) return;
      const t = e.target.closest?.(".sh-hit,.sh-row");
      if (t) setActive(t.dataset.key); else later();
    });
    panel.addEventListener("pointerleave", later);
    document.addEventListener("pointerdown", e => { if (sticky && !panel.contains(e.target)) { sticky = false; setActive(null); } });
    panel.addEventListener("click", e => {
      const hit = e.target.closest?.(".sh-hit");
      if (hit) { hitClick(hit); return; }
      const row = e.target.closest?.("button.sh-row");
      if (row) { const ch = charts.get(row.closest(".sh-cell").dataset.chart); toggle(ch, row.dataset.key); }
    });
    panel.addEventListener("focusin", e => {
      const row = e.target.closest?.(".sh-row");
      if (!row) return;
      const ch = charts.get(row.closest(".sh-cell").dataset.chart);
      ch.focusKey = row.dataset.key; rove(ch); setActive(row.dataset.key);
    });
    panel.addEventListener("focusout", e => { if (!sticky && !e.relatedTarget?.closest?.(".sh-legend")) setActive(null); });
    panel.addEventListener("keydown", e => {
      const row = e.target.closest?.(".sh-row");
      if (!row || !["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) return;
      const list = rows(charts.get(row.closest(".sh-cell").dataset.chart)), i = list.indexOf(row);
      const j = e.key === "Home" ? 0 : e.key === "End" ? list.length - 1 : Math.max(0, Math.min(list.length - 1, i + (e.key === "ArrowDown" ? 1 : -1)));
      e.preventDefault(); list[j].focus();
    });
    const seg = root.querySelector(".sh-period");
    seg.addEventListener("click", e => { const b = e.target.closest("[data-w]"); if (b) choose(b.dataset.w); });
    seg.addEventListener("keydown", e => {
      const d = {ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1}[e.key];
      if (!d) return;
      e.preventDefault();
      choose(PERIODS[(PERIODS.indexOf(period) + d + PERIODS.length) % PERIODS.length], true);
    });
  }
  /** Touch: a tap reads (and holds) a slice, never navigates; a second tap lets go. Mouse: a project slice opens
      the project, Other opens its list in the legend. */
  function hitClick(hit) {
    const key = hit.dataset.key, ch = charts.get(hit.closest(".sh-cell").dataset.chart);
    if (pointer === "touch") {
      if (sticky && active === key) { sticky = false; setActive(null); } else { sticky = true; setActive(key); }
      return;
    }
    if (key.startsWith("p:") || key.startsWith("s:")) BM.router.go(key.slice(2));   // a project, or its staging
    else if (key.startsWith("other:")) {
      toggle(ch, key, true);
      ch.legend.querySelector(`.sh-row[data-key="${CSS.escape(key)}"]`)?.focus();
    }
  }
  function paintPeriod() {
    for (const b of root.querySelectorAll(".sh-period [data-w]")) {
      const on = b.dataset.w === period;
      b.setAttribute("aria-checked", String(on)); b.tabIndex = on ? 0 : -1;
    }
  }
  function choose(p, focus = false) {
    if (focus) root.querySelector(`.sh-period [data-w="${p}"]`).focus();
    if (p === period) return;
    period = p; savePeriod(p); paintPeriod(); onPeriod(p);
  }
  /** While a newly picked period loads: keep the old rings, faded, and say so in the centre ("" when done). */
  function busy(k, text) {
    const ch = charts.get(k);
    ch.busy = text; ch.fig.classList.toggle("is-busy", !!text); paintActive(ch);
  }
  function setColors(map) { colors = map; }

  BM.share = {mount, update, busy, setColors, colors: () => colors, projectColor: name => colors.get(name), get period() { return period; }};
})();
