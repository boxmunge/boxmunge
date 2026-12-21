/* SPDX-License-Identifier: Apache-2.0 */
/* Owner dashboard core: DOM helpers, formatting, tooltips, toasts, event bus and router.
   No data access here (store.js) and no screen code (home.js, project.js, ...). */
"use strict";
window.BM = window.BM || {};
(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const ESC = {"&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;"};
  const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ESC[c]);
  // Icons are CSS masks over icons/<name>.svg; the name is a fixed identifier, never data.
  const ic = (name, cls = "") => `<i class="ic ${cls}" data-i="${esc(name)}" aria-hidden="true"></i>`;
  // Tooltip attributes: plain text only. A title line is optional and shown in bold.
  const tip = (text, title) => (title ? ` data-tip-title="${esc(title)}"` : "") + (text ? ` data-tip="${esc(text)}"` : "");
  /** Replace an element's markup only when it changed; returns true when it did. */
  function patch(el, markup) {
    if (!el || el._bmHtml === markup) return false;
    el._bmHtml = markup; el.innerHTML = markup; return true;
  }

  /* ---------- formatting ---------- */
  const time = v => v == null ? NaN : typeof v === "number" ? (v < 1e12 ? v * 1000 : v) : Date.parse(v);
  const ABS = new Intl.DateTimeFormat("en-GB", {day: "numeric", month: "short", hour: "2-digit", minute: "2-digit"});
  function abs(v) { const t = time(v); return Number.isFinite(t) ? ABS.format(t) : ""; }
  function ago(v, now = Date.now()) {
    const t = time(v); if (!Number.isFinite(t)) return "";
    const s = (now - t) / 1000;
    if (s < 0) { const f = -s; return f < 3600 ? `in ${Math.max(1, Math.round(f / 60))} min` : f < 86400 ? `in ${Math.round(f / 3600)} h` : `in ${Math.round(f / 86400)} d`; }
    if (s < 45) return "now";
    if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    return `${Math.round(s / 86400)} d ago`;
  }
  /** A relative time with the absolute time as its tooltip. */
  const when = (v, cls = "when") => `<span class="${cls}"${tip(abs(v))}>${esc(ago(v))}</span>`;
  const UNITS = ["B", "KB", "MB", "GB", "TB"];
  function bytes(n, digits) {
    if (n == null || !Number.isFinite(n)) return "–";
    let i = 0; while (Math.abs(n) >= 1000 && i < UNITS.length - 1) { n /= 1000; i++; }
    return `${n.toFixed(digits ?? (i === 0 || n >= 100 ? 0 : n >= 10 ? 1 : 1))} ${UNITS[i]}`;
  }
  const rate = n => n == null ? "–" : bytes(n) + "/s";
  const pct = n => n == null || !Number.isFinite(n) ? "–" : `${n < 10 && n > 0 ? n.toFixed(1) : Math.round(n)}%`;
  const num = n => n == null || !Number.isFinite(Number(n)) ? "–" : Number(n).toLocaleString("en-GB");
  function duration(ms) {
    const s = Math.max(0, Math.round(ms / 1000));
    return s < 60 ? `${s} s` : s < 3600 ? `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}` : `${Math.floor(s / 3600)} h ${Math.floor(s % 3600 / 60)} min`;
  }
  /** Names to "Sentence case words". snake_case and lower kebab-case become words ("config-drift" is "Config drift").
      A single camelCase token splits, later capitalised words lowercased, all-caps kept: "CertExpiryTs" is "Cert expiry ts",
      "UserID" is "User ID". A split that would leave a one-letter word is no split ("iPhone", "IPv6", "OAuth" stay).
      Names already in words keep their words ("Server Name"); header style stays as it is ("X-Forwarded-For"). */
  const upFirst = t => t.charAt(0).toUpperCase() + t.slice(1);
  const idWord = t => t.replace(/\bid\b/gi, "ID");
  function humanise(name) {
    const s = String(name || "").trim();
    if (/\s/.test(s)) return idWord(upFirst(s));
    if (s.includes("-") && /[A-Z]/.test(s)) return s;
    if (/[_-]/.test(s)) return idWord(upFirst(s.replace(/[_-]+/g, " ").trim()));
    const words = s.replace(/([a-z\d])([A-Z])/g, "$1 $2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2").split(" ");
    if (words.length > 1 && words.some(w => w.length === 1)) return s;
    return idWord(upFirst(words.map((w, i) => i && /^[A-Z][a-z]/.test(w) ? w.toLowerCase() : w).join(" ")));
  }

  /* ---------- event bus ---------- */
  const handlers = new Map();
  function on(name, fn) { if (!handlers.has(name)) handlers.set(name, new Set()); handlers.get(name).add(fn); return () => handlers.get(name).delete(fn); }
  function emit(name, detail) { for (const fn of handlers.get(name) || []) { try { fn(detail); } catch (e) { console.error(e); } } }

  /* ---------- router: #/  #/p/<project>  #/v/<view>  plus an optional overlay: /settings, /job/<id>, /logs ---------- */
  const PROJECT = /^[a-z0-9][a-z0-9-]{0,62}$/, VIEW = /^[a-z][a-z0-9_-]{0,62}$/;
  function parse(hash = location.hash) {
    const parts = hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
    const r = {project: null, view: null, overlay: null, arg: null};
    if (parts[0] === "p" && PROJECT.test(parts[1] || "")) { r.project = parts[1]; parts.splice(0, 2); }
    else if (parts[0] === "v" && VIEW.test(parts[1] || "")) { r.view = parts[1]; parts.splice(0, 2); }
    if (["settings", "job", "jobs", "logs", "screens", "customise"].includes(parts[0])) { r.overlay = parts[0]; r.arg = parts[1] || null; }
    return r;
  }
  function href(project, overlay, arg, view) {
    return "#/" + [project ? "p/" + encodeURIComponent(project) : view ? "v/" + encodeURIComponent(view) : "", overlay || "", arg ? encodeURIComponent(arg) : ""].filter(Boolean).join("/");
  }
  let route = parse();
  function go(project, overlay, arg, view) { const h = href(project, overlay, arg, view); if (location.hash !== h) location.hash = h; else emit("route", route); }
  function closeOverlay() { go(route.project, null, null, route.view); }
  window.addEventListener("hashchange", () => { const prev = route; route = parse(); emit("route", {...route, prev}); });

  /* ---------- tooltip: one element, macOS-style delay that goes instant once one is showing ---------- */
  let tipEl = null, tipFor = null, tipTimer = 0, tipWarm = 0;
  function showTip(el) {
    const text = el.getAttribute("data-tip"), title = el.getAttribute("data-tip-title");
    if (!text && !title) return;
    tipFor = el; tipEl.replaceChildren();
    if (title) { const b = document.createElement("b"); b.textContent = title; tipEl.append(b); }
    if (text) tipEl.append(document.createTextNode(text));
    tipEl.classList.add("on");
    const r = el.getBoundingClientRect(), tr = tipEl.getBoundingClientRect();
    let x = r.left + r.width / 2 - tr.width / 2, y = r.top - tr.height - 8;
    if (y < 8) y = r.bottom + 8;
    x = Math.max(8, Math.min(innerWidth - tr.width - 8, x));
    tipEl.style.left = x + "px"; tipEl.style.top = y + "px";
  }
  function hideTip() { clearTimeout(tipTimer); if (tipFor) tipWarm = performance.now(); tipFor = null; tipEl?.classList.remove("on"); }
  function refreshTip(el) { if (tipFor === el) showTip(el); }
  function initTips() {
    tipEl = document.createElement("div"); tipEl.className = "tip"; tipEl.setAttribute("role", "tooltip"); document.body.append(tipEl);
    // A tap or click on an unavailable control explains itself: it shows its tip instead of doing nothing.
    let held = 0;
    document.addEventListener("click", e => {
      const el = e.target.closest?.('[aria-disabled="true"]');
      if (!el) return;
      e.preventDefault(); e.stopImmediatePropagation();
      clearTimeout(tipTimer); clearTimeout(held);
      if (el.matches("[data-tip],[data-tip-title]")) { showTip(el); held = setTimeout(hideTip, 3500); }
    }, true);
    document.addEventListener("pointerover", e => {
      if (e.pointerType === "touch") return;
      const el = e.target.closest?.("[data-tip],[data-tip-title]");
      if (el === tipFor) return;
      hideTip(); if (!el) return;
      tipTimer = setTimeout(() => showTip(el), performance.now() - tipWarm < 600 ? 0 : 450);
    });
    document.addEventListener("focusin", e => { const el = e.target.closest?.("[data-tip],[data-tip-title]"); if (el && el.matches(":focus-visible")) showTip(el); });
    document.addEventListener("focusout", hideTip);
    document.addEventListener("scroll", hideTip, true);
    document.addEventListener("click", hideTip, true);
  }

  /* ---------- toast ---------- */
  let toastEl = null, toastTimer = 0;
  function toast(text, icon = "check", tone = "") {
    if (!toastEl) { toastEl = document.createElement("div"); toastEl.className = "toast"; toastEl.setAttribute("role", "status"); document.body.append(toastEl); }
    toastEl.className = "toast" + (tone ? " c-" + tone : "");
    toastEl.innerHTML = ic(icon) + `<span>${esc(text)}</span>`; toastEl.hidden = false;
    clearTimeout(toastTimer); toastTimer = setTimeout(() => { toastEl.hidden = true; }, 3200);
  }

  async function copy(text) {
    try { await navigator.clipboard.writeText(text); toast("Copied", "copy"); }
    catch { toast("Copy is blocked here. Select the text instead.", "warn", "warn"); }
  }

  /** Renderer files for layouts (owner views and the editor): shared by the view page and Customise. Order matters. */
  const PANEL_TYPES = ["stat", "chart", "sparkline", "donut", "heading", "health-strip", "status-grid", "table", "timeline", "feed", "action", "app-panels"];
  const panelFiles = ["/style.css", "/layout.js", ...PANEL_TYPES.map(name => `/panels/${name}.js`)];
  const loaded = new Map();
  /** Load extra scripts once, in order (used for rare modes such as layout editing). */
  function loadScripts(paths) {
    return paths.reduce((chain, path) => chain.then(() => {
      if (!loaded.has(path)) loaded.set(path, new Promise((resolve, reject) => {
        const tag = path.endsWith(".css") ? Object.assign(document.createElement("link"), {rel: "stylesheet", href: path})
          : Object.assign(document.createElement("script"), {src: path});
        tag.onload = resolve; tag.onerror = () => reject(new Error(`Could not load ${path}. Reload the page.`));
        document.head.append(tag);
      }));
      return loaded.get(path);
    }), Promise.resolve());
  }

  Object.assign(BM, {
    ui: {$, $$, esc, ic, tip, patch, when, toast, copy, initTips, refreshTip, loadScripts},
    panelFiles,
    fmt: {abs, ago, bytes, rate, pct, num, duration, humanise, time},
    on, emit,
    router: {parse, href, go, closeOverlay, get route() { return route; }},
  });
})();
