/* SPDX-License-Identifier: Apache-2.0 */
/* App data on the project screen: a generic renderer for whatever JSON an app declares (tables, stat
   tiles, key/values; nested values summarised in words, never JSON), schema-driven forms for
   parameters, and the App section controller (catalog, data reads, paging, app actions, app events). */
"use strict";
(() => {
  const {esc, ic, tip, when, patch} = BM.ui;
  const {humanise, num} = BM.fmt;
  const MAX_COLS = 8, MAX_ROWS = 200, MAX_TILES = 8;
  const NO_ACCESS = "Needs access: Settings → Access";
  const PK_NOTE = "Asks for your passkey.";

  /* ---------- pure: value shapes ---------- */
  const isObj = v => v != null && typeof v === "object" && !Array.isArray(v);
  const isScalar = v => v == null || ["string", "number", "boolean"].includes(typeof v);
  const isRows = v => Array.isArray(v) && v.length > 0 && v.every(isObj);
  const TIME = /^\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:?\d\d)?$/;
  const plural = (n, one, many) => `${num(n)} ${n === 1 ? one : many}`;

  /** Nested values in words: "3 items", "5 values", "Nothing". */
  function summarise(v) {
    if (Array.isArray(v)) return v.length ? plural(v.length, "item", "items") : "Nothing";
    if (isObj(v)) { const n = Object.keys(v).length; return n ? plural(n, "value", "values") : "Nothing"; }
    return scalarText(v);
  }
  function scalarText(v) {
    if (v == null || v === "") return "–";
    if (typeof v === "boolean") return v ? "Yes" : "No";
    if (typeof v === "number") return Number.isFinite(v) ? num(v) : "–";
    return String(v);
  }
  /** One value as escaped markup: times relative (absolute on hover), nested values summarised. */
  function valueHtml(v) {
    if (!isScalar(v)) return `<span class="t3">${esc(summarise(v))}</span>`;
    if (typeof v === "string" && TIME.test(v) && Number.isFinite(Date.parse(v))) return when(v);
    return esc(scalarText(v));
  }
  /* ---------- pure: what kind of values a column holds, decided from its key and its values ---------- */
  // Epoch clock values in a sane range (2000-2100), in seconds or milliseconds.
  const EPOCH_S = [946684800, 4102444800];
  // Case matters: "LastTs", "createdAt", "updated_at" are times; "Format" and "stat" are not.
  const TIME_KEY = /(Ts|At|Time|Timestamp|_ts|_at|_time|_TS|_AT|_TIME)$|^(ts|time|timestamp)$/;
  // "GroupId", "user_id", "ID"; not "paid" or "valid".
  const ID_KEY = /^(id|Id|ID|uuid|guid)$|Id$|ID$|_id$|_ID$/;
  const HEXISH = /^(sha256:)?(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,}$/i;
  const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const ID_SHOWN = 20, TEXT_LONG = 40, TALL_ROWS = 15;
  const empty = v => v == null || v === "";
  /** Milliseconds for an epoch value in range (number or digit string), else NaN. */
  function epochMs(v) {
    const n = typeof v === "number" ? v : typeof v === "string" && /^\d{9,13}$/.test(v) ? Number(v) : NaN;
    if (!Number.isInteger(n)) return NaN;
    if (n >= EPOCH_S[0] && n <= EPOCH_S[1]) return n * 1000;
    if (n >= EPOCH_S[0] * 1000 && n <= EPOCH_S[1] * 1000) return n;
    return NaN;
  }
  /** "time" | "id" | "num" | "token" | "text" | "any" for one column's key and values. */
  function kindOf(key, values) {
    const vs = values.filter(v => !empty(v));
    if (TIME_KEY.test(key) && vs.length && vs.every(v => v === 0 || Number.isFinite(epochMs(v)))) return "time";
    if (ID_KEY.test(key) && vs.every(v => typeof v === "string" || Number.isInteger(v))) return "id";
    if (vs.length && vs.every(v => typeof v === "string" && (HEXISH.test(v) || UUID.test(v)))) return "id";
    if (vs.length && vs.every(v => typeof v === "number")) return "num";
    if (vs.length && vs.every(v => typeof v === "string")) return vs.some(v => v.length > TEXT_LONG && /\s/.test(v)) ? "text" : "token";
    return "any";
  }
  const pad = n => String(n).padStart(2, "0");
  /** Compact local date and time: "18 Dec 22:34", with the year when it is not this year. */
  function stamp(ms, now = Date.now()) {
    const d = new Date(ms), y = d.getFullYear() !== new Date(now).getFullYear() ? ` ${d.getFullYear()}` : "";
    return `${d.getDate()} ${d.toLocaleString("en-GB", {month: "short"})}${y} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }
  /** One cell of a known kind as escaped markup; "any" keeps the generic value rendering. */
  function cellHtml(kind, v) {
    if (kind === "time") {
      const ms = epochMs(v);
      return Number.isFinite(ms) ? `<span class="ts"${tip(new Date(ms).toISOString())}>${esc(stamp(ms))}</span>` : "–";
    }
    if (kind === "id" && !empty(v) && isScalar(v)) { const s = String(v); return `<span class="id"${s.length > ID_SHOWN ? tip(s) : ""}>${esc(s)}</span>`; }
    // A long unbroken string (URL, token, path) is cut short with the whole value on hover, never stretched out.
    if (typeof v === "string" && v.length > TEXT_LONG && !/\s/.test(v)) return `<span class="cut"${tip(v)}>${esc(v)}</span>`;
    if (kind === "text" && typeof v === "string" && v) return `<span class="clamp"${v.length > TEXT_LONG ? tip(v) : ""}>${esc(v)}</span>`;
    return valueHtml(v);
  }
  /** A column or field label in words; a time drops its Ts/At/Time suffix ("CertExpiryTs" is "Cert expiry", "Ts" is "Time"). */
  function label(key, kind) {
    if (kind !== "time") return humanise(key);
    const base = String(key).replace(TIME_KEY, "").replace(/[\s_-]+$/, "");
    return base ? humanise(base) : "Time";
  }
  /** Column labels; a time column that would share a label with another keeps its suffix ("Created at"). */
  function labels(cols, kinds) {
    const out = cols.map((k, i) => label(k, kinds[i]));
    return out.map((l, i) => kinds[i] === "time" && out.some((m, j) => j !== i && m === l) ? humanise(cols[i]) : l);
  }
  /** The rest of an opening tag plus the label: the raw key on hover when the words differ from it. */
  const named = (key, l) => `${l === key ? "" : tip(key)}>${esc(l)}`;
  const CELL_CLASS = {time: "nw", id: "idc", num: "r nw", token: "nw", text: "txt", any: ""};

  function columns(rows) {
    const cols = [];
    for (const r of rows) for (const k of Object.keys(r)) if (!cols.includes(k)) { cols.push(k); if (cols.length >= MAX_COLS) return cols; }
    return cols;
  }
  const attr = cls => cls ? ` class="${cls}"` : "";
  function table(rows, caption) {
    const cols = columns(rows), shown = rows.slice(0, MAX_ROWS);
    const kinds = cols.map(k => kindOf(k, shown.map(r => r[k]))), heads = labels(cols, kinds);
    const more = rows.length > MAX_ROWS ? `<div class="foot t3">Showing ${num(MAX_ROWS)} of ${num(rows.length)}</div>` : "";
    const body = shown.map(r => `<tr>${cols.map((k, i) => `<td${attr(CELL_CLASS[kinds[i]])}>${cellHtml(kinds[i], r[k])}</td>`).join("")}</tr>`).join("");
    return (caption ? `<div class="subh">${esc(caption)}<span class="meta t3">${esc(plural(rows.length, "row", "rows"))}</span></div>` : "")
      + `<div class="tbl-x${shown.length > TALL_ROWS ? " tall" : ""}"><table class="tbl wide"><thead><tr>${cols.map((k, i) => `<th${attr(kinds[i] === "num" ? "r" : "")}${named(k, heads[i])}</th>`).join("")}</tr></thead>`
      + `<tbody>${body}</tbody></table></div>${more}`;
  }
  const scalarHtml = (key, v) => { const k = kindOf(key, [v]); return k === "time" || k === "id" ? cellHtml(k, v) : valueHtml(v); };
  /** A tile: a lone value under a given label, or a field labelled and formatted by its key. */
  const stat = (name, v, key) => key == null
    ? `<div class="stat"><div class="l">${esc(name)}</div><div class="n">${valueHtml(v)}</div></div>`
    : `<div class="stat"><div class="l"${named(key, label(key, kindOf(key, [v])))}</div><div class="n">${scalarHtml(key, v)}</div></div>`;
  function list(items, caption) {
    return (caption ? `<div class="subh">${esc(caption)}</div>` : "")
      + `<ul class="vlist">${items.slice(0, MAX_ROWS).map(v => `<li>${valueHtml(v)}</li>`).join("")}</ul>`;
  }
  function object(o) {
    const keys = Object.keys(o).filter(k => k !== "next_cursor");
    const tiles = keys.filter(k => isScalar(o[k])).slice(0, MAX_TILES);
    const tables = keys.filter(k => isRows(o[k]));
    const lists = keys.filter(k => Array.isArray(o[k]) && o[k].length && o[k].every(isScalar));
    const rest = keys.filter(k => !tiles.includes(k) && !tables.includes(k) && !lists.includes(k));
    let out = tiles.length ? `<div class="stats">${tiles.map(k => stat(null, o[k], k)).join("")}</div>` : "";
    if (rest.length) out += `<dl class="kv appkv">${rest.map(k => `<dt${named(k, label(k, kindOf(k, [o[k]])))}</dt><dd>${isScalar(o[k]) ? scalarHtml(k, o[k]) : valueHtml(o[k])}</dd>`).join("")}</dl>`;
    for (const k of tables) out += `<div class="appsub">${table(o[k], humanise(k))}</div>`;
    for (const k of lists) out += `<div class="appsub">${list(o[k], humanise(k))}</div>`;
    return out || `<div class="empty">Nothing yet</div>`;
  }
  /** Any app value as markup. label names a lone scalar. Never emits JSON. */
  function render(value, label = "Value") {
    if (isRows(value)) return table(value);
    if (Array.isArray(value)) return value.length ? (value.every(isScalar) ? list(value) : list(value.map(summarise))) : `<div class="empty">Nothing yet</div>`;
    if (isObj(value)) return object(value);
    return `<div class="stats">${stat(label, value)}</div>`;
  }
  /** Append a page: arrays concatenate; for an object, its row lists concatenate and the rest is the newest. */
  function merge(prev, next) {
    if (Array.isArray(prev) && Array.isArray(next)) return prev.concat(next);
    if (isObj(prev) && isObj(next)) {
      const out = {...next};
      for (const k of Object.keys(next)) if (Array.isArray(prev[k]) && Array.isArray(next[k])) out[k] = prev[k].concat(next[k]);
      return out;
    }
    return next;
  }

  /* ---------- pure: params_schema to form fields ---------- */
  function parseSchema(s) {
    if (isObj(s)) return s;
    if (typeof s !== "string" || !s.trim()) return null;
    try { const v = JSON.parse(s); return isObj(v) ? v : null; } catch { return null; }
  }
  /** {fields, blocked}: blocked when a required parameter has a type a form cannot collect. */
  function fields(schema) {
    const s = parseSchema(schema), props = isObj(s?.properties) ? s.properties : {};
    const required = new Set(Array.isArray(s?.required) ? s.required : []);
    const out = []; let blocked = false;
    for (const [name, p] of Object.entries(props)) {
      const f = {name, label: p.title || humanise(name), required: required.has(name)};
      if (p.description) f.help = String(p.description);
      const type = Array.isArray(p.type) ? p.type.find(t => t !== "null") : p.type;
      if (Array.isArray(p.enum) && p.enum.length) { f.type = "enum"; f.options = p.enum.map(v => ({value: v, label: typeof v === "string" ? humanise(v) : scalarText(v)})); }
      else if (["integer", "number", "string", "boolean"].includes(type)) f.type = type;
      else { if (f.required) blocked = true; continue; }
      for (const [from, to] of [["minimum", "min"], ["maximum", "max"], ["minLength", "minLength"], ["maxLength", "maxLength"]]) if (typeof p[from] === "number") f[to] = p[from];
      if (p.default !== undefined) f.value = p.default;
      out.push(f);
    }
    return {fields: out, blocked};
  }

  /* ---------- the App section ---------- */
  const q = BM.http.q;
  const catalogPath = p => q("/api/app-catalog", {project: p});
  const dataPath = (p, name, args, cursor) => q("/api/app-data", {project: p, name, arguments: args ? JSON.stringify(args) : null, cursor});
  /** Parse app.data's {json, next_cursor} once. */
  function page(d) {
    let value = null;
    try { value = typeof d?.json === "string" ? JSON.parse(d.json) : d?.json ?? null; } catch { throw new Error("The app sent data that could not be read."); }
    return {value, cursor: typeof d?.next_cursor === "string" ? d.next_cursor : null};
  }
  /** A project state that leaves no production app to read (staged only, paused, offline): the box's own words, not a fault. */
  const offline = e => e?.code === "conflict" && typeof e.details?.state === "string";
  const UNKNOWN = "Could not read the app's data. Open the project's logs to see why.";
  const sayErr = e => e?.refused ? "No access" : BM.words.say(e?.message, UNKNOWN);

  /** One App section per project root. hooks.visible() says whether the section is on screen. */
  function section(project, el, hooks = {}) {
    const items = new Map();          // name -> {value, cursor, error, loading, args, more}
    let catalog = null, catErr = null, dirty = false, timer = 0;
    const s = {
      el, project, get catalog() { return catalog; },
      render() { draw(); },
      refresh, onEvent, reset,
    };
    function actionButton(a) {
      const w = BM.words.appAction(a), {blocked} = fields(a.params_schema);
      const allowed = BM.store.can("app.action", project) && !blocked;
      const why = !BM.store.can("app.action", project) ? NO_ACCESS : blocked ? "This action needs input the dashboard cannot collect." : "";
      const text = [w.help, w.passkey ? PK_NOTE : "", why].filter(Boolean).join(" ");
      return `<button class="btn sm${w.passkey ? " pk" : ""}" type="button" data-app-act="${esc(a.name)}"${allowed ? "" : ` aria-disabled="true"`}${tip(text, w.label)} aria-label="${esc(w.label)}">${ic(w.icon, "sm")}${esc(w.label)}</button>`;
    }
    function itemHtml(d, many) {
      const st = items.get(d.name) || {}, {fields: fs} = fields(d.params_schema);
      const label = humanise(d.name);
      const filter = fs.length ? `<button class="btn ibtn sm ghost" type="button" data-app-filter="${esc(d.name)}" aria-label="Filter ${esc(label)}"${tip("Choose what to show", "Filter")}>${ic("sliders", "sm")}</button>` : "";
      const head = many || filter ? `<div class="subh">${many ? esc(label) : ""}<span class="meta">${filter}</span></div>` : "";
      let body;
      if (st.error) body = st.offline ? `<div class="problem c-info">${ic("info")}<span class="grow">${esc(st.error)}</span></div>`
        : `<div class="problem c-warn">${ic("warn")}<span class="grow">${esc(st.error)}</span></div>`;
      else if (st.value === undefined) body = st.needsArgs ? `<div class="empty">Choose a filter to show this.</div>` : `<span class="skel"></span>`;
      else body = render(st.value, label);
      const more = st.cursor != null && !st.error ? `<div class="foot"><button class="btn sm ghost" type="button" data-app-more="${esc(d.name)}"${st.more ? " disabled" : ""}>${st.more ? `<span class="spin"></span>` : ic("down", "sm")}More</button></div>` : "";
      return `<div class="appitem" data-item="${esc(d.name)}">${head}${body}${more}</div>`;
    }
    function draw() {
      const acts = catalog?.actions || [];
      if (!el.firstElementChild) el.innerHTML = `<div class="sec-h"><h2>App</h2><span class="meta"><span class="bar appacts"></span></span></div><div class="appbody"></div>`;
      let body;
      if (!BM.store.catalog) body = `<div class="panel"><span class="skel"></span></div>`;
      else if (!BM.store.can("app.catalog", project) || catErr?.refused) body = `<div class="panel empty">No access to app data <a class="allow" href="${esc(BM.router.href(project, "settings", "access"))}"${tip("Let this dashboard read the app's data.")}>Allow ›</a></div>`;
      else if (catErr && !catalog) body = offline(catErr) ? `<div class="panel problem c-info" data-state="${esc(catErr.details.state)}">${ic("info")}<span class="grow">${esc(sayErr(catErr))}</span></div>`
        : `<div class="panel problem c-warn">${ic("warn")}<span class="grow">${esc(sayErr(catErr))}</span></div>`;
      else if (!catalog) body = `<div class="panel"><span class="skel"></span></div>`;
      else if (!catalog.data?.length) body = acts.length ? "" : `<div class="panel empty"${tip("Apps can share counts, tables and buttons here by declaring them in their manifest.")}>No app data</div>`;
      else if (catalog.data.length > 1 && catalog.data.every(d => items.get(d.name)?.offline)) {   // one line, not one per item
        body = `<div class="panel problem c-info">${ic("info")}<span class="grow">${esc(items.get(catalog.data[0].name).error)}</span></div>`;
      } else body = `<div class="panel appdata">${catalog.data.map(d => itemHtml(d, catalog.data.length > 1)).join("")}</div>`;
      // Keep a running action's button node: BM.actions owns its busy state and the result line after it.
      const allow = acts.length && !BM.store.can("app.action", project)
        ? `<a class="allow" href="${esc(BM.router.href(project, "settings", "access"))}"${tip("This dashboard can view the app but not run its actions.")}>View only · Allow ›</a>` : "";
      if (!BM.actions?.busy?.(project)) patch(el.querySelector(".appacts"), acts.map(actionButton).join("") + allow);
      patch(el.querySelector(".appbody"), body);
      for (const box of el.querySelectorAll(".tbl-x")) moreHint(box);
    }
    /** data-more marks a table box with columns past its right edge, so the CSS can fade that edge. */
    const moreHint = box => box.toggleAttribute("data-more", box.scrollWidth - box.clientWidth - box.scrollLeft > 2);
    el.addEventListener("scroll", e => { if (e.target.classList?.contains("tbl-x")) moreHint(e.target); }, true);
    addEventListener("resize", () => { for (const box of el.querySelectorAll(".tbl-x")) moreHint(box); });
    async function readItem(d, {force = false} = {}) {
      const st = items.get(d.name) || {}; items.set(d.name, st);
      const {fields: fs} = fields(d.params_schema);
      if (!st.args && fs.some(f => f.required)) { st.needsArgs = true; return; }
      const path = dataPath(project, d.name, st.args);
      if (!force) { const hit = BM.cache.peek(path); if (hit) { try { Object.assign(st, page(hit), {error: null}); } catch (e) { st.error = e.message; } } }
      try { Object.assign(st, page(await BM.cache.read(path, {force})), {error: null, offline: false}); }
      catch (e) { if (st.value === undefined || e.refused || offline(e)) { st.error = sayErr(e); st.offline = offline(e); if (offline(e)) st.value = undefined; } }
    }
    async function refresh({force = false, data = true} = {}) {
      if (!BM.store.catalog || !BM.store.can("app.catalog", project)) { draw(); return; }
      const path = catalogPath(project);
      catalog = BM.cache.peek(path) || catalog;
      if (catalog) for (const d of catalog.data || []) { const hit = BM.cache.peek(dataPath(project, d.name, items.get(d.name)?.args)); if (hit && !items.has(d.name)) { try { items.set(d.name, page(hit)); } catch { /* read below */ } } }
      draw();
      try { catalog = await BM.cache.read(path, {maxAge: 6 * 3600e3}); catErr = null; }
      catch (e) { catErr = e; draw(); return; }
      draw();
      if (!data) return;
      await Promise.all((catalog.data || []).map(d => readItem(d, {force})));
      dirty = false; draw();
    }
    async function more(name) {
      const d = catalog?.data?.find(x => x.name === name), st = items.get(name);
      if (!d || !st || st.cursor == null || st.more) return;
      st.more = true; draw();
      try { const p = page(await BM.http.get(dataPath(project, name, st.args, st.cursor))); st.value = merge(st.value, p.value); st.cursor = p.cursor; }
      catch (e) { BM.ui.toast(sayErr(e), "warn", "warn"); }
      st.more = false; draw();
    }
    async function filter(name) {
      const d = catalog?.data?.find(x => x.name === name); if (!d || !BM.sheets?.ask) return;
      const st = items.get(name) || {}; items.set(name, st);
      const fs = fields(d.params_schema).fields.map(f => st.args && f.name in st.args ? {...f, value: st.args[f.name]} : f);
      const args = await BM.sheets.ask({title: humanise(name), fields: fs, confirmLabel: "Show"});
      if (!args) return;
      st.args = args; st.needsArgs = false; st.value = undefined; st.cursor = null; draw();
      await readItem(d, {force: true}); draw();
    }
    async function runAction(name, button) {
      const a = catalog?.actions?.find(x => x.name === name); if (!a) return;
      if (button.getAttribute("aria-disabled") === "true") return;
      if (!BM.actions?.run) { BM.ui.toast("Actions are not available yet. Reload the page.", "warn", "warn"); return; }
      const w = BM.words.appAction(a), {fields: fs} = fields(a.params_schema);
      let params = {};
      if (fs.length) {
        if (!BM.sheets?.ask) return;
        params = await BM.sheets.ask({title: w.label, help: w.help, fields: fs, confirmLabel: w.label, passkey: w.passkey});
        if (!params) return;
      }
      // Called straight after the sheet (no other await) so the passkey popup stays inside the click.
      const out = await BM.actions.run({action: "app.action", project, name, params, label: w.label, passkey: w.passkey}, button);
      if (out?.ok) refresh({force: true});
    }
    /** App events (and reload markers): refresh at most once per 5 s, only while on screen. */
    function onEvent() {
      if (!hooks.visible?.()) { dirty = true; return; }
      if (timer) return;
      timer = setTimeout(() => { timer = 0; if (hooks.visible?.()) refresh({force: true}); else dirty = true; }, 5000);
    }
    function reset() { catalog = null; catErr = null; items.clear(); }
    el.addEventListener("click", e => {
      const b = e.target.closest("button"); if (!b || !el.contains(b)) return;
      if (b.dataset.appAct) runAction(b.dataset.appAct, b);
      else if (b.dataset.appMore) more(b.dataset.appMore);
      else if (b.dataset.appFilter) filter(b.dataset.appFilter);
    });
    /** Catch up on app events missed while off screen; true when it started a refresh. */
    s.wake = () => { if (!dirty) return false; dirty = false; refresh({force: true}); return true; };
    return s;
  }

  BM.appdata = {sayErr, offline, render, merge, summarise, valueHtml, kindOf, cellHtml, stamp, label, fields, parseSchema, page, section, NO_ACCESS, PK_NOTE};
})();
