/* SPDX-License-Identifier: Apache-2.0 */
/* Owner dashboard data: one HTTP client, a read-through cache, the catalog (once per session),
   the live stream (snapshots, metrics, approvals, app events) and the metrics history.
   Views read from here and patch themselves on BM events; they never fetch on their own. */
"use strict";
(() => {
  const {on, emit} = BM;

  /* ---------- HTTP ---------- */
  const READS = 2, queue = [];      // the adapter's read lane is two wide
  let reading = 0;
  const inflight = new Map();       // path -> promise (dedupe)
  const refused = new Map();        // path -> error; a 403 is not asked again until grants change
  function lane() { return reading < READS ? (reading++, Promise.resolve()) : new Promise(r => queue.push(r)); }
  function release() { const next = queue.shift(); if (next) next(); else reading--; }
  class ApiError extends Error {
    constructor(message, status, code, details) { super(message); this.status = status; this.code = code; this.details = details || null; }
    get refused() { return this.status === 403; }
  }
  async function envelope(response) {
    if (response.status === 401) { emit("session-expired"); throw new ApiError("Your sign-in ended. Sign in again.", 401, "expired"); }
    const text = await response.text();
    let body;
    try { body = JSON.parse(text); } catch { throw new ApiError(`The box answered HTTP ${response.status} without data.`, response.status, "bad_response"); }
    if (!response.ok || !body.ok) throw new ApiError(body.error?.message || `The box refused this (HTTP ${response.status}).`, response.status, body.error?.code, body.error?.details);
    return body.data;
  }
  async function get(path) {
    if (refused.has(path)) throw refused.get(path);
    if (inflight.has(path)) return inflight.get(path);
    const p = (async () => {
      await lane();
      const controller = new AbortController(), timer = setTimeout(() => controller.abort(), 20000);
      try { return await envelope(await fetch(path, {cache: "no-store", signal: controller.signal})); }
      catch (e) {
        if (e.name === "AbortError") throw new ApiError("The box took too long to answer. Try again.", 0, "timeout");
        if (e instanceof ApiError && e.refused) refused.set(path, e);
        throw e;
      } finally { clearTimeout(timer); release(); }
    })();
    inflight.set(path, p);
    try { return await p; } finally { inflight.delete(path); }
  }
  async function post(path, body = {}) {
    const response = await fetch(path, {method: "POST", cache: "no-store", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
    return envelope(response);
  }
  const q = (path, params) => params ? path + "?" + new URLSearchParams(Object.entries(params).filter(([, v]) => v != null)) : path;

  /* ---------- read-through cache: render from peek() at once, refresh with read() ---------- */
  const cache = new Map();          // path -> {data, at}
  function peek(path) { return cache.get(path)?.data; }
  async function read(path, {maxAge = 15000, force = false} = {}) {
    const hit = cache.get(path);
    if (hit && !force && Date.now() - hit.at < maxAge) return hit.data;
    const data = await get(path);
    cache.set(path, {data, at: Date.now()});
    emit("cache", {path, data});
    return data;
  }
  function invalidate(prefix) { for (const k of cache.keys()) if (k.startsWith(prefix)) cache.delete(k); }

  /* ---------- catalog: read once per session; refreshed only on a grant change or Refresh ---------- */
  let catalogPromise = null, catalog = null;
  function loadCatalog(force = false) {
    if (force) { catalogPromise = null; refused.clear(); invalidate("/api/app-catalog"); }
    catalogPromise ||= get("/api/catalog").then(d => { catalog = d; emit("catalog", d); return d; })
      .catch(e => { catalogPromise = null; throw e; });
    return catalogPromise;
  }
  const entry = name => catalog?.actions?.find(a => a.name === name) || null;
  function tier(name, project) {
    const a = entry(name); if (!a) return null;
    if (!project) return a.effective_tier || null;
    return a.project_tiers?.[project] ?? (a.project_tiers && Object.keys(a.project_tiers).length ? null : a.all_tier ?? null);
  }
  /** Can this dashboard call `name` (for `project`)? Reads need any tier; changes need manage (operate for app actions). */
  function can(name, project) {
    const t = tier(name, project); if (!t) return false;
    if (name === "app.action") return t === "operate" || t === "manage";
    if (name.startsWith("project.") && !["project.get", "project.logs", "project.health"].includes(name)) return t === "manage";
    return true;
  }

  /* ---------- the box snapshot from the live stream ---------- */
  // The box pushes a snapshot only when something changed, from its shared live state: every
  // view reads these sections here and never asks the box again for them.
  const snap = {status: null, health: null, jobs: null, at: 0, stale: []};
  const SECTIONS = ["status", "health", "jobs"];
  /** Sections the box says may be out of date, with its reason: [{section, reason}]. */
  const staleOf = d => SECTIONS.filter(k => d?.[k]?.stale).map(k => ({section: k, reason: String(d[k].stale)}));
  function applySnapshot(d) {
    // Health still on its first pass: keep what we had (null on a cold start) until it arrives.
    const healthPending = (d.pending || []).includes("health");
    snap.status = d.status; snap.jobs = d.jobs; snap.health = healthPending ? snap.health : d.health;
    snap.stale = staleOf(d); snap.at = Date.now();
  }
  /** A status row's state word: "Checking…" while a just-deployed or resumed project waits for its first health reading. */
  function projectState(row) {
    return BM.words.projectState(row, {jobs: snap.jobs?.jobs || []});
  }
  // "Checking…" ends on time even when no snapshot comes: look again every 30 s while any project shows it.
  let settleTimer = 0;
  function watchSettling() {
    clearTimeout(settleTimer);
    if ((snap.status?.projects || []).some(r => projectState(r).key === "checking"))
      settleTimer = setTimeout(() => { watchSettling(); emit("snapshot", snap); }, 30000);
  }
  let ui = null, uiPromise = null;
  function loadUi() { uiPromise ||= get("/api/ui").then(d => (ui = d)); return uiPromise; }

  /* ---------- metrics history: 15 min at 2 s, box-wide and per project ---------- */
  const N = 450;
  const series = () => new Array(N).fill(null);
  const metrics = {
    N, interval: 2, cpus: null, seq: null, lastAt: 0, failed: null,
    box: {cpu: series(), mem: series(), netIn: series(), netOut: series(), diskRead: series(), diskWrite: series(),
      memTotal: null, diskUsed: null, diskTotal: null, unavailable: []},
    projects: new Map(),
  };
  function projectSeries(name) {
    const part = () => ({cpu: series(), mem: series(), netIn: series(), netOut: series(), containers: null, unavailable: null});
    if (!metrics.projects.has(name)) metrics.projects.set(name, {...part(), staging: {...part(), containers: 0}});
    return metrics.projects.get(name);
  }
  const push = (arr, v) => { arr.push(v == null ? null : v); arr.shift(); };
  /** One environment's figures into its series; a missing part (staging not up, project gone) pushes gaps. */
  function pushPart(p, row) {
    push(p.cpu, row?.cpu_pct); push(p.mem, row?.mem_bytes); push(p.netIn, row?.net_rx_bytes_per_s); push(p.netOut, row?.net_tx_bytes_per_s);
  }
  function addSample(s) {
    if (metrics.seq != null && s.seq <= metrics.seq) return;
    metrics.seq = s.seq; metrics.lastAt = performance.now();
    const b = s.box || {}, mb = metrics.box;
    push(mb.cpu, b.cpu_pct); push(mb.mem, b.mem_used_bytes); push(mb.netIn, b.net_rx_bytes_per_s); push(mb.netOut, b.net_tx_bytes_per_s);
    push(mb.diskRead, b.disk_read_bytes_per_s); push(mb.diskWrite, b.disk_write_bytes_per_s);
    mb.memTotal = b.mem_total_bytes ?? mb.memTotal; mb.diskUsed = b.disk_used_bytes ?? mb.diskUsed; mb.diskTotal = b.disk_total_bytes ?? mb.diskTotal;
    mb.unavailable = s.unavailable || [];
    const seen = new Set();
    for (const row of s.projects || []) {
      const p = projectSeries(row.project); seen.add(row.project);
      pushPart(p, row); p.containers = row.containers; p.unavailable = row.unavailable;
      // Staging is its own part: null while its containers are not up.
      pushPart(p.staging, row.staging); p.staging.containers = row.staging?.containers || 0; p.staging.unavailable = row.staging?.unavailable ?? null;
    }
    for (const [name, p] of metrics.projects) if (!seen.has(name)) { pushPart(p, null); pushPart(p.staging, null); p.staging.containers = 0; }
  }
  // The first read fills the history; live samples that land meanwhile wait here, then follow it.
  let held = null;
  async function backfill() {
    const first = metrics.seq == null;
    if (first) { if (held) return; held = []; }
    try {
      const d = await get(q("/api/metrics", first ? {limit: N} : {after: metrics.seq, limit: N}));
      metrics.interval = d.interval_s || 2; metrics.cpus = d.cpus ?? metrics.cpus; metrics.failed = null;
      for (const s of d.samples || []) addSample(s);
    } catch (e) { metrics.failed = e.message; }
    finally {
      if (first) { const live = held; held = null; for (const s of live) addSample(s); }
      emit("metrics", metrics);
    }
  }
  function liveSample(s) {
    if (held) { held.push(s); return; }
    if (metrics.seq != null && s.seq > metrics.seq + 1) { held = []; backfillGap(s); return; }
    addSample(s); emit("metrics", metrics);
  }
  async function backfillGap(s) {   // a gap: fill it from the history, then carry on with what arrived meanwhile
    try { const d = await get(q("/api/metrics", {after: metrics.seq, limit: N})); for (const x of d.samples || []) addSample(x); }
    catch { /* the gap stays empty; the next sample carries on */ }
    finally { const live = [s, ...held]; held = null; for (const x of live) addSample(x); emit("metrics", metrics); }
  }

  /* ---------- live stream ---------- */
  let source = null, state = "connecting", retryTimer = 0;
  function setState(next, detail) { if (state !== next) { state = next; emit("live", {state, detail}); } }
  function data(event) {
    const body = JSON.parse(event.data);
    if (!body.ok) throw new ApiError(body.error?.message || "The live stream reported a problem.", 0, body.error?.code);
    return body.data;
  }
  function connect() {
    clearTimeout(retryTimer);
    if (source) source.close();
    const es = source = new EventSource("/api/live?metrics=1");
    setState("connecting");
    es.addEventListener("open", () => { if (source === es) { setState("live"); backfill(); } });
    es.addEventListener("snapshot", e => {
      if (source !== es) return;
      applySnapshot(data(e));
      setState("live"); emit("snapshot", snap); watchSettling();
    });
    es.addEventListener("metrics", e => {
      if (source !== es) return;
      liveSample(data(e));
    });
    es.addEventListener("metrics-error", e => { try { metrics.failed = JSON.parse(e.data).data?.message || "Live charts stopped."; } catch { metrics.failed = "Live charts stopped."; } emit("metrics", metrics); });
    es.addEventListener("approval", e => { if (source === es) emit("approval", data(e)); });
    es.addEventListener("app", e => { if (source === es) { try { emit("app", data(e)); } catch { /* a bad app frame is the app's problem */ } } });
    es.addEventListener("reconnect", () => setState("connecting"));
    es.addEventListener("api_error", e => {
      if (source !== es) return;
      let message = "The live connection dropped.";
      try { message = JSON.parse(e.data).error?.message || message; } catch { /* keep default */ }
      es.close(); setState("off", message); retryTimer = setTimeout(connect, 5000);
    });
    es.onerror = () => {
      if (source !== es) return;
      if (es.readyState === EventSource.CLOSED) { setState("off", "The live connection closed."); retryTimer = setTimeout(connect, 5000); }
      else setState("connecting");
    };
  }
  document.addEventListener("visibilitychange", () => { if (!document.hidden && state === "off") connect(); });

  /* ---------- session ---------- */
  let session = null;
  async function loadSession() {
    try { session = await get("/api/session"); emit("session", session); }
    catch (e) { if (!e.refused) emit("session", null); }
    return session;
  }

  on("grants-changed", () => loadCatalog(true));

  BM.ApiError = ApiError;
  BM.http = {get, post, q};
  BM.cache = {peek, read, invalidate};
  BM.store = {
    snap, metrics, connect, loadCatalog, loadUi, loadSession, backfill, staleOf,
    get catalog() { return catalog; }, get ui() { return ui; }, get session() { return session; }, get live() { return state; },
    entry, tier, can, projectState,
    /** Projects the owner sees: real ones, minus system and plugin projects unless asked for. */
    projects(includeSystem = false) {
      const rows = snap.status?.projects || [];
      return rows.filter(r => includeSystem || !(r.kind === "plugin" || r.kind === "system" || r.fixture === true));
    },
    project(name) { return (snap.status?.projects || []).find(r => r.project === name) || null; },
  };
})();
