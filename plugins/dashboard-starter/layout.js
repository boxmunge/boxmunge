/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
// Merges into the owner dashboard's BM (core.js, store.js) when present; a status screen has none.
window.BM = Object.assign(window.BM || {}, (() => {
  const types = new Map();
  const panelStrings = Object.freeze({
    statField: "Choose a value field in Panel settings to show one number or text value from this source.",
    noData: "No data yet", waitForData: "Readings will appear here when the source sends them.",
    latestPoints: "Showing the newest 1000 points.", point: number => `Point ${number}`,
    readTimeout: "This panel is taking longer than expected. Retry to read it again.", retry: "Retry",
    slowPanel: title => `“${title}” is taking longer than expected. Retry to read it again.`,
    loadWaiting: "The dashboard is waiting for the box to finish earlier reads. Retrying…",
    loadFailed: "Layouts could not be loaded. The box is busy or unavailable. Retry to load them.",
    noLayouts: "No layouts were found. Ask the box owner to restore the shipped layouts, then refresh.",
    readFailed: "The request failed.", readFailedNext: "Refresh or ask the box owner to inspect the plugin logs.",
    projectNotAllowed: project => `Project ${project} is not allowed for this plugin. Ask the box owner to allow it, or choose another source.`,
    damagedDelete: "This layout file is damaged. Download it to keep a copy, then Delete it to start again.",
    damagedRevert: "This layout file is damaged. Download it to keep a copy, then Reset to restore the original.",
    unsafeDelete: "This layout file cannot be read safely. Download is unavailable. Delete it to start again.",
    unsafeRevert: "This layout file cannot be read safely. Download is unavailable. Reset to restore the original.",
    damagedShipped: "This layout file is damaged. Ask the box owner to restore the shipped layout file.",
    unsafeShipped: "This layout file cannot be read safely. Download is unavailable. Ask the box owner to restore the shipped layout file.",
    stale: age => `Stale · ${age}`, unknownAge: "Last update time is unknown",
    updated: (amount, unit) => `Updated ${amount} ${unit} ago`, justUpdated: "Updated just now"
  });
  // Plain words for panel text: no enum, check id or JSON reaches the page. The owner dashboard's
  // BM.words (strings.js) wins where it is loaded; status screens have no strings.js, so these
  // small maps cover what panels show there.
  const human = name => { const t = String(name ?? "").replace(/[_.-]+/g, " ").trim(); return t ? t[0].toUpperCase() + t.slice(1) : ""; };
  const STATES = {ok: ["Running", "ok"], healthy: ["Running", "ok"], failing: ["Not responding", "danger"], failed: ["Failed", "danger"],
    critical_stopped: ["Stopped", "danger"], quarantined: ["Offline", "danger"], paused: ["Paused", "stale"], pause_incomplete: ["Pausing", "warn"],
    awaiting_deploy: ["Paused", "stale"], staged: ["Staged", "info"], pre_registered: ["Not deployed yet", "stale"], error: ["Unreadable", "warn"],
    degraded: ["Degraded", "warn"], held: ["Held", "warn"], unknown: ["Unknown", "stale"], deployed: ["Deployed", "ok"]};
  const JOBS = {queued: ["Waiting", "stale"], running: ["Running", "info"], succeeded: ["Done", "ok"], failed: ["Failed", "danger"], cancelled: ["Cancelled", "stale"]};
  const CHECK_STATES = {ok: ["Passing", "ok"], warn: ["Warning", "warn"], warning: ["Warning", "warn"], error: ["Failing", "danger"],
    fail: ["Failing", "danger"], failed: ["Failing", "danger"], critical: ["Failing", "danger"]};
  const CHECKS = {docker: "Containers", caddy: "Web server", "system-container": "System service", permissions: "File permissions",
    "age-key": "Backup key", "project-containers": "Project containers", lifecycle: "Projects", "config-drift": "Config matches",
    "recent-errors": "Recent errors", ufw: "Firewall", crowdsec: "Shield", "auto-updates": "Security updates", timers: "Scheduled tasks",
    "dashboard-claim": "Dashboard", "dashboard-version": "Dashboard version", alerts: "Alerts", backups: "Backups",
    "offsite-backup": "Off-site backups", "platform-updates": "Automatic updates", "backup-freshness": "Backup freshness",
    "cve-scan": "CVE scan", disk: "Disk space", memory: "Memory", certs: "Certificates"};
  const VERBS = {deploy: "Deploy", rollback: "Roll back", backup: "Back up", restore: "Restore", pause: "Pause", resume: "Resume",
    promote: "Make live", unstage: "Discard staged", rescan: "Vulnerability check on", stage: "Stage", action: "App action on"};
  const BACKUPS = {signed: "Verified", adopted: "Verified", unsigned: "Unsigned"};
  const READ_NAMES = {"metrics.get": "Live metrics", "traffic.get": "Traffic", "usage.get": "Usage", "status.get": "Projects", "health.get": "Host checks", "jobs.list": "Recent jobs", "project.get": "Project",
    "backups.list": "Backups", "app.catalog": "App", "security.project": "Vulnerabilities"};
  const ENUM_KEYS = new Set(["status", "state", "health", "lifecycle", "disposition", "posture"]);
  const panelWords = {
    human,
    /** kind: "project" (default), "job" or "check". Returns {label, tone}. */
    state(status, kind = "project") {
      if (kind === "project" && window.BM?.words?.state) { const word = window.BM.words.state(status); return {label: word.label, tone: word.tone}; }
      const map = kind === "job" ? JOBS : kind === "check" ? CHECK_STATES : STATES;
      const [label, tone] = map[status] || STATES[status] || [human(status || "unknown"), "stale"];
      return {label, tone};
    },
    /** A status row's word with its tooltip. The owner dashboard's store knows when a status changed;
        a status screen goes by deploy time only. "Unknown" just after a deploy reads "Checking…" (strings.js). */
    project(row) {
      if (window.BM?.store?.projectState) { const word = window.BM.store.projectState(row); return {label: word.label, tone: word.tone, tip: word.tip, checking: word.key === "checking"}; }
      const age = Date.now() - Date.parse(row?.deployed_at ?? "");     // NaN when missing; a browser up to 60 s behind still counts
      if ((row?.status || "unknown") === "unknown" && age >= -60e3 && age < 6 * 60e3)
        return {label: "Checking…", tone: "info", tip: "It was deployed moments ago. The next health check runs within a few minutes.", checking: true};
      return {...panelWords.state(row?.status || "unknown"), tip: "", checking: false};
    },
    check: name => window.BM?.words?.check ? window.BM.words.check(name) : CHECKS[name] || human(name),
    read: name => READ_NAMES[name] || human(name),
    /** Server text in plain words. Text that is all command, path or code becomes `fallback` (empty by default):
        a passing check's detail must never turn into failure words. Callers showing a fault pass their own. */
    say: (text, fallback = "") => window.BM?.words?.say ? window.BM.words.say(text, fallback) : String(text ?? "") || fallback,
    /** A box check's detail as whole owner sentences (strings.js); without them, the text as given. */
    checkDetail: (name, detail) => window.BM?.words?.checkDetail ? window.BM.words.checkDetail(name, detail) : String(detail ?? ""),
    job(job) {
      if (window.BM?.words?.jobTitle) return window.BM.words.jobTitle(job);
      const verb = String(job.action || "job").split(".").pop();
      return `${VERBS[verb] || human(verb)} ${job.project || "box"}`;
    },
    reason(error) {
      if (!error) return "";
      const text = typeof error === "string" ? error : error.message || (error.code ? human(error.code) : "It failed.");
      return panelWords.say(text, "It failed.");
    },
    /** One short phrase for any value: nested values become counts or a few key: value pairs. */
    summary(value, nested = false) {
      if (value === null || value === undefined || value === "") return "—";
      if (typeof value === "boolean") return value ? "Yes" : "No";
      if (Array.isArray(value)) return value.length === 1 ? "1 item" : `${value.length} items`;
      if (typeof value === "object") {
        const keys = Object.keys(value);
        if (nested || !keys.length) return keys.length === 1 ? "1 field" : `${keys.length} fields`;
        const shown = keys.slice(0, 3).map(key => `${human(key)}: ${panelWords.value(key, value[key], true)}`);
        return shown.join(", ") + (keys.length > shown.length ? `, ${keys.length - shown.length} more` : "");
      }
      return String(when(value));
    },
    /** A cell value: status-like fields pass through the word map, everything else is summarised. */
    value(key, value, nested = false) {
      if (typeof value === "string" && BACKUPS[value] && key === "status") return BACKUPS[value];
      if (typeof value === "string" && ENUM_KEYS.has(key)) return panelWords.state(value).label;
      return panelWords.summary(value, nested);
    }
  };
  function freshnessText(panel) {
    if (!panel.dataset.updatedAt) return panelStrings.stale(panelStrings.unknownAge);
    const seconds = Math.max(0, Math.floor((Date.now() - Number(panel.dataset.updatedAt)) / 1000));
    const age = seconds < 60 ? panelStrings.justUpdated : seconds < 3600 ? panelStrings.updated(Math.floor(seconds / 60), "min") :
      seconds < 86400 ? panelStrings.updated(Math.floor(seconds / 3600), "hr") : panelStrings.updated(Math.floor(seconds / 86400), seconds < 172800 ? "day" : "days");
    return panelStrings.stale(age);
  }
  const watchedGrids = new WeakSet();
  function watchFreshness(grid) {
    if (watchedGrids.has(grid) || typeof MutationObserver !== "function") return;
    watchedGrids.add(grid);
    let timer = null;
    const update = () => {
      let stale = false;
      for (const panel of grid.childNodes) {
        const status = panel.querySelector?.(".bm-panel__freshness");
        if (!status) continue;
        const visible = panel.dataset.state === "stale";
        status.hidden = !visible;
        if (visible) { stale = true; const text = freshnessText(panel); if (status.textContent !== text) status.textContent = text; }
      }
      if (stale && timer === null) timer = setInterval(update, 60000);
      else if (!stale && timer !== null) { clearInterval(timer); timer = null; }
    };
    const observer = new MutationObserver(update);
    observer.observe(grid, {subtree: true, childList: true, attributes: true, attributeFilter: ["data-state"]});
  }
  const readRoutes = {"status.get": "/api/status", "health.get": "/api/health", "jobs.list": "/api/jobs",
    "project.get": "/api/project", "backups.list": "/api/backups", "app.catalog": "/api/app-catalog",
    "metrics.get": "/api/metrics", "traffic.get": "/api/traffic", "usage.get": "/api/usage"};
  /** The value a panel's `show` names. A number indexes a list (-1 is the last); a name after a list reads that field of
      every item, giving [{t, v}] with t the item's `at`: "samples.box.cpu_pct" is the box CPU history. */
  function select(data, show) {
    const walk = (value, keys) => {
      if (!keys.length) return value;
      const [key, ...rest] = keys;
      if (Array.isArray(value)) {
        if (/^-?\d+$/.test(key)) return walk(value.at(Number(key)), rest);
        return value.map((item, index) => ({t: item !== null && typeof item === "object" && Object.hasOwn(item, "at") ? item.at : index, v: walk(item, keys)}));
      }
      const own = value !== null && typeof value === "object" && Object.hasOwn(value, key);
      return walk(own ? value[key] : undefined, rest);
    };
    return show ? walk(data, show.split(".")) : data;
  }
  // Ready-made readings for the box sources. `show` for a stat or table, `series` for a chart or sparkline.
  const READINGS = [
    {label: "CPU use", source: {box: "metrics.get"}, format: "percent", stat: "samples.-1.box.cpu_pct", series: "samples.box.cpu_pct"},
    {label: "Memory in use", source: {box: "metrics.get"}, format: "bytes", stat: "samples.-1.box.mem_used_bytes", series: "samples.box.mem_used_bytes"},
    {label: "Network received per second", source: {box: "metrics.get"}, format: "bytes", stat: "samples.-1.box.net_rx_bytes_per_s", series: "samples.box.net_rx_bytes_per_s"},
    {label: "Network sent per second", source: {box: "metrics.get"}, format: "bytes", stat: "samples.-1.box.net_tx_bytes_per_s", series: "samples.box.net_tx_bytes_per_s"},
    {label: "Requests, last 24 hours", source: {box: "traffic.get"}, format: "number", stat: "windows.1.box.requests", series: "windows.1.series.box.requests"},
    {label: "Server errors (5xx), last 24 hours", source: {box: "traffic.get"}, format: "number", stat: "windows.1.box.status.5xx", series: "windows.1.series.box.5xx"},
    {label: "Data sent, last 24 hours", source: {box: "traffic.get"}, format: "bytes", stat: "windows.1.box.bytes_out", series: "windows.1.series.box.bytes_out"},
    {label: "Project load now", source: {box: "metrics.get"}, table: "samples.-1.projects"},
    {label: "Traffic by project, last 24 hours", source: {box: "traffic.get"}, table: "windows.1.projects"},
    ...["24h", "7d", "30d"].flatMap(window => [
      {label: `CPU time by project, ${window}`, source: {box: "usage.get"}, params: {window}, table: "cpu.projects", donut: "cpu_seconds"},
      {label: `Requests by project, ${window}`, source: {box: "usage.get"}, params: {window}, table: "traffic.projects", donut: "requests"},
      {label: `Data sent by project, ${window}`, source: {box: "usage.get"}, params: {window}, donut: "bytes_out"}]),
  ];
  const READING_SOURCES = new Set(READINGS.map(item => item.source.box));
  /** Readings a panel type can show: [{label, source, params?, defaults: {show, format?}}]. */
  function readingsFor(type) {
    const key = {stat: "stat", chart: "series", sparkline: "series", table: "table", donut: "donut"}[type];
    return READINGS.filter(item => key && item[key]).map(item => ({label: item.label, source: item.source, ...(item.params ? {params: item.params} : {}),
      defaults: {show: item[key], ...(item.format && key !== "table" && key !== "donut" ? {format: item.format} : {})}}));
  }
  const actionNames = ["app.action", "project.pause", "project.resume", "project.backup", "project.unstage", "project.rescan", "project.deploy", "project.stage", "project.promote", "project.rollback", "project.restore"];
  function node(tag, text, className = "") {
    const value = document.createElement(tag); value.className = className;
    if (text !== undefined) value.textContent = String(text);
    return value;
  }
  function protectedText(tag, text, className = "") { const value = node(tag, text, className); value.dataset.protected = ""; return value; }
  // A tab sends at most READS reads at once, the adapter's read lane; later
  // reads wait here, so an open view never queues past the adapter's backlog.
  const READS = 2, waiting = [];
  let reading = 0;
  async function get(path, {signal} = {}) {
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    const abort = () => controller?.abort();
    const timeout = controller ? setTimeout(abort, 20000) : null;
    let acquired = false, entry;
    const stopped = () => Object.assign(new Error(panelStrings.readTimeout), {name: "AbortError"});
    try {
      signal?.addEventListener("abort", abort, {once: true});
      if (signal?.aborted) abort();
      if (controller?.signal.aborted) throw stopped();
      if (reading < READS) { reading++; acquired = true; }
      else await new Promise((resolve, reject) => {
        const cancel = () => { const index = waiting.indexOf(entry); if (index >= 0) waiting.splice(index, 1); reject(stopped()); };
        entry = () => { controller?.signal.removeEventListener("abort", cancel); acquired = true; resolve(); };
        waiting.push(entry); controller?.signal.addEventListener("abort", cancel, {once: true});
      });
      return await fetch(path, {cache: "no-store", ...(controller ? {signal: signal || controller.signal} : {})});
    } finally {
      if (timeout) clearTimeout(timeout);
      signal?.removeEventListener("abort", abort);
      if (acquired) { const next = waiting.shift(); if (next) next(); else reading--; }
    }
  }
  // The one place a response body is read. The gate answers an expired session with plain text, so
  // 401 is checked before any parse; other non-JSON bodies surface their status and text.
  async function body(response) {
    if (response.status === 401) {
      window.dispatchEvent(new CustomEvent("boxmunge-session-expired"));
      throw Object.assign(new Error("Session expired. Sign in again."), {expired: true});
    }
    const text = await response.text();
    try { return JSON.parse(text); }
    catch { throw new Error(`HTTP ${response.status}: ${text.trim() || "empty response"}`); }
  }
  async function api(path, options) {
    const response = await get(path, options);
    const value = await body(response);
    if (!response.ok || !value.ok) throw Object.assign(new Error(value.error?.message || "Cannot read this panel. Refresh to try again."), {status: response.status, code: value.error?.code});
    return value.data;
  }
  function isReadBacklog(error) {
    return !error.expired && /reads waiting for apid|apid stayed busy/i.test(error.message);
  }
  function readError(error) {
    if (!error.expired) console.error(error);
    const text = String(error.message || panelStrings.readFailed).slice(0, 4096)
      .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f]/g, " ").replace(/<[^>]*>/g, " ")
      .replace(/(?<!\w)(?:[a-z]:\\|\/)[^\s<>"']+/gi, "[path]").replace(/\s+/g, " ").trim();
    const message = text.length > 320 ? text.slice(0, 319) + "…" : text;
    return error.expired ? message : `${message || panelStrings.readFailed} ${panelStrings.readFailedNext}`;
  }
  async function retryRead(load, waiting = () => {}) {
    const delays = [500, 1500, 3000];
    for (let attempt = 0; ; attempt++) {
      try { return await load(); }
      catch (error) {
        if (!isReadBacklog(error) || attempt === delays.length) throw error;
        waiting(); await new Promise(resolve => setTimeout(resolve, delays[attempt]));
      }
    }
  }
  async function backupReason(project, read = api) {
    const detail = await read("/api/project?" + new URLSearchParams({project}));
    return detail.backup_available === false ? "Backups are switched off for this project." : null;
  }
  function register(type) {
    if (!type.name || !type.optionsSchema || !Array.isArray(type.sources) || typeof type.render !== "function" || types.has(type.name)) throw new Error("Invalid or duplicate panel module.");
    types.set(type.name, Object.freeze(type));
  }
  function scope(panel, project) {
    const replace = value => value === "@scope" ? project : value;
    const resolved = {...panel};
    if (panel.source) {
      resolved.source = {...panel.source};
      for (const key of ["project", "app"]) if (key in resolved.source) resolved.source[key] = replace(resolved.source[key]);
    }
    if (panel.action && typeof panel.action === "object") resolved.action = {...panel.action, app: replace(panel.action.app)};
    if (panel.params) {
      resolved.params = {...panel.params};
      if (typeof panel.action === "string" && "project" in resolved.params) resolved.params.project = replace(resolved.params.project);
    }
    return resolved; // ext, titles and literal app arguments are never substituted.
  }
  // The manifest installs this starter as plugin "dashboard"; refusals name the exact root command.
  const plugin = "dashboard";
  // The command itself is shown only by Settings > Access > Fix; panels name the place, not the command.
  function grant(project, level) {
    return {title: `No ${level === "manage" ? "change" : "action"} access to ${project}`,
      line: "Grant it in Settings, under Access.", command: `plugins: {allow: {${plugin}: ${level}}}`};
  }
  const sensitive = {"security.project": project => ({title: `Vulnerabilities for ${project} need a passkey`,
    line: "They are not shown in layouts. Open the project to see them."})};
  function when(value) {
    if (typeof value !== "string" || !/^\d{4}-\d\d-\d\dT/.test(value)) return value;
    const time = new Date(value);
    return Number.isNaN(time.valueOf()) ? value : time.toLocaleString(undefined, {year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit"});
  }
  function icon(name) { const value = node("i", undefined, "bm-ico"); value.dataset.i = name; value.setAttribute("aria-hidden", "true"); return value; }
  function access(body, info) {
    const box = node("div", undefined, "bm-access"), head = node("p", undefined, "bm-access__title");
    head.append(icon("lock"), protectedText("span", info.title));
    box.append(head, protectedText("p", info.line, "bm-small"));
    body.replaceChildren(box);
  }
  function empty(body, label, iconName = "info") {
    const box = node("div", undefined, "bm-empty"), line = node("p", undefined, "bm-empty__label");
    line.append(icon(iconName), node("span", label)); box.append(line); body.append(box); return box;
  }
  function skeleton(body, title) {
    const rows = [node("span", undefined, "bm-skel"), node("span", undefined, "bm-skel"), node("span", undefined, "bm-skel")];
    rows[0].style.width = "38%"; rows[1].style.width = "82%"; rows[2].style.width = "64%";
    body.replaceChildren(node("span", `Loading ${title || "panel"}…`, "bm-sr"), ...rows);
  }
  function projectTier(entry, project) {
    return entry?.project_tiers?.[project] ?? entry?.all_tier ?? (!entry?.project_tiers ? entry?.effective_tier : undefined);
  }
  function actionAllowed(entry, project) {
    const tier = projectTier(entry, project);
    return entry?.name === "app.action" ? ["operate", "manage"].includes(tier) : tier === "manage";
  }
  function resolve(panel, context) {
    const type = types.get(panel.type);
    if (!type) throw new Error(`Unknown panel type: ${panel.type}. Fix the layout or install its panel module.`);
    for (const field of ["show", "format"]) if (panel[field] !== undefined && !type.optionsSchema.properties?.[field]) throw new Error(`${panel.type} does not support ${field}. Choose a compatible panel type.`);
    const resolved = scope(panel, context.project);
    const binding = resolved.source || resolved.action;
    const kind = resolved.action ? "action" : resolved.source?.app ? "app" : resolved.source ? "box" : "none";
    if (!type.sources.includes(kind)) throw new Error(`${panel.type} does not accept a ${kind} source.`);
    const project = resolved.source?.app || resolved.source?.project || resolved.action?.app || resolved.params?.project;
    if (project !== undefined && (!project || !context.projects.some(item => item.project === project))) throw new Error(panelStrings.projectNotAllowed(project || "@scope"));
    if (kind === "box" && sensitive[binding.box] && project) return {panel: {...resolved, accessRequired: sensitive[binding.box](project)}, type, project};
    if (kind === "box" && !readRoutes[binding.box]) throw new Error(`Unknown apid read: ${binding.box}. Choose a published read name.`);
    if (kind === "action") {
      const name = typeof resolved.action === "string" ? resolved.action : "app.action";
      if (!actionNames.includes(name)) throw new Error(`Unknown dashboard action: ${name}. Choose a supported apid action.`);
      const action = context.catalog.actions.find(item => item.name === name);
      if (!actionAllowed(action, project)) resolved.accessRequired = grant(project, name === "app.action" ? "operate" : "manage");
      resolved.actionInfo = action;
    }
    return {panel: resolved, type, project};
  }
  const pages = new Map();
  async function read(panel, context, api) {
    const source = panel.source;
    if (!source) return null;
    // app-panels reads its own catalog and explains a refusal beside the platform-actions card; a pre-read here would replace both.
    if (panel.type === "app-panels" && source.project) return null;
    if (source.app) {
      const path = "/api/app-data?" + new URLSearchParams({project: source.app, name: source.data});
      const value = await api(path);
      if (panel.type !== "table") return JSON.parse(value.json);
      const previous = pages.get(path);
      const page = {value: JSON.parse(value.json), cursor: value.next_cursor, path};
      if (previous?.extra.length) return {...page, extra: previous.extra, cursor: previous.cursor};
      return {...page, extra: []};
    }
    const snap = {"status.get": "status", "health.get": "health", "jobs.list": "jobs"}[source.box];
    let value;
    if (snap && !(source.box === "jobs.list" && source.project) && context.snapshot?.[snap]) value = context.snapshot[snap];
    else {
      // Box readings carry their own parameters (usage window, metrics limit); other reads take the project only.
      const query = {...(READING_SOURCES.has(source.box) ? panel.params : {}), ...(source.project ? {project: source.project} : {})};
      value = await api(readRoutes[source.box] + (Object.keys(query).length ? "?" + new URLSearchParams(query) : ""));
    }
    if (source.project && source.box === "jobs.list") value = {...value, jobs: value.jobs.filter(job => job.project === source.project)};
    return value;
  }
  // broken = the layout or binding needs fixing; error = a read failed and can be retried.
  function broken(panel, message, failedRead = false, retry = null) {
    panel.dataset.state = failedRead ? "error" : "broken";
    const body = panel.querySelector(".bm-panel__body"), line = node("p", undefined, failedRead ? "bm-error" : "bm-broken");
    line.append(icon(failedRead ? "fail" : "warn"), protectedText("span", message)); body.replaceChildren(line);
    if (retry) {
      const button = node("button", panelStrings.retry, "bm-btn"); button.type = "button"; button.dataset.size = "sm";
      button.setAttribute("aria-label", "Retry this panel"); button.title = "Retry this panel";
      button.addEventListener("click", retry); line.append(button);
    }
  }
  function sourceLabel(spec) {
    const binding = spec.source || {};
    if (spec.action) {
      if (typeof spec.action !== "string") return `${spec.action.app}: ${human(spec.action.name)}`;
      return window.BM?.words?.action ? window.BM.words.action(spec.action).label : human(spec.action.split(".").pop());
    }
    const what = binding.box ? panelWords.read(binding.box) : binding.data ? human(binding.data) : "";
    return [what, binding.app || binding.project].filter(Boolean).join(", ");
  }
  async function renderLayout(record, grid, context) {
    if (record.error || !record.document) {
      const panel = node("article", undefined, "bm-panel"); panel.dataset.state = "broken";
      const local = record.status === "local-only", unsafe = record.revision === null;
      const message = unsafe ? local ? panelStrings.unsafeDelete : record.override ? panelStrings.unsafeRevert : panelStrings.unsafeShipped :
        local ? panelStrings.damagedDelete : record.override ? panelStrings.damagedRevert : panelStrings.damagedShipped;
      panel.append(node("p", message, "bm-broken")); grid.replaceChildren(panel); grid.inert = false; grid.setAttribute("aria-busy", "false"); return;
    }
    watchFreshness(grid);
    const stage = node("div");
    grid.inert = false; grid.setAttribute("aria-busy", "true");
    grid.style.gridTemplateColumns = `repeat(${record.document.grid.columns}, minmax(0, 1fr))`;
    grid.dataset.density = record.document.grid.density;
    const previous = new Map(Array.from(grid.childNodes).map(panel => [panel.dataset?.panelId, panel]));
    const shells = [];
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    let timedOut = false;
    const reads = new Map(); // panels showing the same source share one read per render
    const shared = path => { if (!reads.has(path)) reads.set(path, api(path, controller ? {signal: controller.signal} : {})); return reads.get(path); };
    const work = [...record.document.panels].sort((a, b) => a.at.y - b.at.y || a.at.x - b.at.x).map(async spec => {
      const panel = node("article", undefined, "bm-panel"); panel.dataset.panelId = spec.id; panel.dataset.kind = spec.type; panel.dataset.state = "loading";
      panel.style.gridColumn = `${spec.at.x + 1} / span ${spec.at.w}`;
      panel.style.gridRow = `${spec.at.y + 1} / span ${spec.at.h}`;
      const header = node("div", undefined, "bm-panel__head"); header.append(node("h3", spec.title, "bm-panel__title"));
      const label = sourceLabel(scope(spec, context.project || "@scope")); if (label && label !== spec.title && spec.type !== "heading") header.append(protectedText("span", label, "bm-panel__src"));
      const freshness = protectedText("p", "", "bm-small bm-panel__freshness");
      freshness.setAttribute("role", "status"); freshness.hidden = true; header.append(freshness);
      const body = node("div", undefined, "bm-panel__body"); skeleton(body, spec.title); body.inert = !!context.editing && spec.type === "action"; panel.append(header, body); stage.append(panel);
      const binding = scope(spec, context.project);
      panel.dataset.binding = JSON.stringify([binding.source, binding.action, binding.params]);
      if (previous.get(spec.id)?.dataset.binding !== panel.dataset.binding) previous.delete(spec.id);
      const retained = previous.get(spec.id);
      shells.push(retained || panel);
      if (retained && !context.editing && !["broken", "error"].includes(retained.dataset.state)) retained.dataset.state = "stale";
      let expired = false, timeout;
      const current = () => !expired && (!context.current || context.current());
      const populate = async () => {
        const body = node("div", undefined, "bm-panel__body");

        const resolved = resolve(spec, context);
        if (resolved.panel.accessRequired) {
          access(body, resolved.panel.accessRequired);
          return {body, state: "needs-access"};
        } else {
          let value;
          try { value = await read(resolved.panel, context, shared); }
          catch (error) { error.retry = true; throw error; }
          if (!current()) return;
          body.replaceChildren();
          const renderContext = {...context, current, node, protectedText, api: shared};
          if (resolved.panel.source?.app && resolved.panel.type === "table") {
            const slot = node("div"); body.append(slot);
            const draw = () => {
              slot.replaceChildren();
              const combined = [value.value, ...value.extra];
              const rows = combined.every(Array.isArray) ? combined.flat() : combined;
              resolved.type.render(slot, combined.length === 1 ? combined[0] : rows, resolved.panel, renderContext);
            };
            draw();
            const more = node("button", "Load more", "bm-btn"), status = node("p", "", "bm-small");
            status.setAttribute("role", "status"); more.type = "button"; more.hidden = !value.cursor;
            more.addEventListener("click", async () => {
              more.disabled = true; status.textContent = "Loading next page…";
              try {
                const next = await api(value.path + "&" + new URLSearchParams({cursor: value.cursor}));
                if (context.current && !context.current()) return;
                if (next.next_cursor && next.next_cursor === value.cursor) throw new Error("The app repeated its pagination cursor. Restart this read and inspect its admin endpoint.");
                value.extra.push(JSON.parse(next.json)); value.cursor = next.next_cursor;
                pages.set(value.path, value); draw(); more.hidden = !value.cursor;
                status.textContent = value.cursor ? "More records available." : "All pages loaded.";
              } catch (error) { status.textContent = error.message; }
              finally { more.disabled = false; }
            }); body.append(more, status);
          } else await resolved.type.render(body, value, resolved.panel, renderContext);
          return {body};
        }
      };
      try {
        const deadline = typeof setTimeout === "function" ? new Promise((resolve, reject) => {
          timeout = setTimeout(() => {
            expired = true;
            if (!timedOut) { timedOut = true; controller?.abort(); if (!context.current || context.current()) context.onTimeout?.(spec); }
            reject(Object.assign(new Error(panelStrings.readTimeout), {retry: true}));
          }, 10000);
        }) : new Promise(() => {});
        const result = await Promise.race([populate(), deadline]);
        if (result && (!context.current || context.current())) {
          body.replaceChildren(...result.body.childNodes);
          if (result.state) panel.dataset.state = result.state;
          else { panel.dataset.updatedAt = String(Date.now()); delete panel.dataset.state; }
        }
      } catch (error) { broken(panel, timedOut ? panelStrings.readTimeout : error.message, !!error.retry, error.retry && context.retry ? () => context.retry() : null); }
      finally { if (timeout) clearTimeout(timeout); }
      if (!context.current || context.current()) {
        const retained = previous.get(spec.id);
        if (retained && retained.parentNode === grid) {
          const controls = element => Array.from(element.querySelectorAll("input, textarea, select"));
          const drafts = new Map(controls(retained).map((input, index) => [input.getAttribute("aria-label") || input.name || String(index), {value: input.value, checked: input.checked}]));
          controls(panel).forEach((input, index) => {
            const draft = drafts.get(input.getAttribute("aria-label") || input.name || String(index));
            if (draft) { input.value = draft.value; if (input.type === "checkbox") input.checked = draft.checked; }
          });
          retained.replaceWith(panel);
        }
        context.panelReady?.();
      }
    });
    grid.replaceChildren(...shells); context.panelReady?.();
    await Promise.all(work);
    if (!context.current || context.current()) {
      grid.inert = false; grid.setAttribute("aria-busy", "false");
    }
  }
  function clearAppPages(project) { for (const path of pages.keys()) if (new URLSearchParams(path.split("?")[1]).get("project") === project) pages.delete(path); }
  return {panelStrings, panelWords, isReadBacklog, readError, retryRead, clearAppPages, register, grant, when, icon, empty, types, readRoutes, readingsFor, READING_SOURCES, select, actionNames, node, protectedText, get, body, api, backupReason, projectTier, actionAllowed, resolve, renderLayout};
})());
