/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
window.BM = (() => {
  const types = new Map();
  const readRoutes = {"status.get": "/api/status", "health.get": "/api/health", "jobs.list": "/api/jobs",
    "project.get": "/api/project", "security.project": "/api/security", "backups.list": "/api/backups", "app.catalog": "/api/app-catalog"};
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
  async function get(path) {
    if (reading < READS) reading++;
    else await new Promise(resolve => waiting.push(resolve));
    try { return await fetch(path, {cache: "no-store"}); }
    finally { const next = waiting.shift(); if (next) next(); else reading--; }
  }
  async function api(path) {
    const response = await get(path);
    const value = await response.json();
    if (!response.ok || !value.ok) throw new Error(value.error?.message || "Cannot read this panel. Refresh and inspect the plugin log over SSH.");
    return value.data;
  }
  async function backupReason(project, read = api) {
    const detail = await read("/api/project?" + new URLSearchParams({project}));
    return detail.backup_available === false ? "This project's manifest sets backup: none" : null;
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
  function resolve(panel, context) {
    const type = types.get(panel.type);
    if (!type) throw new Error(`Unknown panel type: ${panel.type}. Fix the layout or install its panel module.`);
    for (const field of ["show", "format"]) if (panel[field] !== undefined && !type.optionsSchema.properties?.[field]) throw new Error(`${panel.type} does not support ${field}. Choose a compatible panel type.`);
    const resolved = scope(panel, context.project);
    const binding = resolved.source || resolved.action;
    const kind = resolved.action ? "action" : resolved.source?.app ? "app" : resolved.source ? "box" : "none";
    if (!type.sources.includes(kind)) throw new Error(`${panel.type} does not accept a ${kind} source.`);
    const project = resolved.source?.app || resolved.source?.project || resolved.action?.app || resolved.params?.project;
    if (project !== undefined && (!project || !context.projects.some(item => item.project === project))) throw new Error(`Project ${project || "@scope"} is outside this plugin's grant. Choose a granted project.`);
    if (kind === "box" && !readRoutes[binding.box]) throw new Error(`Unknown apid read: ${binding.box}. Choose a published read name.`);
    if (kind === "action") {
      const name = typeof resolved.action === "string" ? resolved.action : "app.action";
      if (!actionNames.includes(name)) throw new Error(`Unknown dashboard action: ${name}. Choose a supported apid action.`);
      const action = context.catalog.actions.find(item => item.name === name);
      const tier = project ? action?.project_tiers?.[project] ?? action?.all_tier ?? (!action?.project_tiers ? action?.effective_tier : undefined) : action?.effective_tier;
      if (!action || !["operate", "govern"].includes(tier)) throw new Error(`Action ${name} is outside this plugin's grant.`);
      resolved.actionInfo = action;
    }
    return {panel: resolved, type, project};
  }
  async function read(panel, context, api) {
    const source = panel.source;
    if (!source) return null;
    if (source.app) {
      const value = await api("/api/app-data?" + new URLSearchParams({project: source.app, name: source.data}));
      return JSON.parse(value.json);
    }
    const snap = {"status.get": "status", "health.get": "health", "jobs.list": "jobs"}[source.box];
    let value;
    if (snap && context.snapshot?.[snap]) value = context.snapshot[snap];
    else {
      const suffix = source.project ? "?" + new URLSearchParams({project: source.project}) : "";
      value = await api(readRoutes[source.box] + suffix);
    }
    if (source.project && source.box === "jobs.list") value = {...value, jobs: value.jobs.filter(job => job.project === source.project)};
    return value;
  }
  function broken(panel, message) {
    panel.dataset.state = "broken";
    const body = panel.querySelector(".bm-panel__body");
    body.replaceChildren(node("p", message, "bm-broken"));
  }
  async function renderLayout(record, grid, context) {
    if (record.error || !record.document) {
      const panel = node("article", undefined, "bm-panel"); panel.dataset.state = "broken";
      panel.append(node("p", record.error || "Layout is unreadable. Fix its file and refresh.", "bm-broken")); grid.replaceChildren(panel); grid.inert = false; grid.setAttribute("aria-busy", "false"); return;
    }
    const stage = node("div");
    grid.inert = true; grid.setAttribute("aria-busy", "true");
    grid.style.gridTemplateColumns = `repeat(${record.document.grid.columns}, minmax(0, 1fr))`;
    grid.dataset.density = record.document.grid.density;
    const reads = new Map(); // panels showing the same source share one read per render
    const shared = path => { if (!reads.has(path)) reads.set(path, api(path)); return reads.get(path); };
    await Promise.all([...record.document.panels].sort((a, b) => a.at.y - b.at.y || a.at.x - b.at.x).map(async spec => {
      const panel = node("article", undefined, "bm-panel"); panel.dataset.panelId = spec.id; panel.dataset.kind = spec.type; panel.dataset.state = "loading";
      panel.style.gridColumn = `${spec.at.x + 1} / span ${spec.at.w}`;
      panel.style.gridRow = `${spec.at.y + 1} / span ${spec.at.h}`;
      const header = node("div", undefined, "bm-panel__head"); header.append(node("h3", spec.title, "bm-panel__title"));
      const body = node("div", "Loading…", "bm-panel__body"); body.inert = !!context.editing && spec.type === "action"; panel.append(header, body); stage.append(panel);
      try {
        const resolved = resolve(spec, context);
        const value = await read(resolved.panel, context, shared);
        if (context.current && !context.current()) return;
        body.replaceChildren();
        await resolved.type.render(body, value, resolved.panel, {...context, node, protectedText, api: shared});
        delete panel.dataset.state;
      } catch (error) { broken(panel, error.message); }
    }));
    if (!context.current || context.current()) {
      grid.replaceChildren(...stage.childNodes); grid.inert = false; grid.setAttribute("aria-busy", "false");
    }
  }
  return {register, types, readRoutes, actionNames, node, protectedText, get, api, backupReason, resolve, renderLayout};
})();
