/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
BM.editorForm = (() => {
  const S = BM.editorStrings, node = BM.node;
  const identifier = /^[a-z][a-z0-9_-]{0,62}$/;
  function title(value) {
    if (typeof value !== "string" || !value.trim() || value.length > 256 || /[<>]|:\/\/|javascript:|vbscript:|data:\s*(?:[;,]|[\w.+-]+\/[\w.+-]+\s*[;,])|url\s*\(|@import/i.test(value)) throw new Error(S.invalidTitle);
    return value;
  }
  function field(parent, name, schema = {}, value, required = false) {
    const label = node("label", schema.title || S[name] || name, "bm-field"), input = node(schema.enum ? "select" : "input", undefined, "bm-input");
    label.append(input); parent.append(label); input.name = name; input.required = required;
    if (schema.description ?? S.help[name]) { const help = node("span", schema.description ?? S.help[name], "bm-small"); help.id = `editor-help-${name}`; input.setAttribute("aria-describedby", help.id); label.append(help); }
    if (schema.enum) {
      if (!required) { const option = node("option", S.defaultOption); option.value = ""; input.append(option); }
      for (const v of schema.enum) { const option = node("option", S.formats[v] || v); option.value = String(v); input.append(option); }
      input.value = value === undefined ? (required ? String(schema.enum[0]) : "") : String(value);
      return () => { if (input.value === "" && !required) return undefined; const v = schema.enum.find(v => String(v) === input.value); if (v === undefined) throw new Error(S.invalidValue); return v; };
    }
    if (schema.type === "boolean") {
      input.type = "checkbox"; input.className = "bm-check"; input.checked = value ?? schema.default ?? false;
      return () => input.checked;
    }
    const numeric = ["integer", "number"].includes(schema.type);
    if (schema.type && !numeric && schema.type !== "string") throw new Error(S.fieldError(name, S.unsupported));
    input.type = numeric ? "number" : "text"; input.value = value ?? schema.default ?? "";
    // Catalog pattern strings are inert constraint attributes: property assignment
    // stores text without parsing HTML or executing script.
    for (const key of ["minimum", "maximum", "minLength", "maxLength", "pattern"]) if (schema[key] !== undefined) input[{minimum: "min", maximum: "max"}[key] || key] = schema[key];
    if (schema.type === "integer") input.step = "1";
    return () => {
      if (input.value === "" && !required) return undefined;
      if (input.value === "" && required) throw new Error(S.fieldError(name, S.required));
      if (!numeric) return String(input.value);
      const v = Number(input.value);
      if (!Number.isFinite(v) || (schema.type === "integer" && !Number.isInteger(v)) || v < (schema.minimum ?? -Infinity) || v > (schema.maximum ?? Infinity)) throw new Error(S.fieldError(name, S.invalidNumber));
      return v;
    };
  }
  function fields(parent, schema = {}, values = {}, prefix = "") {
    if (typeof schema === "string") schema = JSON.parse(schema);
    if (schema.type && schema.type !== "object") throw new Error(S.invalidObject);
    const readers = [];
    for (const [name, spec] of Object.entries(schema.properties || {})) {
      if (spec.type === "object") {
        const group = node("fieldset"); group.append(node("legend", spec.title || name)); parent.append(group);
        readers.push([name, fields(group, spec, values[name], prefix + name + ".")]);
      } else readers.push([name, field(parent, prefix + name, spec, values[name], schema.required?.includes(name))]);
    }
    return () => {
      const result = {...values};
      for (const [name, read] of readers) { const value = read(); if (value === undefined) delete result[name]; else result[name] = value; }
      return result;
    };
  }
  // Source catalogue cache, one per api function: fetched when the editor opens, reused by every
  // add-panel click, and refreshed in the background at most once per ttl (or forced on reopen).
  // Refreshes start one after another, `stagger` ms apart, so a box with many projects is not asked for all at once.
  const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
  function createSources(api, now = Date.now, ttl = 60000, stagger = 150, wait = sleep) {
    const entries = new Map(), listeners = new Set();
    function refresh(project, delay = 0) {
      const entry = entries.get(project) || {state: "loading", catalog: null, error: null, at: 0, promise: null};
      entries.set(project, entry);
      if (entry.promise) return entry.promise;
      entry.promise = (async () => {
        if (delay) await wait(delay);
        try {
          const catalog = await api("/api/app-catalog?" + new URLSearchParams({project}));
          if (!Array.isArray(catalog.data) || !Array.isArray(catalog.actions)) throw new Error(S.unavailable);
          Object.assign(entry, {state: "ready", catalog, error: null});
        } catch (error) { Object.assign(entry, {state: "failed", catalog: null, error}); }
      })().then(() => {
        entry.at = now(); entry.promise = null;
        for (const listener of [...listeners]) listener();
      });
      return entry.promise;
    }
    return {
      ensure(projects, force = false) {
        let started = 0;
        return Promise.all(projects.map(project => {
          const entry = entries.get(project);
          if (entry && !force && !entry.promise && now() - entry.at < ttl) return Promise.resolve();
          return refresh(project, entry?.promise ? 0 : stagger * started++);
        }));
      },
      view: projects => projects.map(project => ({project, ...(entries.get(project) || {state: "loading"})})),
      subscribe: listener => { listeners.add(listener); return () => listeners.delete(listener); },
    };
  }
  let caches = new WeakMap();
  function sourcesFor(api) { if (!caches.has(api)) caches.set(api, createSources(api)); return caches.get(api); }
  /** Forget every cached catalogue: they were read under the session that has just ended. */
  const drop = () => { caches = new WeakMap(); };
  const wantsCatalogs = type => type.sources.some(source => ["app", "action"].includes(source));
  const prefetch = (api, projects, force = false) => sourcesFor(api).ensure(projects.map(item => item.project), force);
  function bindings(type, context, states) {
    const result = [], projects = context.projects.map(item => item.project);
    // Each catalogue failure remains visible without discarding successful reads.
    const failures = [], catalogs = []; let pending = false;
    for (const {project, state, catalog, error} of states) {
      if (state === "ready") catalogs.push({project, catalog});
      else if (state === "loading") pending = true;
      else {
        const forbidden = error.code === "forbidden" || error.status === 403 || /forbidden|not allowed|does not allow|grant/i.test(error.message);
        failures.push({label: `${project}: ${forbidden ? S.notAllowed : /timeout|timed out/i.test(error.message) ? S.timeout : S.unavailable}`, detail: forbidden && /Add.*plugins.*allow/i.test(error.message) && !/(?:^|\s)\//.test(error.message) ? error.message : "", group: S.unavailableProjects, needs: true});
      }
    }
    const names = projects;
    if (type.sources.includes("box")) for (const reading of BM.readingsFor(type.name)) result.push({group: S.boxReadings, label: reading.label, source: reading.source, params: reading.params, defaults: reading.defaults});
    if (type.sources.includes("box")) for (const box of Object.keys(BM.readRoutes)) {
      if (BM.READING_SOURCES.has(box)) continue;
      const accepted = {"health-strip": ["health.get"], "status-grid": ["status.get"], "app-panels": ["status.get"], timeline: ["jobs.list", "project.get"], stat: ["health.get", "project.get"], chart: [], sparkline: [], feed: ["status.get"]}[type.name];
      if (accepted && !accepted.includes(box)) continue;
      const scoped = ["project.get", "backups.list", "app.catalog"].includes(box);
      const scopes = scoped ? names : box === "jobs.list" || type.name === "app-panels" ? [null, ...names] : [null];
      for (const project of scopes) result.push({group: S.boxReads, label: [S.readNames[box], project].filter(Boolean).join(" · "), source: {box, ...(project ? {project} : {})}});
    }
    for (const {project, catalog} of catalogs) for (const app of [project]) {
      if (type.sources.includes("app")) for (const item of catalog.data) result.push({group: S.appData, label: `${app} · ${item.name}`, source: {app, data: item.name}});
      if (type.sources.includes("action")) {
        const grant = context.catalog.actions.find(item => item.name === "app.action");
        for (const item of catalog.actions) result.push({group: S.actions, label: `${app} · ${S.actionLabel(item.name)}`, action: {app, name: item.name}, schema: item.params_schema, needs: BM.actionAllowed(grant, project) ? null : "operate"});
      }
    }
    if (type.sources.includes("action")) for (const item of context.catalog.actions.filter(item => BM.actionNames.includes(item.name) && item.name !== "app.action")) {
      for (const project of names) {
        result.push({group: S.actions, label: `${S.actionLabel(item.name)} · ${project}`, action: item.name, params: {project}, schema: item.params, needs: BM.actionAllowed(item, project) ? null : "manage"});
      }
    }
    if (pending) result.push({group: S.appData, label: S.loadingApp, needs: true, pending: true});
    return result.concat(failures);
  }
  async function panel(parent, type, existing, context, api, submit, cancel, failure) {
    const form = node("form", undefined, "bm-editor-form");
    form.addEventListener("submit", event => event.preventDefault());
    form.append(node("h3", S.formTitle(S.typeNames[type.name] || type.name, existing), "bm-h3"));
    const readTitle = field(form, "title", {type: "string", maxLength: 256}, existing?.title || "", true);
    const sources = sourcesFor(api), wanted = wantsCatalogs(type) ? context.projects.map(item => item.project) : [];
    const settled = sources.ensure(wanted);
    const label = node("label", S.binding, "bm-field"), select = node("select", undefined, "bm-select"), notes = node("div", undefined, "bm-editor-notes");
    select.name = "binding"; select.required = true; label.append(select); form.append(label, notes);
    form.setAttribute("aria-busy", "true"); parent.replaceChildren(form); form.querySelector("input")?.focus();
    let choices = [], index = -1;
    const matches = choice => !choice.needs && JSON.stringify(choice.source || choice.action) === JSON.stringify(existing.source || existing.action)
      && (!choice.params || Object.entries(choice.params).every(([key, value]) => existing.params?.[key] === value));
    // Rebuilt in place whenever catalogue state changes; the box-read group never waits on the network.
    function renderChoices() {
      const kept = select.value === "" ? null : choices[Number(select.value)], before = select.value;
      choices = bindings(type, context, sources.view(wanted));
      const placeholder = node("option", S.chooseSource); placeholder.value = ""; select.replaceChildren(placeholder);
      const groups = new Map();
      choices.forEach((choice, i) => {
        if (choice.group === S.unavailableProjects) return;
        if (!groups.has(choice.group)) { const group = node("optgroup"); group.label = choice.group; groups.set(choice.group, group); select.append(group); }
        const option = node("option", choice.needs && choice.needs !== true ? `${choice.label} (needs ${choice.needs})` : choice.label);
        option.value = String(i); option.disabled = !!choice.needs; groups.get(choice.group).append(option);
      });
      index = existing ? choices.findIndex(matches) : -1;
      const keptIndex = kept ? choices.findIndex(choice => !choice.needs && JSON.stringify([choice.source || choice.action, choice.params]) === JSON.stringify([kept.source || kept.action, kept.params])) : -1;
      select.value = keptIndex >= 0 ? String(keptIndex) : kept ? "" : index < 0 ? "" : String(index);
      const waiting = choices.some(choice => choice.pending), refused = choices.filter(choice => choice.group === S.unavailableProjects), next = [];
      if (existing && index < 0 && !waiting) {
        const project = existing.source?.app || existing.source?.project || existing.action?.app || existing.params?.project;
        const outside = project !== undefined && project !== null && !context.projects.some(item => item.project === project);
        next.push(node("p", outside ? BM.panelStrings.projectNotAllowed(project) : S.unavailableBinding, "bm-error"));
      }
      if (!waiting && !choices.some(choice => !choice.needs)) next.push(node("p", S.noSources, "bm-small"));
      if (refused.length) {
        const disclosure = node("details", undefined, "bm-editor-source-details");
        disclosure.append(node("summary", S.projectsUnavailable(refused.length)));
        for (const choice of refused) disclosure.append(node("p", [choice.label, choice.detail].filter(Boolean).join(". "), "bm-small"));
        next.push(disclosure);
      }
      notes.replaceChildren(...next);
      return select.value !== before;
    }
    const params = node("fieldset"), options = node("fieldset"); form.append(params, options);
    const preview = node("p", undefined, "bm-small"), localError = node("p", undefined, "bm-error"); form.append(preview, localError);
    let readParams = () => ({}), data, ready = false, generation = 0;
    const chosen = () => select.value === "" ? null : choices[Number(select.value)];
    const selectedData = values => BM.select(data, values.show);
    function validate(values) {
      const choice = chosen();
      if (!choice || choice.needs) throw new Error(S.chooseSource);
      if (!ready) throw new Error(S.sourceLoading);
      const value = selectedData(values);
      if (type.name === "stat" && (value === undefined || value !== null && typeof value === "object")) throw new Error(S.scalarRequired);
      if (["chart", "sparkline"].includes(type.name)) {
        if (!Array.isArray(value) || value.some(point => typeof point !== typeof value[0] || (typeof point === "number" ? !Number.isFinite(point) : !point || typeof point !== "object" || Array.isArray(point) || !Number.isFinite(point.v) || !(typeof point.t === "number" ? Number.isFinite(point.t) : typeof point.t === "string" && Number.isFinite(Date.parse(point.t)))))) throw new Error(S.seriesRequired);
      }
      if (type.name === "timeline" && !Array.isArray(value?.jobs) && !Array.isArray(value?.deploy?.history)) throw new Error(S.timelineRequired);
    }
    const update = async () => {
      const current = ++generation; ready = false; data = undefined; add.disabled = true; localError.textContent = "";
      params.replaceChildren(node("legend", S.params)); const choice = chosen();
      if (!choice || choice.needs) { params.hidden = true; preview.textContent = S.chooseSource; return; }
      const schema = typeof choice.schema === "string" ? JSON.parse(choice.schema) : choice.schema || {type: "object", properties: {}};
      const properties = {...schema.properties}; if (choice.params?.project) delete properties.project;
      readParams = fields(params, {...schema, properties}, {...(Number(select.value) === index ? existing?.params || {} : {}), ...choice.params}); params.hidden = !choice.action;
      if (choice.action) { ready = true; add.disabled = false; preview.textContent = ""; return; }
      if (choice.defaults && Number(select.value) !== index) applyDefaults(choice.defaults);
      preview.textContent = S.sourceLoading;
      try {
        const source = {...choice.source};
        const snap = {"status.get": "status", "health.get": "health", "jobs.list": "jobs"}[source.box];
        const query = {...(BM.READING_SOURCES.has(source.box) ? choice.params : {}), ...(source.project ? {project: source.project} : {})};
        const result = source.app ? await api("/api/app-data?" + new URLSearchParams({project: source.app, name: source.data})) :
          context.snapshot?.[snap] || await api(BM.readRoutes[source.box] + (Object.keys(query).length ? "?" + new URLSearchParams(query) : ""));
        if (current !== generation) return;
        data = source.app ? JSON.parse(result.json) : result; ready = true; checkValue();
        preview.textContent = `${S.preview} ${Array.isArray(data) ? S.array(data.length) : data && typeof data === "object" ? S.keysPreview(Object.keys(data).slice(0, 12)) : S.scalar}.`;
      } catch { if (current === generation) { preview.textContent = S.sourceFailed; failure(S.sourceFailed); } }
    };
    options.append(node("legend", S.options)); const readOptions = fields(options, type.optionsSchema, existing || {});
    // A ready-made reading fills in the value field and format that suit it; the owner can still change them.
    const applyDefaults = defaults => { for (const [name, value] of Object.entries(defaults)) { const input = options.querySelector(`[name="${name}"]`); if (input) input.value = value; } };
    const live = field(options, "live", {type: "string"}, existing?.live);
    const buttons = node("div", undefined, "bm-btnrow"), add = node("button", existing ? S.apply : S.add, "bm-btn"), close = node("button", S.cancel, "bm-btn");
    add.type = "submit"; close.type = "button"; close.addEventListener("click", cancel); buttons.append(add, close); form.append(buttons);
    function checkValue() { try { validate(readOptions()); localError.textContent = ""; add.disabled = false; } catch (error) { localError.textContent = error.message; add.disabled = true; } }
    options.addEventListener("input", checkValue); options.addEventListener("change", checkValue);
    select.addEventListener("change", async () => { try { await update(); } catch { localError.textContent = S.sourceFailed; failure(S.sourceFailed); } });
    renderChoices();
    const off = sources.subscribe(() => {
      if (context.current && !context.current()) return off();
      if (renderChoices()) update().catch(() => { localError.textContent = S.sourceFailed; failure(S.sourceFailed); });
    });
    await update();
    form.addEventListener("submit", event => {
      event.preventDefault();
      try {
        const choice = chosen(), values = readOptions(); validate(values);
        const result = {...values, type: type.name, title: title(readTitle())};
        delete result.source; delete result.action; delete result.params;
        if (choice.source) { result.source = choice.source; if (choice.params) result.params = choice.params; } else { result.action = choice.action; result.params = readParams(); }
        const name = live(); if (name) result.live = name; else delete result.live;
        submit(result);
      } catch (error) { localError.textContent = error.message; failure(error.message); }
    });
    await settled; off();
    if (context.current && !context.current()) return;
    form.setAttribute("aria-busy", "false");
    parent.replaceChildren(form); form.querySelector("input")?.focus();
  }
  return {identifier, title, field, panel, prefetch, createSources, drop};
})();
