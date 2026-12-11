/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
BM.editorForm = (() => {
  const S = BM.editorStrings, node = BM.node;
  const identifier = /^[a-z][a-z0-9_-]{0,62}$/;
  function title(value) {
    if (typeof value !== "string" || !value.trim() || value.length > 256 || /[<>]|:\/\/|(?:javascript|data):|url\s*\(|@import/i.test(value)) throw new Error(S.invalidTitle);
    return value;
  }
  function field(parent, name, schema = {}, value, required = false) {
    const label = node("label", S[name] || schema.title || name, "bm-field"), input = node(schema.enum ? "select" : "input", undefined, "bm-input");
    label.append(input); parent.append(label); input.name = name; input.required = required;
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
  async function bindings(type, context, api) {
    const result = [], projects = context.projects.map(item => item.project);
    const catalogs = await Promise.all((type.sources.some(source => ["app", "action"].includes(source)) ? projects : []).map(async project => ({project, catalog: await api("/api/app-catalog?" + new URLSearchParams({project}))})));
    const names = [...projects, ...(context.project && projects.includes(context.project) ? [S.scope] : [])];
    if (type.sources.includes("box")) for (const box of Object.keys(BM.readRoutes)) {
      const scoped = ["project.get", "security.project", "backups.list", "app.catalog"].includes(box);
      for (const project of scoped ? names : [null, ...names]) result.push({label: [S.box, box, project].filter(Boolean).join(" · "), source: {box, ...(project ? {project} : {})}});
    }
    for (const {project, catalog} of catalogs) for (const app of [project, ...(project === context.project ? [S.scope] : [])]) {
      if (type.sources.includes("app")) for (const item of catalog.data) result.push({label: `${S.app} · ${app} · ${item.name}`, source: {app, data: item.name}});
      if (type.sources.includes("action")) {
        const grant = context.catalog.actions.find(item => item.name === "app.action"), tier = grant?.project_tiers?.[project] ?? grant?.all_tier ?? (!grant?.project_tiers ? grant?.effective_tier : undefined);
        if (["operate", "govern"].includes(tier)) for (const item of catalog.actions) result.push({label: `${S.action} · ${app} · ${item.name}`, action: {app, name: item.name}, schema: item.params_schema});
      }
    }
    if (type.sources.includes("action")) for (const item of context.catalog.actions.filter(item => BM.actionNames.includes(item.name) && item.name !== "app.action")) {
      for (const project of names) {
        const actual = project === S.scope ? context.project : project, tier = item.project_tiers?.[actual] ?? item.all_tier ?? (!item.project_tiers ? item.effective_tier : undefined);
        if (["operate", "govern"].includes(tier)) result.push({label: `${S.action} · ${item.name} · ${project}`, action: item.name, params: {project}, schema: item.params});
      }
    }
    return result;
  }
  async function panel(parent, type, existing, context, api, submit, cancel, failure) {
    const choices = await bindings(type, context, api);
    if (!choices.length) throw new Error(S.noSources);
    const form = node("form", undefined, "bm-editor-form"), readTitle = field(form, "title", {type: "string", maxLength: 256}, existing?.title || type.name, true);
    const label = node("label", S.binding, "bm-field"), select = node("select", undefined, "bm-select"); select.name = "binding"; label.append(select); form.append(label);
    choices.forEach((choice, index) => { const option = node("option", choice.label); option.value = String(index); select.append(option); });
    let index = existing ? choices.findIndex(choice => JSON.stringify(choice.source || choice.action) === JSON.stringify(existing.source || existing.action) && (!choice.params || choice.params.project === existing.params?.project)) : 0;
    if (index < 0) { choices.unshift({label: JSON.stringify(existing.source || existing.action), source: existing.source, action: existing.action, params: existing.params}); select.replaceChildren(); choices.forEach((choice, i) => { const opt = node("option", choice.label); opt.value = String(i); select.append(opt); }); index = 0; }
    select.value = String(index);
    const params = node("fieldset"), options = node("fieldset"); form.append(params, options);
    let readParams = () => ({});
    const update = () => {
      params.replaceChildren(node("legend", S.params)); const choice = choices[Number(select.value)];
      const schema = typeof choice.schema === "string" ? JSON.parse(choice.schema) : choice.schema || {type: "object", properties: {}};
      const properties = {...schema.properties}; if (choice.params?.project) delete properties.project;
      readParams = fields(params, {...schema, properties}, {...(Number(select.value) === index ? existing?.params || {} : {}), ...choice.params}); params.hidden = !choice.action;
    };
    select.addEventListener("change", () => { try { update(); } catch (error) { readParams = () => { throw error; }; failure(error.message); } }); update();
    options.append(node("legend", S.options)); const readOptions = fields(options, type.optionsSchema, existing || {});
    const live = field(options, "live", {type: "string"}, existing?.live);
    const buttons = node("div", undefined, "bm-btnrow"), add = node("button", existing ? S.apply : S.add, "bm-btn"), close = node("button", S.cancel, "bm-btn");
    add.type = "submit"; close.type = "button"; close.addEventListener("click", cancel); buttons.append(add, close); form.append(buttons);
    form.addEventListener("submit", event => {
      event.preventDefault();
      try {
        const choice = choices[Number(select.value)], values = readOptions(), result = {...values, type: type.name, title: title(readTitle())};
        delete result.source; delete result.action; delete result.params;
        if (choice.source) result.source = choice.source; else { result.action = choice.action; result.params = readParams(); }
        const name = live(); if (name) result.live = name; else delete result.live;
        submit(result);
      } catch (error) { failure(error.message); }
    });
    parent.replaceChildren(form); form.querySelector("input")?.focus();
  }
  return {identifier, title, field, panel};
})();
