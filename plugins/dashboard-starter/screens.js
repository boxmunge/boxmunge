/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
(() => {
  const $ = id => document.getElementById(id), S = BM.screenStrings;
  const host = $("sessions-view"), entry = $("sessions-open");
  let layouts = [], projects = [], sessions = [], walls = [], support = "unset", loaded = false, ownersLoaded = false, busy = false;
  let listRequest = null;
  let operation = null, selected = null, pairingTimer = null, lifecycle = 0;
  function node(tag, text, className, id) {
    const element = document.createElement(tag);
    if (text !== undefined) element.textContent = text;
    if (className) element.className = className;
    if (id) element.id = id;
    element.dataset.protected = "";
    return element;
  }
  function button(text, id, handler, managed = true) {
    const element = node("button", text, "bm-btn", id); element.type = "button";
    element.addEventListener("click", handler);
    if (managed) { element.dataset.screenControl = ""; element.disabled = busy; }
    return element;
  }
  function field(text, tag, id) {
    const label = node("label", text, "bm-field"), input = node(tag, undefined, tag === "select" ? "bm-select" : "bm-input", id);
    input.setAttribute("aria-label", text); input.disabled = busy;
    label.append(input); input.dataset.screenControl = ""; return {label, input};
  }
  function setBusy(value) { busy = value; for (const control of host.querySelectorAll("[data-screen-control]")) control.disabled = value; }
  const heading = node("h2", S.sessions, "bm-h3", "sessions-title"); heading.tabIndex = -1;
  const close = button("Close sessions", "sessions-close", () => {
    clearPairing(); host.hidden = true; entry.setAttribute("aria-expanded", "false"); entry.focus();
  });
  const head = node("div", undefined, "bm-panel__head"); head.append(heading, close);
  const content = node("div", undefined, "bm-panel__body bm-screens");
  const readNote = node("p", S.locked, "bm-small", "sessions-read-note");
  const read = button(S.read, "sessions-read", () => run("security.summary", {view: "sessions"}, S.read, read, async (approvalId, current) => {
    const result = await BM.api("/api/security/sessions?" + new URLSearchParams({approval_id: approvalId}));
    if (!current()) return;
    if (!Array.isArray(result.sessions)) throw new Error("The sessions response is invalid. View sessions with a fresh passkey approval.");
    sessions = result.sessions; ownersLoaded = true; renderList(); readNote.textContent = S.locked;
  }, S.loaded));
  const status = node("p", "", "bm-small", "screens-status"); status.setAttribute("role", "status"); status.setAttribute("aria-live", "polite");
  const error = node("p", "", "bm-banner", "screens-error"); error.dataset.tone = "error"; error.setAttribute("role", "alert"); error.hidden = true;
  const owners = node("section", undefined, "bm-screens-owners", "sessions-owners"); owners.hidden = true;
  const title = node("h3", S.title, "bm-h4", "screens-title");
  title.tabIndex = -1;
  const actions = node("div", undefined, "bm-btnrow");
  const create = button(S.new, "screens-new", () => showForm("create"));
  const endAll = button(S.endAll, "screens-end-all", () => end("all", S.endAll)); endAll.hidden = true;
  const refresh = button("Refresh status screens", "screens-refresh", () => loadScreens());
  actions.append(create, endAll, refresh);
  const list = node("div", undefined, "bm-screens-list", "screens-list"); list.setAttribute("aria-labelledby", "screens-title");
  const form = node("form", undefined, "bm-screens-form", "screen-form"); form.hidden = true;
  const pairing = node("section", undefined, "bm-screens-pairing", "screen-pairing"); pairing.hidden = true;
  const pairingTitle = node("h4", S.pairTitle, "bm-h4", "screen-pair-title"); pairingTitle.tabIndex = -1;
  pairing.setAttribute("aria-labelledby", pairingTitle.id);
  const link = field("Pairing link", "input", "screen-pair-link"), code = field("Pairing code", "input", "screen-pair-code");
  for (const item of [link, code]) { item.input.type = "text"; item.input.readOnly = true; item.input.autocomplete = "off"; item.input.spellcheck = false; }
  const copyLink = button("Copy pairing link", "screen-copy-link", () => copy(link.input, S.copiedLink), false);
  const copyCode = button("Copy pairing code", "screen-copy-code", () => copy(code.input, S.copiedCode), false);
  const done = button("Done — hide pairing details", "screen-pair-done", () => { clearPairing(); create.focus(); }, false);
  pairing.append(pairingTitle, node("p", S.pairNote), node("p", S.ownerNote), link.label, copyLink, code.label, copyCode, done);
  content.append(readNote, read, status, error, owners, title, actions, node("p", S.endNote, "bm-small"), list, form, pairing);
  host.replaceChildren(head, content); host.hidden = true;
  host.setAttribute("aria-labelledby", heading.id);
  entry.setAttribute("aria-controls", host.id); entry.setAttribute("aria-expanded", "false");
  function open(load = true) { if (load) loadScreens(); host.hidden = false; entry.setAttribute("aria-expanded", "true"); heading.focus(); host.scrollIntoView?.({block: "start"}); }
  entry.addEventListener("click", () => open());
  function fail(text) { error.textContent = text; error.hidden = false; }
  function clearPairing() {
    clearTimeout(pairingTimer); pairingTimer = null;
    link.input.value = ""; code.input.value = ""; pairing.hidden = true;
  }
  async function copy(input, success) {
    if (!input.value || pairing.hidden) return;
    try { await navigator.clipboard.writeText(input.value); status.textContent = success; }
    catch { fail(S.copyFailed); input.focus(); input.select(); }
  }
  function showPairing(result) {
    let url;
    try {
      url = new URL(result.url);
      if (url.origin !== location.origin || url.pathname !== "/__boxmunge/wall" || url.hash || url.username || url.password ||
          !/^\?code=[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$/.test(url.search)) throw new Error(S.pairInvalid);
    } catch { throw new Error(S.pairInvalid); }
    link.input.value = url.href; code.input.value = url.searchParams.get("code"); pairing.hidden = false;
    pairingTimer = setTimeout(clearPairing, 600000);
    pairingTitle.focus();
  }
  async function run(action, params, description, source, inline, success) {
    if (busy) { fail(S.busy); return; }
    open(false); clearPairing(); error.hidden = true; setBusy(true);
    const turn = lifecycle;
    const current = () => turn === lifecycle;
    const accepted = await window.bmStartAction({action, params, risk: "high", description, button: source, success,
      inline: approvalId => {
        if (!current()) throw new Error("This session changed. Sign in and request a fresh approval.");
        return inline(approvalId, current);
      }, onState: (text, state) => {
        if (!current()) return;
        status.textContent = text;
        if (["failed", "denied"].includes(state)) fail(text);
        if (["done", "failed", "denied"].includes(state)) setBusy(false);
        if (state === "done") (source === read ? title : pairing.hidden ? create : pairingTitle).focus();
      }});
    if (accepted === false) { setBusy(false); if (error.hidden) fail(S.busy); }
  }
  function date(value) {
    if (value === undefined || value === null) return S.unknownDate;
    const parsed = new Date(typeof value === "number" ? value * 1000 : value);
    return Number.isNaN(parsed.getTime()) ? S.unknownDate : parsed.toLocaleString();
  }
  function metadata(record, screen) {
    const details = node("dl", undefined, "bm-screens-meta");
    for (const [label, value] of [
      ...(screen ? [["Layout", record.layout], ["Project", record.project || "Box"]] : []),
      ["Host", record.host || location.host], ["Created", date(record.created)], ["Expires", date(record.expires)], ["Last seen", date(record.last_seen ?? record.seen ?? record.last_used)]]) {
      details.append(node("dt", label), node("dd", value ?? S.unknownDate));
    }
    return details;
  }
  function renderList() {
    const screens = walls;
    list.replaceChildren(); owners.replaceChildren(); owners.hidden = !ownersLoaded;
    endAll.hidden = !loaded || screens.length === 0;
    owners.append(node("h3", S.ownerTitle, "bm-h4"));
    const ownerRows = sessions.filter(record => record.kind !== "wall");
    if (!ownerRows.length) owners.append(node("p", S.noOwners));
    for (const record of ownerRows) owners.append(metadata(record, false));
    if (support === "denied") list.append(node("p", "Root switched status screens off"));
    if (!loaded) { list.append(node("p", "Open or refresh this view to list status screens.")); return; }
    if (!screens.length) list.append(node("p", S.empty));
    for (const record of screens) {
      const row = node("article", undefined, "bm-screens-row");
      row.append(node("h4", record.label, "bm-h4"), metadata(record, true));
      const buttons = node("div", undefined, "bm-btnrow");
      const extend = button(S.extend, "screen-extend-" + record.id, () => showForm("extend", record));
      const remove = button(S.end, "screen-end-" + record.id, () => end(record.id, `${S.end}: ${record.label}`, remove));
      extend.setAttribute("aria-label", `${S.extend}: ${record.label}`); remove.setAttribute("aria-label", `${S.end}: ${record.label}`);
      extend.dataset.risk = remove.dataset.risk = "passkey";
      buttons.append(extend, remove); row.append(buttons); list.append(row);
    }
  }
  async function loadScreens(afterChange = false) {
    if (listRequest) {
      const turn = lifecycle; await listRequest;
      if (!afterChange || turn !== lifecycle) return;
    }
    const turn = lifecycle; error.hidden = true;
    const request = (async () => {
      try {
        const response = await fetch("/api/status-screens", {method: "POST", headers: {"Content-Type": "application/json"}, body: "{}", cache: "no-store"});
        const result = await BM.body(response);
        if (turn !== lifecycle) return;
        if (!response.ok || !result.ok) throw new Error(result.error?.message || "Cannot list status screens. Refresh to try again.");
        const value = result.data;
        if (!Array.isArray(value?.walls) || !["on", "denied", "unset"].includes(value.support)) throw new Error("The status screen list is invalid. Refresh to try again.");
        walls = value.walls; support = value.support; loaded = true; renderList();
      } catch (value) { if (turn === lifecycle) fail(value.message); }
    })();
    listRequest = request;
    try { await request; } finally { if (listRequest === request) listRequest = null; }
  }
  function confirmation(mode, values) {
    const record = mode === "extend" ? selected : values;
    return `${mode === "create" ? S.new : S.extend}\nLabel: ${record.label}\nLayout: ${record.layout}\nLifetime: ${values.days} days\nProject: ${record.project || "Box"}`;
  }
  function daysField() {
    const item = field(S.lifetime, "select", "screen-days");
    for (const days of [7, 30, 90]) { const option = node("option", `${days} days`); option.value = String(days); item.input.append(option); }
    item.input.value = "30"; return item;
  }
  function projectVisibility() {
    const record = layouts.find(record => record.id === $("screen-layout").value);
    $("screen-project-field").hidden = record?.document?.scope !== "project";
  }
  function showForm(mode, record = null) {
    if (busy) return;
    open(false); clearPairing(); error.hidden = true; operation = mode; selected = record;
    form.replaceChildren(); form.hidden = false;
    const title = node("h4", mode === "create" ? S.new : `${S.extend}: ${record.label}`, "bm-h4", "screen-form-title"); title.tabIndex = -1;
    form.setAttribute("aria-labelledby", title.id); form.append(title);
    if (mode === "create") {
      const label = field(S.label, "input", "screen-label"); label.input.type = "text"; label.input.required = true; label.input.maxLength = 40;
      const layout = field(S.layout, "select", "screen-layout");
      for (const record of layouts) {
        const option = node("option", record.document ? `${record.document.title} (${record.id})` : `${record.id} (unreadable)`);
        option.value = record.id; option.disabled = !!record.error || !record.document; layout.input.append(option);
      }
      layout.input.value = layouts.find(record => record.document && !record.error)?.id || "";
      layout.input.addEventListener("change", projectVisibility);
      const project = field(S.project, "select", "screen-project"); project.label.id = "screen-project-field";
      for (const record of projects) { const option = node("option", record.project); option.value = record.project; project.input.append(option); }
      project.input.value = projects[0]?.project || "";
      form.append(label.label, layout.label, project.label);
      projectVisibility();
      if (!layout.input.value) form.append(node("p", S.noLayouts));
    } else form.append(node("p", S.cap));
    const days = daysField();
    const submit = button("Continue to passkey", "screen-submit", () => {}); submit.type = "submit"; submit.dataset.risk = "passkey";
    const cancel = button("Cancel", "screen-form-cancel", () => { form.hidden = true; operation = null; selected = null; create.focus(); });
    const foot = node("div", undefined, "bm-btnrow"); foot.append(submit, cancel);
    form.append(days.label, node("p", S.idle, "bm-small"), node("p", S.gate, "bm-small"), foot);
    if (mode === "create") $("screen-label").focus(); else days.input.focus();
  }
  function params() {
    const days = Number($("screen-days").value);
    if (![7, 30, 90].includes(days)) throw new Error(S.daysError);
    if (operation === "extend") return {id: selected.id, days};
    const label = $("screen-label").value.trim();
    if (!label || Array.from(label).length > 40 || /[\p{C}\p{Z}]/u.test(label.replaceAll(" ", ""))) throw new Error(S.labelError);
    const layout = layouts.find(record => record.id === $("screen-layout").value && record.document && !record.error);
    if (!layout) throw new Error(S.layoutError);
    const result = {label, layout: layout.id, days};
    if (layout.document.scope === "project") {
      const project = $("screen-project").value;
      if (!projects.some(record => record.project === project)) throw new Error(S.projectError);
      result.project = project;
    }
    return result;
  }
  form.addEventListener("submit", async event => {
    event.preventDefault(); if (busy || !operation) return;
    try {
      const values = params(), mode = operation;
      await run("walls." + mode, values, confirmation(mode, values), $("screen-submit"), async (approvalId, current) => {
        const result = await window.bmExecuteStatusScreen("walls." + mode, values, approvalId);
        if (!current()) {
          if (mode === "create" && !host.hidden) {
            showPairing(result);
            fail(`This session changed after creating status screen "${values.label}". Copy its pairing link now, or sign in and end that screen by name.`);
          }
          return;
        }
        form.hidden = true; operation = null; selected = null; readNote.textContent = S.stale;
        if (mode === "create") showPairing(result); else create.focus();
        await loadScreens(true);
      }, mode === "create" ? S.created : S.extended);
    } catch (value) { fail(value.message); }
  });
  function end(id, description, source = endAll) {
    return run("walls.end", {id}, description, source, async (approvalId, current) => {
      await window.bmExecuteStatusScreen("walls.end", {id}, approvalId);
      if (!current()) return;
      walls = walls.filter(record => id !== "all" && record.id !== id);
      renderList(); form.hidden = true; operation = null; selected = null; create.focus(); await loadScreens(true);
    }, id === "all" ? S.endedAll : S.ended);
  }
  BM.screens = {context(value) { layouts = value.layouts; projects = value.projects; }, open};
  function forget() { ++lifecycle; listRequest = null; clearPairing(); setBusy(false); }
  window.addEventListener("pagehide", () => { forget(); host.hidden = true; });
  window.addEventListener("boxmunge-session-expired", () => {
    forget(); sessions = []; walls = []; loaded = ownersLoaded = false; renderList(); form.hidden = true; operation = null; selected = null;
    status.textContent = ""; readNote.textContent = S.locked; fail(S.sessionExpired);
  });
  renderList();
})();
