/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
BM.createEditor = ({host, grid, container, context, render, reload, api = BM.api}) => {
  const S = BM.editorStrings, node = BM.node, geometry = BM.editorGrid, clone = value => JSON.parse(JSON.stringify(value));
  let record = null, draft = null, baseline = "", editing = false, narrow = container.getBoundingClientRect().width < 720, busy = false, selected = null, formGeneration = 0;
  let revision = null, reasons = [], focused = null;
  const bar = node("div", undefined, "bm-editbar"), tray = node("div", undefined, "bm-tray"), drawer = node("section", undefined, "bm-drawer bm-editor-drawer");
  const status = node("p", undefined, "bm-small"), errors = node("div", undefined, "bm-error"), conflictActions = node("div", undefined, "bm-btnrow");
  const widthLabel = node("span", S.narrow, "bm-small"), badge = node("span", undefined, "bm-small");
  status.setAttribute("role", "status"); status.setAttribute("aria-live", "polite"); status.setAttribute("aria-atomic", "true");
  errors.setAttribute("role", "alert"); tray.setAttribute("aria-label", S.tray); drawer.hidden = true;
  const dialog = node("dialog", undefined, "bm-dialog"), dialogTitle = node("h2", undefined, "bm-h3"), dialogBody = node("div");
  dialogTitle.id = "editor-dialog-title"; dialog.setAttribute("aria-labelledby", dialogTitle.id); dialog.append(dialogTitle, dialogBody);
  host.append(bar, widthLabel, tray, drawer, badge, status, errors, conflictActions, dialog);
  const buttons = {};
  function button(parent, text, callback, className = "bm-btn") {
    const result = node("button", text, className); result.type = "button"; result.addEventListener("click", async event => { try { await callback(event); } catch (error) { failure(error.message); } }); parent.append(result); return result;
  }
  function announce(message) { status.textContent = message; }
  function failure(message) { errors.textContent = message; errors.hidden = false; announce(message); }
  function clearErrors() {
    errors.replaceChildren(); errors.hidden = true; reasons = [];
    for (const element of grid.children) { element.querySelector(".bm-editor-reasons")?.remove(); element.removeAttribute("aria-invalid"); }
  }
  const dirty = () => !!draft && JSON.stringify(draft) !== baseline;
  function sync() {
    host.dataset.editing = String(editing); grid.dataset.editing = String(editing);
    container.classList.toggle("bm-editing", editing);
    buttons.edit.setAttribute("aria-pressed", String(editing)); buttons.edit.disabled = narrow || busy || !draft;
    buttons.save.disabled = busy || narrow || !dirty(); buttons.revert.disabled = busy || !record;
    buttons.revert.textContent = record?.status === "local-only" ? S.delete : S.revert;
    buttons.duplicate.disabled = busy || !record || dirty(); buttons.duplicate.title = dirty() ? S.saveFirst : ""; buttons.download.disabled = !record;
    widthLabel.hidden = !narrow; tray.hidden = !editing; drawer.hidden = !editing || !drawer.childNodes.length;
    badge.textContent = dirty() ? S.changed : "";
    for (const control of tray.querySelectorAll("button")) control.disabled = busy;
  }
  function redraw() { sync(); return render(); }
  function closeDialog() { dialog.close(); buttons.edit.focus(); }
  function ask(title, acceptLabel, accept, body) {
    if (dialog.open) return;
    dialogTitle.textContent = title; dialogBody.replaceChildren();
    if (body) dialogBody.append(node("p", body));
    button(dialogBody, S.cancel, closeDialog);
    button(dialogBody, acceptLabel, async () => { closeDialog(); await accept(); });
    dialog.showModal(); dialogBody.querySelector("button").focus();
  }
  function stop() { editing = false; editor.dragging = false; ++formGeneration; drawer.replaceChildren(); redraw(); }
  function reset() { draft = record?.document ? clone(record.document) : null; baseline = JSON.stringify(draft); reasons = []; conflictActions.replaceChildren(); }
  async function leave(next) {
    if (busy) return false;
    if (dirty()) { ask(S.unsaved, S.discard, () => { reset(); stop(); next(); }); return false; }
    stop(); await next(); return true;
  }
  buttons.edit = button(bar, S.edit, () => {
    if (narrow || busy || !draft) return;
    if (editing) return leave(() => {});
    editing = true; clearErrors();
    tray.replaceChildren(); for (const type of BM.types.values()) button(tray, type.name, () => openForm(type), "bm-tray__item");
    redraw();
  });
  buttons.save = button(bar, S.save, save);
  buttons.download = button(bar, S.download, () => download(false));
  buttons.revert = button(bar, S.revert, () => {
    if (busy || !record) return;
    const local = record.status === "local-only";
    ask(local ? S.deleteTitle : dirty() ? S.revertUnsaved : S.revertTitle, local ? S.delete : S.revert, async () => {
      try { await request("DELETE", "", {base_revision: revision}); reset(); stop(); await reload(record.id); announce(local ? S.deleted : S.reverted); }
      catch (error) { handleError(error); }
    }, local ? S.deleteBody : undefined);
  });
  buttons.duplicate = button(bar, S.duplicate, () => {
    if (busy || !record || dirty()) return;
    dialogTitle.textContent = S.duplicateTitle; dialogBody.replaceChildren();
    const form = node("form"), readId = BM.editorForm.field(form, "new_id", {type: "string", maxLength: 63}, "", true);
    const readTitle = BM.editorForm.field(form, "title", {type: "string", maxLength: 256}, record.document?.title || record.id, true);
    button(form, S.cancel, closeDialog); const submit = button(form, S.duplicate, () => {}); submit.type = "submit";
    const localError = node("p", undefined, "bm-error"); localError.setAttribute("role", "alert"); form.append(localError);
    form.addEventListener("submit", async event => {
      event.preventDefault(); if (busy) return;
      try {
        const new_id = readId(); if (!BM.editorForm.identifier.test(new_id)) throw new Error(S.invalidId);
        const title = BM.editorForm.title(readTitle()), result = await request("POST", "/duplicate", {new_id, title});
        closeDialog(); reset(); stop(); await reload(result.id);
      } catch (error) { localError.textContent = error.reasons?.join(" ") || error.message; announce(localError.textContent); }
    });
    dialogBody.append(form); dialog.showModal(); form.querySelector("input").focus();
  });
  async function request(method, suffix, body) {
    busy = true; sync();
    try {
      const response = await fetch("/api/layouts/" + encodeURIComponent(record.id) + suffix, {method, headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
      const value = await BM.body(response);
      if (!response.ok || !value.ok) throw Object.assign(new Error(value.error?.message || S.failed), {status: response.status, reasons: value.error?.reasons});
      return value.data;
    } finally { busy = false; sync(); }
  }
  function showReasons() {
    for (const panel of grid.children) {
      panel.querySelector(".bm-editor-reasons")?.remove();
      if (!reasons.length) continue;
      const index = draft.panels.findIndex(item => item.id === panel.dataset.panelId), id = panel.dataset.panelId;
      const matches = reasons.filter(reason => {
        const indices = [...reason.matchAll(/panels\[(\d+)\]|panels\.(\d+)/g)].map(match => Number(match[1] ?? match[2]));
        const named = draft.panels.filter(item => reason.includes(`'${item.id}'`) || reason.includes(`"${item.id}"`));
        return indices.length ? indices.includes(index) : named.length ? named.some(item => item.id === id) : true;
      });
      if (matches.length) { const list = node("ul", undefined, "bm-editor-reasons bm-error"); for (const reason of matches) list.append(node("li", reason)); panel.append(list); panel.setAttribute("aria-invalid", "true"); }
    }
  }
  function handleError(error) {
    clearErrors();
    if (error.status === 409) {
      failure(S.conflict); conflictActions.replaceChildren();
      button(conflictActions, S.downloadMine, () => download(true));
      button(conflictActions, S.reload, () => ask(S.unsaved, S.reload, async () => { reset(); stop(); await reload(record.id); }));
    } else if (error.status === 422) {
      reasons = error.reasons?.length ? error.reasons : [error.message];
      for (const reason of reasons) errors.append(node("p", reason)); errors.hidden = false; announce(reasons.join(" ")); showReasons();
    } else failure(error.message);
  }
  async function save() {
    if (busy || narrow || !dirty()) return;
    announce(S.saving);
    try {
      const result = await request("PUT", "", {layout: clone(draft), base_revision: revision, merge: true});
      record.document = clone(draft); record.revision = revision = result.revision;
      baseline = JSON.stringify(draft); clearErrors(); conflictActions.replaceChildren(); sync();
      await reload(record.id, true); announce(S.saved);
    } catch (error) { handleError(error); }
  }
  function download(mine) {
    if (!record) return;
    const link = node("a"); link.download = record.id + ".json"; link.hidden = true;
    if (mine) { const url = URL.createObjectURL(new Blob([JSON.stringify(draft, null, 2) + "\n"], {type: "application/json"})); link.href = url; setTimeout(() => { URL.revokeObjectURL(url); link.remove(); }, 1000); }
    else link.href = "/api/layouts/" + encodeURIComponent(record.id) + "/download";
    host.append(link); link.click();
  }
  async function openForm(type, existing = null) {
    if (!editing || busy) return;
    const current = ++formGeneration; drawer.hidden = false;
    try {
      const stage = node("div");
      await BM.editorForm.panel(stage, type, existing, context(), api, values => {
        if (!editing || narrow || busy) return;
        if (existing) draft.panels[draft.panels.findIndex(panel => panel.id === existing.id)] = values;
        else {
          if (draft.panels.length >= 64) return failure(S.limit);
          const at = geometry.empty(draft); if (!at) return failure(S.full);
          const prefix = type.name.slice(0, 60);
          let count = 1; while (draft.panels.some(panel => panel.id === `${prefix}-${count}`)) count++;
          draft.panels.push({...values, id: `${prefix}-${count}`, at});
        }
        ++formGeneration; drawer.replaceChildren(); clearErrors(); announce(existing ? S.applied : S.added); redraw();
      }, () => { ++formGeneration; drawer.replaceChildren(); sync(); buttons.edit.focus(); }, failure);
      if (current === formGeneration && editing) { drawer.replaceChildren(...stage.childNodes); drawer.querySelector("input")?.focus(); sync(); }
    } catch (error) { if (current === formGeneration) failure(error.message); }
  }
  function select(id) {
    selected = id;
    for (const panel of grid.children) if (panel.dataset.panelId === id) panel.dataset.selected = ""; else delete panel.dataset.selected;
  }
  function position(id, proposed, resizing) {
    if (!editing || narrow || busy) return;
    const panel = draft.panels.find(panel => panel.id === id), at = geometry.place(draft, id, proposed), element = Array.from(grid.children).find(panel => panel.dataset.panelId === id);
    select(id);
    if (!at) { if (element) element.dataset.attn = "warn"; failure(S.overlap); return; }
    if (JSON.stringify(at) === JSON.stringify(panel.at)) return;
    panel.at = at;
    if (element) { delete element.dataset.attn; element.style.gridColumn = `${at.x + 1} / span ${at.w}`; element.style.gridRow = `${at.y + 1} / span ${at.h}`; }
    clearErrors(); sync(); announce(S.position(panel.title, at, resizing));
  }
  function rendered() {
    sync(); if (!editing || !draft) return;
    for (const element of grid.children) {
      const spec = draft.panels.find(panel => panel.id === element.dataset.panelId); if (!spec) continue;
      geometry.attach(element, spec, editor);
      for (const control of element.querySelectorAll("button")) if (control.dataset.risk !== undefined) {
        control.disabled = true; control.inert = true; control.dataset.action = ""; control.setAttribute("aria-disabled", "true");
      }
      if (spec.type === "action") element.querySelector(".bm-panel__body").inert = true;
      const controls = node("div", undefined, "bm-editor-panel-tools");
      if (BM.types.has(spec.type)) button(controls, S.settings, () => openForm(BM.types.get(spec.type), spec));
      button(controls, S.remove, () => ask(S.removeTitle, S.remove, () => { if (!editing || busy) return; draft.panels = draft.panels.filter(panel => panel.id !== spec.id); clearErrors(); announce(S.removed); redraw(); }));
      element.append(controls);
      if (selected === spec.id) element.dataset.selected = "";
      if (focused?.id === spec.id) { const target = focused.kind ? element.querySelector("." + focused.kind) : element; target?.focus(); }
    }
    focused = null; showReasons();
  }
  const editor = {grid, get draft() { return draft; }, get dirty() { return dirty(); }, get busy() { return busy; }, get editing() { return editing; }, dragging: false,
    select, position, leave, rendered, refresh: redraw,
    beforeRender() {
      const active = document.activeElement, panel = active?.closest?.("[data-panel-id]");
      focused = panel && grid.contains(panel) ? {id: panel.dataset.panelId, kind: active.className === "bm-handle" || active.className === "bm-resize" ? active.className : null} : null;
    },
    viewRecord(next) {
      if (record?.id !== next.id) { record = next; revision = record.revision; reset(); editing = false; drawer.replaceChildren(); clearErrors(); }
      else if (!dirty() && next.revision !== revision) { record = next; revision = next.revision; reset(); }
      else record = next;
      sync(); return draft && (editing || dirty()) ? {...record, document: draft} : record;
    }
  };
  grid.addEventListener("click", event => {
    if (editing && event.target.closest("[data-risk]")) { event.preventDefault(); event.stopImmediatePropagation(); }
  }, true);
  window.addEventListener("beforeunload", event => { if (dirty()) { event.preventDefault(); event.returnValue = ""; } });
  new ResizeObserver(entries => {
    const next = entries[0].contentRect.width < 720; if (next === narrow) return;
    narrow = next;
    if (narrow && editing) { stop(); announce(S.editingOff); } else sync();
  }).observe(container);
  sync(); return editor;
};
