/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
BM.createEditor = ({host, grid, container, context, render, reload, api = BM.api}) => {
  const S = BM.editorStrings, node = BM.node, geometry = BM.editorGrid, clone = value => JSON.parse(JSON.stringify(value));
  let record = null, draft = null, baseline = "", editing = false, narrow = container.getBoundingClientRect().width < 720, busy = false, selected = null, formGeneration = 0;
  let revision = null, reasons = [], focused = null, paused = false, savingExit = false, statusTimer, returnFocus = null, focusPanel = null, conflictRevision = null;
  const bar = node("div", undefined, "bm-editbar"), tray = node("div", undefined, "bm-tray"), drawer = node("section", undefined, "bm-drawer bm-editor-drawer");
  const status = node("p", undefined, "bm-small"), errors = node("div", undefined, "bm-error"), conflictActions = node("div", undefined, "bm-btnrow");
  const widthLabel = node("span", S.narrow, "bm-small"), badge = node("span", undefined, "bm-small");
  status.setAttribute("role", "status"); status.setAttribute("aria-live", "polite"); status.setAttribute("aria-atomic", "true");
  tray.setAttribute("aria-label", S.tray); drawer.hidden = true;
  const hint = node("p", S.hint, "bm-small"), trayTitle = node("h3", S.tray, "bm-h3");
  const dialog = node("dialog", undefined, "bm-dialog"), dialogTitle = node("h2", undefined, "bm-h3"), dialogBody = node("div");
  dialogTitle.id = "editor-dialog-title"; dialog.setAttribute("aria-labelledby", dialogTitle.id); dialog.append(dialogTitle, dialogBody);
  host.append(bar, hint, trayTitle, tray, drawer, dialog);
  bar.append(widthLabel, badge, status, errors, conflictActions);
  const buttons = {}, disabledReasons = {};
  function button(parent, text, callback, className = "bm-btn") {
    const result = node("button", text, className); result.type = "button"; result.addEventListener("click", async event => { try { await callback(event); } catch (error) { failure(error.message); } }); parent.append(result); return result;
  }
  function announce(message) {
    clearTimeout(statusTimer);
    if (status.textContent !== message) status.textContent = message;
    statusTimer = setTimeout(() => { status.textContent = ""; }, 6000); statusTimer?.unref?.();
  }
  function failure(message) { errors.textContent = message; errors.hidden = false; announce(message); }
  function clearErrors() {
    errors.replaceChildren(); errors.hidden = true; reasons = [];
    for (const element of grid.children) { element.querySelector(".bm-editor-reasons")?.remove(); element.querySelector(".bm-editor-position")?.remove(); element.removeAttribute("aria-invalid"); }
  }
  const dirty = () => !!draft && JSON.stringify(draft) !== baseline;
  const resetLabel = () => record?.status === "local-only" ? S.delete : S.revert;
  function sync() {
    host.dataset.editing = String(editing); grid.dataset.editing = String(editing);
    container.classList.toggle("bm-editing", editing);
    if (!editing) for (const element of grid.children) if (element.tabIndex === 0) element.removeAttribute("tabindex");
    buttons.edit.textContent = editing ? S.done : S.edit;
    const entry = document.getElementById("edit-layout-entry");
    if (entry) {
      entry.textContent = editing ? S.done : S.edit; entry.disabled = narrow || busy || !draft; entry.hidden = narrow;
      entry.setAttribute("aria-describedby", "editor-disabled-edit");
      entry.setAttribute("aria-pressed", String(editing)); entry.setAttribute("aria-current", editing ? "true" : "false");
    }
    buttons.edit.setAttribute("aria-pressed", String(editing)); buttons.edit.disabled = narrow || busy || !draft;
    buttons.save.disabled = busy || narrow || !dirty(); buttons.revert.disabled = busy || !record || !(record.override || ["override", "local-only"].includes(record.status) || dirty());
    buttons.revert.textContent = resetLabel();
    buttons.duplicate.disabled = busy || !record || !draft || dirty(); buttons.duplicate.title = dirty() ? S.saveFirst : ""; buttons.download.disabled = !record || record.revision === null;
    widthLabel.hidden = true; widthLabel.textContent = paused ? dirty() ? S.editingOff : S.paused : S.narrow;
    tray.hidden = !editing; hint.hidden = trayTitle.hidden = !editing; drawer.hidden = !editing || !drawer.childNodes.length;
    badge.textContent = [editing ? S.editing : "", dirty() ? S.changed : ""].filter(Boolean).join(" · ");
    for (const control of tray.querySelectorAll("button")) control.disabled = busy;
    const text = {edit: narrow ? widthLabel.textContent : busy ? S.busy : !draft ? record ? S.noRecord : S.loading : "", save: busy ? S.busy : narrow ? S.narrow : !dirty() ? S.nothingSave : "",
      duplicate: busy ? S.busy : dirty() ? S.saveFirst : !record || !draft ? S.noLayout : "", download: !record ? S.noDownload : record.revision === null ? S.downloadUnavailable : "", revert: busy ? S.busy : !record ? S.noLayout : buttons.revert.disabled ? S.noRevert : ""};
    for (const [name, reason] of Object.entries(text)) { disabledReasons[name].textContent = reason; disabledReasons[name].hidden = !reason; }
  }
  function redraw() { sync(); return render(); }
  function restoreFocus() {
    const panel = returnFocus?.id && Array.from(grid.children).find(item => item.dataset.panelId === returnFocus.id);
    (panel || returnFocus?.element || buttons.edit).focus();
  }
  function rememberFocus() { const active = document.activeElement; if (drawer.contains(active) && returnFocus) return; const panel = active?.closest?.("[data-panel-id]"); returnFocus = panel ? {id: panel.dataset.panelId} : {element: active}; }
  function closeDialog() { if (busy || savingExit) return; dialog.close(); restoreFocus(); }
  function ask(title, acceptLabel, accept, body) {
    if (dialog.open) return null;
    rememberFocus(); clearErrors(); dialogTitle.textContent = title; dialogBody.replaceChildren();
    if (body) dialogBody.append(node("p", body));
    const foot = node("div", undefined, "bm-dialog__foot"); dialogBody.append(foot);
    button(foot, S.cancel, closeDialog);
    const acceptButton = button(foot, acceptLabel, async () => { if (busy || savingExit) return; closeDialog(); await accept(); });
    if ([S.delete, S.remove, S.revert, S.discard, S.keepMine].includes(acceptLabel)) acceptButton.dataset.variant = "danger";
    dialog.showModal(); dialogBody.querySelector("button").focus(); return foot;
  }
  function stop() { editing = false; editor.dragging = false; ++formGeneration; drawer.replaceChildren(); redraw(); }
  function reset() { draft = record?.document ? clone(record.document) : null; baseline = JSON.stringify(draft); reasons = []; conflictRevision = null; conflictActions.replaceChildren(); }
  async function leave(next) {
    if (busy || savingExit) return false;
    if (dirty()) {
      const foot = ask(S.unsaved, S.discard, () => { reset(); stop(); next(); });
      if (!foot) return false;
      button(foot, S.saveExit, async () => {
        if (busy || savingExit) return;
        savingExit = true;
        for (const control of foot.querySelectorAll("button")) control.disabled = true;
        let saved;
        try { saved = await save(); }
        finally { savingExit = false; for (const control of foot.querySelectorAll("button")) control.disabled = false; }
        if (saved) { closeDialog(); stop(); await next(); }
        else {
          dialogBody.querySelector(".bm-error")?.remove(); const message = node("p", errors.textContent, "bm-error");
          message.tabIndex = -1; dialogBody.append(message); message.focus();
        }
      });
      return false;
    }
    stop(); await next(); return true;
  }
  buttons.edit = button(bar, S.edit, () => {
    if (narrow || busy || !draft) return;
    if (editing) return leave(() => {});
    editing = true; clearErrors(); warmSources();
    buildTray();
    redraw();
  });
  // Opening the editor starts the catalogue reads so add-panel menus render from cache.
  function warmSources() { BM.editorForm.prefetch(api, context().projects, true); }
  function buildTray() { tray.replaceChildren(); for (const type of BM.types.values()) button(tray, S.typeNames[type.name] || type.name, () => openForm(type), "bm-tray__item"); }
  buttons.save = button(bar, S.save, save);
  buttons.download = button(bar, S.download, () => download(false));
  buttons.revert = button(bar, S.revert, async () => {
    if (busy || !record || buttons.revert.disabled) return;
    const local = record.status === "local-only", screens = context().screensOn ? await context().screensOn(record.id) : 0;
    const warning = screens ? local ? S.deleteScreens(screens) : S.onScreens(screens) : "";
    ask(local ? S.deleteNamed(record.document?.title || record.id) : S.revertNamed(record.document?.title || record.id), local ? S.delete : S.revert, async () => {
      if (!local && !record.override && record.status !== "override") { reset(); stop(); announce(S.reverted); return; }
      try { await request("DELETE", "", {base_revision: revision}); reset(); stop(); await reload(record.id); announce(local ? S.deleted : S.reverted); }
      catch (error) { handleError(error); }
    }, [local ? S.deleteBody : S.resetBody, warning].filter(Boolean).join(" "));
  });
  buttons.duplicate = button(bar, S.duplicate, () => {
    if (busy || !record || !draft || dirty()) return;
    rememberFocus(); clearErrors(); dialogTitle.textContent = S.duplicateTitle; dialogBody.replaceChildren();
    const form = node("form", undefined, "bm-editor-form"), suggestedTitle = S.duplicateCopy((record.document?.title || record.id).slice(0, 251));
    const readTitle = BM.editorForm.field(form, "title", {type: "string", maxLength: 256}, suggestedTitle, true);
    const readId = BM.editorForm.field(form, "new_id", {type: "string", maxLength: 63}, record.id.slice(0, 58) + "-copy", true);
    const localError = node("p", undefined, "bm-error"); form.append(localError);
    const row = node("div", undefined, "bm-dialog__foot"); form.append(row);
    button(row, S.cancel, closeDialog); const submit = button(row, S.duplicate, () => {}); submit.type = "submit";
    const nameInput = form.querySelectorAll("input")[1], titleInput = form.querySelector("input"); let nameEdited = false;
    localError.id = "editor-copy-error"; nameInput.setAttribute("aria-describedby", localError.id); titleInput.setAttribute("aria-describedby", localError.id);
    const validateCopy = () => { let error = ""; try { if (!BM.editorForm.identifier.test(readId())) throw new Error(S.invalidId); BM.editorForm.title(readTitle()); } catch (value) { error = value.message; } localError.textContent = error; submit.disabled = !!error; };
    nameInput.addEventListener("input", () => { nameEdited = true; validateCopy(); });
    titleInput.addEventListener("input", () => { if (!nameEdited) nameInput.value = titleInput.value.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^[^a-z]+/, "").slice(0, 63); validateCopy(); });
    validateCopy();
    form.addEventListener("submit", async event => {
      event.preventDefault(); if (busy) return;
      try {
        const new_id = readId(); if (!BM.editorForm.identifier.test(new_id)) throw new Error(S.invalidId);
        const title = BM.editorForm.title(readTitle()), result = await request("POST", "/duplicate", {new_id, title});
        closeDialog(); reset(); stop(); await reload(result.id); announce(S.duplicated(title));
      } catch (error) { localError.textContent = error.reasons?.join(" ") || error.message; announce(localError.textContent); }
    });
    dialogBody.append(form); dialog.showModal(); form.querySelector("input").focus();
  });
  const controls = node("div", undefined, "bm-editor-controls");
  for (const [name, control] of Object.entries(buttons)) {
    const group = node("div", undefined, "bm-editor-control"), reason = node("span", undefined, "bm-small");
    reason.id = `editor-disabled-${name}`; control.setAttribute("aria-describedby", reason.id); control.remove(); group.append(control, reason); controls.append(group); disabledReasons[name] = reason;
  }
  controls.append(badge); bar.append(controls, widthLabel, status, errors, conflictActions);
  dialog.addEventListener("cancel", event => { event.preventDefault(); closeDialog(); });
  async function request(method, suffix, body) {
    busy = true; sync();
    try {
      const response = await fetch("/api/layouts/" + encodeURIComponent(record.id) + suffix, {method, headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
      const value = await BM.body(response);
      if (!response.ok || !value.ok) throw Object.assign(new Error(value.error?.message || S.failed), {status: response.status, code: value.error?.code, reasons: value.error?.reasons});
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
    if (error.code === "already_shipped") {
      conflictActions.replaceChildren(); failure(S.alreadyShipped);
      button(conflictActions, S.reload, () => leave(async () => { await reload(record.id); }));
    } else if (error.status === 409) {
      failure(S.conflict); conflictActions.replaceChildren();
      button(conflictActions, S.downloadMine, () => download(true));
      button(conflictActions, S.reload, () => ask(S.unsaved, S.reload, async () => { reset(); stop(); await reload(record.id); }));
      button(conflictActions, S.keepMine, () => ask(S.overwriteTitle, S.keepMine, async () => {
        try {
          const latest = await api("/api/layouts"), current = latest.layouts.find(item => item.id === record.id);
          if (!current) return failure(S.noRecord);
          revision = current.revision; await save();
        } catch (value) { handleError(value); }
      }, S.overwriteBody));
      api("/api/layouts").then(value => {
        const latest = value.layouts?.find(item => item.id === record.id);
        if (latest && conflictActions.childNodes.length) {
          errors.append(node("p", S.conflictDetails(latest.document?.title || latest.id)));
          const previous = JSON.parse(baseline), before = previous?.panels || [], after = latest.document?.panels || [];
          const changed = after.filter(panel => JSON.stringify(panel) !== JSON.stringify(before.find(item => item.id === panel.id))).map(panel => panel.title);
          const removed = before.filter(panel => !after.some(item => item.id === panel.id)).map(panel => panel.title);
          if (changed.length) errors.append(node("p", S.panelsChanged(changed)));
          if (removed.length) errors.append(node("p", S.panelsRemoved(removed)));
          if (JSON.stringify(previous?.grid) !== JSON.stringify(latest.document?.grid)) errors.append(node("p", S.gridChanged));
        }
      }).catch(() => {});
    } else if (error.status === 422) {
      reasons = error.reasons?.length ? error.reasons : [error.message];
      for (const reason of reasons) errors.append(node("p", reason)); errors.hidden = false; announce(reasons.join(" ")); showReasons();
    } else failure(error.message);
  }
  async function save() {
    if (busy || narrow || !dirty()) { if (busy || narrow) failure(narrow ? S.narrow : S.busy); return false; }
    try {
      const result = await request("PUT", "", {layout: clone(draft), base_revision: revision, merge: true});
      record.document = clone(draft); record.revision = revision = result.revision;
      baseline = JSON.stringify(draft); conflictRevision = null; clearErrors(); conflictActions.replaceChildren(); sync();
      const savedPanel = selected;
      await reload(record.id, true); announce(S.saved);
      const panels = Array.from(grid.children).filter(panel => panel.dataset.panelId);
      const target = panels.find(panel => panel.dataset.panelId === savedPanel) || panels[0] || buttons.edit;
      if (target !== buttons.edit) target.tabIndex = 0;
      target.focus(); return true;
    } catch (error) { handleError(error); return false; }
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
    const current = ++formGeneration; rememberFocus(); clearErrors(); const stage = node("div"); drawer.replaceChildren(stage); drawer.hidden = false; drawer.scrollIntoView?.({block: "nearest"});
    try {
      await BM.editorForm.panel(stage, type, existing, {...context(), current: () => current === formGeneration && editing}, api, values => {
        if (!editing || narrow || busy) return;
        if (existing) { draft.panels[draft.panels.findIndex(panel => panel.id === existing.id)] = values; focusPanel = existing.id; }
        else {
          if (draft.panels.length >= 64) return failure(S.limit);
          const at = geometry.empty(draft); if (!at) return failure(S.full);
          const prefix = type.name.slice(0, 60);
          let count = 1; while (draft.panels.some(panel => panel.id === `${prefix}-${count}`)) count++;
          focusPanel = `${prefix}-${count}`; draft.panels.push({...values, id: focusPanel, at});
        }
        ++formGeneration; drawer.replaceChildren(); clearErrors(); announce(existing ? S.applied : S.added); redraw();
      }, closeForm, message => { if (current === formGeneration) failure(message); });
      if (current === formGeneration && editing) { drawer.replaceChildren(...stage.childNodes); drawer.scrollIntoView?.({block: "nearest"}); drawer.querySelector("input")?.focus(); sync(); }
    } catch (error) { if (current === formGeneration) failure(error.message); }
  }
  function closeForm() { ++formGeneration; drawer.replaceChildren(); sync(); restoreFocus(); }
  drawer.addEventListener("keydown", event => { if (event.key === "Escape") { event.preventDefault(); closeForm(); } });
  function select(id) {
    selected = id;
    for (const panel of grid.children) if (panel.dataset.panelId === id) panel.dataset.selected = ""; else delete panel.dataset.selected;
  }
  function position(id, proposed, resizing) {
    if (!editing || narrow || busy) return;
    const panel = draft.panels.find(panel => panel.id === id), at = geometry.place(draft, id, proposed), element = Array.from(grid.children).find(panel => panel.dataset.panelId === id);
    select(id);
    if (!at) { if (element) element.dataset.attn = "warn"; localPosition(element, S.overlap); announce(S.overlap); return; }
    if (JSON.stringify(at) === JSON.stringify(panel.at)) return;
    panel.at = at;
    if (element) { delete element.dataset.attn; element.style.gridColumn = `${at.x + 1} / span ${at.w}`; element.style.gridRow = `${at.y + 1} / span ${at.h}`; }
    clearErrors(); sync(); const message = S.position(panel.title, at, resizing); localPosition(element, message); announce(message);
  }
  function localPosition(element, message) { if (!element) return; element.querySelector(".bm-editor-position")?.remove(); element.append(node("p", message, "bm-editor-position bm-small")); }
  function rendered() {
    sync();
    if (!editing || !draft) {
      if (record?.warnings?.length) { errors.textContent = record.warnings.join(" "); errors.hidden = false; }
      return;
    }
    reasons = draft.panels.flatMap((panel, index) => draft.panels.slice(index + 1).filter(other => geometry.overlap(panel.at, other.at)).map(other => S.overlapNamed(panel, other)));
    for (const element of grid.children) {
      const spec = draft.panels.find(panel => panel.id === element.dataset.panelId); if (!spec) continue;
      const attached = !!element.querySelector(".bm-editor-panel-tools");
      if (!attached) geometry.attach(element, spec, editor);
      const body = element.querySelector(".bm-panel__body"); if (body) body.inert = true;
      for (const control of element.querySelectorAll("button")) if (control.dataset.risk !== undefined) {
        control.disabled = true; control.inert = true; control.dataset.action = ""; control.setAttribute("aria-disabled", "true");
      }
      if (spec.type === "action") element.querySelector(".bm-panel__body").inert = true;
      if (attached) { updateOverflow(element, body); paintScreenNote(element, spec); focusRendered(element, spec); continue; }
      const controls = node("div", undefined, "bm-editor-panel-tools");
      if (BM.types.has(spec.type)) { const settings = button(controls, S.settings, () => openForm(BM.types.get(spec.type), spec)); settings.setAttribute("aria-label", `${S.settings}: ${spec.title}`); }
      else {
        controls.append(node("span", S.unknownType, "bm-small"));
        const change = button(controls, S.changeType, () => {
          rememberFocus(); drawer.replaceChildren(node("h3", `${S.changeType}: ${spec.title}`, "bm-h3"));
          for (const type of BM.types.values()) button(drawer, S.typeNames[type.name] || type.name, () => openForm(type, {...spec, type: type.name}));
          sync(); drawer.scrollIntoView?.({block: "nearest"}); drawer.querySelector("button")?.focus();
        }); change.setAttribute("aria-label", `${S.changeType}: ${spec.title}`);
      }
      const remove = button(controls, S.remove, () => ask(S.removeNamed(spec.title), S.remove, () => {
        if (!editing || busy) return;
        const index = draft.panels.findIndex(panel => panel.id === spec.id); draft.panels.splice(index, 1);
        focusPanel = draft.panels[Math.min(index, draft.panels.length - 1)]?.id; clearErrors(); announce(S.removed); redraw(); if (!focusPanel) buttons.edit.focus();
      })); remove.setAttribute("aria-label", `${S.remove}: ${spec.title}`);
      controls.append(node("span", undefined, "bm-editor-screen bm-small"));
      element.append(controls); paintScreenNote(element, spec);
      const overflow = node("p", S.continues, "bm-editor-overflow bm-small"); element.append(overflow);
      updateOverflow(element, body);
      if (selected === spec.id) element.dataset.selected = "";
      focusRendered(element, spec);
    }
    if (grid.getAttribute("aria-busy") !== "true") { focused = null; focusPanel = null; }
    showReasons();
  }
  /** JSON with sorted keys: the box stores a saved panel in its own key order, which is not a change. */
  function canonical(value) {
    return JSON.stringify(value, (key, item) => item && typeof item === "object" && !Array.isArray(item)
      ? Object.fromEntries(Object.keys(item).sort().map(name => [name, item[name]])) : item);
  }
  /** What a status screen does with this panel, from the box's own verdict on the saved view; an unsaved change has none yet. */
  function screenNote(spec) {
    const saved = record?.document?.panels?.find(panel => panel.id === spec.id), verdict = record?.screen?.[spec.id];
    const same = saved && canonical({...saved, at: 0}) === canonical({...spec, at: 0});
    if (!verdict || !same) return [S.screenUnchecked, "unchecked"];
    if (!verdict.shown) return [S.screenHidden(verdict.reason), "hidden"];
    return spec.type === "action" ? [S.screenLabel, "label"] : [S.screenShown, "shown"];
  }
  function paintScreenNote(element, spec) {
    const note = element.querySelector(".bm-editor-screen"); if (!note) return;
    const [text, state] = screenNote(spec);
    if (note.textContent !== text) note.textContent = text;
    note.dataset.screen = state;
  }
  function updateOverflow(element, body) {
    const hint = element.querySelector(".bm-editor-overflow");
    if (hint) hint.hidden = !(body && body.scrollHeight > body.clientHeight);
  }
  function focusRendered(element, spec) {
    const active = document.activeElement;
    if (focused?.id === spec.id && (!active || active === document.body || active === focused.element || element.contains(active))) {
      const target = focused.kind ? element.querySelector("." + focused.kind) : element;
      target?.focus(); if (target) focused.element = target;
    }
    if (focusPanel === spec.id) {
      select(spec.id); element.focus(); element.scrollIntoView?.({block: "nearest"});
      focused = {id: spec.id, element, kind: null}; focusPanel = null;
    }
  }
  if (typeof MutationObserver === "function") new MutationObserver(() => {
    if (editing) for (const element of grid.children) updateOverflow(element, element.querySelector(".bm-panel__body"));
  }).observe(grid, {childList: true, characterData: true, subtree: true});
  const editor = {grid, get draft() { return draft; }, get dirty() { return dirty(); }, get busy() { return busy; }, get editing() { return editing; }, dragging: false,
    toggle() { return buttons.edit.click(); },
    start() { if (!editing && !buttons.edit.disabled) { buttons.edit.click(); buttons.edit.focus(); } else if (buttons.edit.disabled) { host.scrollIntoView?.({block: "nearest"}); announce(narrow ? S.narrow : S.loading); } },
    select, position, leave, rendered, refresh: redraw, save,
    // Customise mode's top bar drives these; the bar's own buttons stay for keyboard and tests.
    revert() { if (buttons.revert.disabled) return false; buttons.revert.click(); return true; },
    get title() { return draft?.title ?? ""; }, get resetLabel() { return resetLabel(); },
    /** Set the draft's title (a plain-text check throws); saved with the rest of the view. */
    setTitle(value) { if (!draft) return; const next = BM.editorForm.title(value.trim()); if (next !== draft.title) { draft.title = next; clearErrors(); sync(); } },
    beforeRender() {
      const active = document.activeElement, panel = active?.closest?.("[data-panel-id]");
      if (!focusPanel) focused = panel && grid.contains(panel) ? {id: panel.dataset.panelId, element: active, kind: active.className === "bm-handle" || active.className === "bm-resize" ? active.className : null} : null;
    },
    viewRecord(next) {
      if (record?.id !== next.id) { record = next; revision = record.revision; reset(); editing = paused = false; drawer.replaceChildren(); clearErrors(); }
      else if (!dirty() && next.revision !== revision) { record = next; revision = next.revision; reset(); }
      else {
        record = next;
        if (dirty() && next.revision !== revision && conflictRevision !== next.revision) { conflictRevision = next.revision; handleError({status: 409}); }
      }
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
    if (narrow && editing) { paused = true; stop(); }
    else if (!narrow && paused) { paused = false; editing = true; warmSources(); buildTray(); redraw(); }
    else sync();
  }).observe(container);
  sync(); return editor;
};
