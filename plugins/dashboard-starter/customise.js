/* SPDX-License-Identifier: Apache-2.0 */
/* Customise mode (#/customise/<view>): edit a view full screen, desktop only. Views are shared on the box and
   status screens follow every save. The layout renderer, panels and editor load on first use.
   Leaving with unsaved changes keeps them (the editor instance persists) and says so. */
"use strict";
(() => {
  const {ic, toast} = BM.ui;
  const MIN_WIDTH = 900;
  const FILES = [...BM.panelFiles, "/editor.css", "/editor-strings.js", "/editor-grid.js", "/editor-form.js", "/editor.js"];
  const T = Object.freeze({
    note: "Status screens show a view as you save it. Drag a panel to move it; drag its corner to resize.",
    original: title => `${title} (original)`, unreadable: id => `${id} (unreadable)`,
    gone: "That view does not exist. Showing another one.", template: "Templates are read-only. Make a view from one with New view.",
    screens: n => n === 0 ? "Not on any screen" : n === 1 ? "On 1 screen" : `On ${n} screens`,
    screensTip: "Status screens that show this view. They follow every change you save.",
  });
  let root = null, grid = null, editor = null, records = [], active = null, generation = 0, open = false, loading = null, hooked = false;

  const allowedProjects = () => BM.store.projects().filter(row => BM.store.can("project.get", row.project));
  const record = () => records.find(item => item.id === active);
  /** Views, and an unscoped shipped layout (saving it makes a view). Scoped templates are read-only; unreadable ones stay so they can be deleted. */
  const editable = item => !item.document || item.kind === "view" || !item.document.scope;
  const choices = () => {
    const rank = item => !item.document ? 2 : item.kind === "view" ? 0 : 1;
    return records.filter(editable).sort((a, b) => rank(a) - rank(b) || (a.document?.title || a.id).localeCompare(b.document?.title || b.id));
  };
  async function screensOn(id) {
    try {
      const value = await BM.http.post("/api/status-screens", {});
      return Array.isArray(value?.walls) ? value.walls.filter(wall => wall.layout === id).length : null;
    } catch (error) { if (error.status === 403) return null; throw error; }
  }
  function context() { return {snapshot: BM.store.snap, catalog: BM.store.catalog || {actions: []}, projects: allowedProjects(), screensOn}; }

  const ui = {};
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }
  function iconButton(className, label, icon, help, onClick) {
    const button = el("button", className); button.type = "button";
    button.innerHTML = ic(icon, "sm"); button.append(el("span", "", label));
    button.setAttribute("data-tip", help); button.addEventListener("click", onClick);
    return button;
  }
  function build() {
    // Built visible: the editor measures its container once at creation to decide narrow mode.
    root = el("section", "cz"); root.id = "customise"; root.setAttribute("aria-label", "Customise views");
    const bar = el("header", "cz-bar");
    ui.view = el("label", "cz-pick"); ui.select = el("select", "input"); ui.select.setAttribute("aria-label", "View");
    ui.view.append(el("span", "sr", "View"), ui.select);
    ui.select.addEventListener("change", () => { const next = ui.select.value; ui.select.value = active; go(next); });
    ui.title = el("label", "cz-pick"); ui.titleInput = el("input", "input"); ui.titleInput.setAttribute("aria-label", "Title"); ui.titleInput.maxLength = 256;
    ui.title.append(el("span", "sr", "Title"), ui.titleInput);
    ui.titleInput.addEventListener("change", () => {
      try { editor.setTitle(ui.titleInput.value); } catch (error) { toast(error.message, "warn", "warn"); }
      ui.titleInput.value = editor.title;
    });
    ui.screens = el("span", "cz-note t2"); ui.screens.setAttribute("data-tip", T.screensTip);
    ui.add = iconButton("btn ghost", "New view", "plus", "Start a new view from a template", () => BM.views.create());
    ui.revert = iconButton("btn ghost", "Reset", "revert", "Delete this view's changes", () => { if (!editor.revert()) toast("There is nothing to reset: this is the original.", "info"); });
    ui.done = iconButton("btn primary", "Done", "check", "Save and close", done);
    bar.append(el("b", "cz-t", "Customise"), ui.view, ui.title, ui.screens, el("span", "grow"), ui.add, ui.revert, ui.done);
    const note = el("p", "cz-hint t2", T.note);
    const body = el("div", "cz-body"), canvas = el("div", "cz-canvas"), side = el("aside", "cz-side");
    grid = el("div", "bm-grid"); grid.setAttribute("aria-label", "View panels");
    side.id = "layout-editor"; side.setAttribute("aria-label", "Panels");
    canvas.append(note, grid); body.append(canvas, side); root.append(bar, body);
    document.body.append(root);
    editor = BM.createEditor({host: side, grid, container: root, context, render: () => render(), reload});
  }
  /** Switch to another view (asks about unsaved changes first) and keep the address in step. */
  function go(id) {
    editor.leave(async () => { active = id; ++generation; BM.router.go(null, "customise", id); pickers(); paintScreens(); await render(); editor.start(); });
  }
  function pickers() {
    ui.select.replaceChildren(...choices().map(item => {
      const option = el("option", "", !item.document ? T.unreadable(item.id) : item.kind === "view" ? item.document.title : T.original(item.document.title));
      option.value = item.id; return option;
    }));
    ui.select.value = active ?? "";
    ui.titleInput.value = record()?.document?.title ?? "";
    ui.titleInput.disabled = !record()?.document;
  }
  async function paintScreens() {
    const id = active;
    ui.screens.textContent = "";
    try { const count = await screensOn(id); if (id === active && count !== null) ui.screens.textContent = T.screens(count); }
    catch { if (id === active) ui.screens.textContent = ""; }
  }
  async function reload(id, keepEditing = false) {
    records = await BM.views.reload();
    active = choices().some(item => item.id === id) ? id : choices()[0]?.id;
    if (BM.router.route.arg !== active) BM.router.go(null, "customise", active);
    pickers(); paintScreens();
    if (!keepEditing) ++generation;
    await render();
  }
  async function render() {
    let current = record();
    if (!current || !open) return;
    current = editor.viewRecord(current);
    const turn = ++generation;
    editor.beforeRender();
    ui.revert.querySelector("span").textContent = editor.resetLabel;
    await BM.renderLayout(current, grid, {...context(), editing: editor.editing, current: () => turn === generation && open,
      retry: () => render(), panelReady: () => editor.rendered(), events: [], includeInfrastructure: false,
      openProject: name => BM.router.go(name), openJob: id => BM.router.go(null, "job", id), openIssue() {}});
    if (turn === generation) editor.rendered();
  }
  async function done() {
    if (editor.dirty && !(await editor.save())) return;
    const id = active;
    await editor.leave(() => {});
    const saved = records.find(item => item.id === id);
    if (saved?.kind === "view") BM.router.go(null, null, null, id); else BM.router.go();
  }
  async function setup() {
    await BM.ui.loadScripts(FILES);
    await BM.store.loadCatalog();
    if (!hooked) { hooked = true; BM.on("session-expired", () => BM.editorForm.drop()); }
    if (!root) build();
    records = await BM.views.reload();
    if (!records.length) throw new Error(BM.panelStrings.noLayouts);
  }
  /** The view the address names; a missing or read-only one explains itself and falls back to the first. */
  function wanted() {
    const id = BM.router.route.arg, list = choices();
    if (list.some(item => item.id === id)) return id;
    if (id) toast(records.some(item => item.id === id) ? T.template : T.gone, "info");
    return active && list.some(item => item.id === active) ? active : list[0]?.id;
  }
  async function enter() {
    if (innerWidth < MIN_WIDTH) {
      toast("Customising needs a wider window.", "info");
      BM.router.go(BM.router.route.project, "settings");
      return;
    }
    if (open) {
      // The address moved to another view (New view, a link): switch, asking about unsaved changes first.
      const id = BM.router.route.arg;
      if (id && id !== active && editable(records.find(item => item.id === id) || {})) go(id);
      return;
    }
    open = true; document.documentElement.classList.add("cz-open");
    try {
      loading ||= setup().finally(() => { loading = null; });
      await loading;
      if (!open) { root.hidden = true; return; }
      active = wanted();
      root.hidden = false; pickers(); paintScreens();
      await render();
      if (open && !editor.editing) editor.start();
    } catch (error) {
      open = false; document.documentElement.classList.remove("cz-open"); if (root) root.hidden = true;
      toast(BM.words.say(error.message, "Views could not be loaded. Try again."), "warn", "warn");
      BM.router.go(BM.router.route.project, "settings");
    }
  }
  function exit() {
    if (!open) return;
    open = false; ++generation; document.documentElement.classList.remove("cz-open");
    if (root) root.hidden = true;
    if (editor?.dirty) toast("Unsaved changes kept. Open Customise to finish.", "edit", "warn");
  }
  BM.customise = {enter, exit, MIN_WIDTH, get open() { return open; }};
})();
