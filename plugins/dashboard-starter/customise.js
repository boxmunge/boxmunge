/* SPDX-License-Identifier: Apache-2.0 */
/* Customise mode (#/customise): edit the layouts status screens show, full screen, desktop only.
   The layout renderer, panels and editor load on first use; the owner pages never render layouts.
   Leaving with unsaved changes keeps them (the editor instance persists) and says so. */
"use strict";
(() => {
  const {ic, toast} = BM.ui;
  const MIN_WIDTH = 900;
  const PANELS = ["stat", "chart", "sparkline", "heading", "health-strip", "status-grid", "table", "timeline", "feed", "action", "app-panels"];
  const FILES = ["/style.css", "/editor.css", "/layout.js", ...PANELS.map(name => `/panels/${name}.js`),
    "/editor-strings.js", "/editor-grid.js", "/editor-form.js", "/editor.js"];
  let root = null, grid = null, editor = null, records = [], active = "overview", project = null, generation = 0, open = false, loading = null;

  const allowedProjects = () => BM.store.projects().filter(row => BM.store.can("project.get", row.project));
  const record = () => records.find(item => item.id === active);
  function context() { return {snapshot: BM.store.snap, catalog: BM.store.catalog || {actions: []}, project, projects: allowedProjects()}; }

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
  function picker(label, onChange) {
    const field = el("label", "cz-pick"), select = el("select", "input");
    select.setAttribute("aria-label", label); field.append(el("span", "sr", label), select);
    select.addEventListener("change", () => onChange(select));
    return {field, select};
  }
  function build() {
    // Built visible: the editor measures its container once at creation to decide narrow mode.
    root = el("section", "cz"); root.id = "customise"; root.setAttribute("aria-label", "Customise layouts");
    const bar = el("header", "cz-bar"), note = el("span", "cz-note t2", "Used by status screens");
    note.setAttribute("data-tip", "Status screens show these layouts. Drag a panel to move it; drag its corner to resize.");
    ui.layout = picker("Layout", select => switchTo(() => { active = select.value; }, select, active));
    ui.project = picker("Project", select => switchTo(() => { project = select.value; }, select, project));
    ui.revert = iconButton("btn ghost", "Revert", "revert", "Back to the shipped layout", () => { if (!editor.revert()) toast("This is already the shipped layout.", "info"); });
    ui.done = iconButton("btn primary", "Done", "check", "Save and close", done);
    bar.append(el("b", "cz-t", "Customise"), ui.layout.field, ui.project.field, note, el("span", "grow"), ui.revert, ui.done);
    const body = el("div", "cz-body"), canvas = el("div", "cz-canvas"), side = el("aside", "cz-side");
    grid = el("div", "bm-grid"); grid.setAttribute("aria-label", "Layout panels");
    side.id = "layout-editor"; side.setAttribute("aria-label", "Panels");
    canvas.append(grid); body.append(canvas, side); root.append(bar, body);
    document.body.append(root);
    editor = BM.createEditor({host: side, grid, container: root, context, render: () => render(), reload});
  }
  function switchTo(apply, select, previous) {
    const next = select.value; select.value = previous;
    editor.leave(async () => { select.value = next; apply(); pickers(); await render(); editor.start(); });
  }
  function options(select, rows, value) {
    select.replaceChildren(...rows.map(([id, label]) => { const option = el("option", "", label); option.value = id; return option; }));
    select.value = value ?? "";
  }
  function pickers() {
    const projects = allowedProjects();
    options(ui.layout.select, records.map(item => [item.id, item.document?.title || `${item.id} (unreadable)`]), active);
    if (!projects.some(row => row.project === project)) project = projects[0]?.project || null;
    options(ui.project.select, projects.map(row => [row.project, row.project]), project);
    ui.project.field.hidden = record()?.document?.scope !== "project";
  }
  async function reload(id, keepEditing = false) {
    records = (await BM.api("/api/layouts")).layouts;
    active = records.some(item => item.id === id) ? id : records[0]?.id;
    pickers();
    if (!keepEditing) ++generation;
    await render();
  }
  async function render() {
    let current = record();
    if (!current || !open) return;
    current = editor.viewRecord(current);
    const turn = ++generation;
    editor.beforeRender();
    await BM.renderLayout(current, grid, {...context(), editing: editor.editing, current: () => turn === generation && open,
      retry: () => render(), panelReady: () => editor.rendered(), events: [], includeInfrastructure: false,
      openProject: name => BM.router.go(name), openJob: id => BM.router.go(BM.router.route.project, "job", id), openIssue() {}});
    if (turn === generation) editor.rendered();
  }
  async function done() {
    if (editor.dirty && !(await editor.save())) return;
    await editor.leave(() => {});
    BM.router.closeOverlay();
  }
  async function setup() {
    await BM.ui.loadScripts(FILES);
    await BM.store.loadCatalog();
    if (!root) build();
    records = (await BM.api("/api/layouts")).layouts;
    if (!records.length) throw new Error(BM.panelStrings.noLayouts);
    if (!records.some(item => item.id === active)) active = records[0].id;
  }
  async function enter() {
    if (innerWidth < MIN_WIDTH) {
      toast("Customising needs a wider window.", "info");
      BM.router.go(BM.router.route.project, "settings");
      return;
    }
    if (open) return;
    open = true; document.documentElement.classList.add("cz-open");
    try {
      loading ||= setup().finally(() => { loading = null; });
      await loading;
      if (!open) { root.hidden = true; return; }
      root.hidden = false; pickers();
      await render();
      if (open && !editor.editing) editor.start();
    } catch (error) {
      open = false; document.documentElement.classList.remove("cz-open"); if (root) root.hidden = true;
      toast(BM.words.say(error.message, "Layouts could not be loaded. Try again."), "warn", "warn");
      BM.router.go(BM.router.route.project, "settings");
    }
  }
  function exit() {
    if (!open) return;
    open = false; ++generation; document.documentElement.classList.remove("cz-open");
    if (root) root.hidden = true;
    if (editor?.dirty) toast("Unsaved layout changes kept. Open Customise to finish.", "edit", "warn");
  }
  BM.customise = {enter, exit, MIN_WIDTH, get open() { return open; }};
})();
