/* SPDX-License-Identifier: Apache-2.0 */
/* Custom views: the top bar "Views" menu, the view page (#/v/<id>) and "New view".
   A view is a layout the owner designed; it is shared on the box. The page renders it read-only with live
   data; Edit opens it in Customise. The pure functions (BM.views.logic) are tested by tests/starter_views.cjs. */
"use strict";
(() => {
  const {esc, ic} = BM.ui;
  const LAYOUTS = "/api/layouts", REFRESH_MS = 15000;
  const BLANK = "@blank";
  const T = Object.freeze({
    views: "Views", overview: "Overview", projects: "Projects…", yours: "Your views", none: "Views you make show up here.",
    newView: "New view", newTitle: "New view", newHelp: "Start from a template, then change it as you like.",
    blank: "Blank view", blankHelp: "An empty page. Add panels one by one.",
    nameTitle: "Name your view", name: "Name", project: "Project", projectHelp: "The template shows one project; the view keeps showing it.",
    create: "Create", edit: "Edit", editNarrow: "Editing needs a wider window.",
    loading: "Loading view…", missing: "This view does not exist. It may have been deleted.", notView: "This is a template, not a view. Make a view from it with New view.",
    unreadable: "This view cannot be read. Open Customise to repair or delete it.", back: "Back to the overview",
    screens: n => n === 0 ? "Not on any screen" : n === 1 ? "On 1 screen" : `On ${n} screens`,
    screensTip: "Status screens that show this view. They follow every change you save.",
    screensFailed: "Screens could not be counted.", loadFailed: "Views could not be loaded.",
  });

  /* ---------- pure ---------- */
  const byTitle = (a, b) => a.document.title.localeCompare(b.document.title) || a.id.localeCompare(b.id);
  const readable = r => !!r.document && !r.error;
  const viewsOf = records => records.filter(r => r.kind === "view" && readable(r)).sort(byTitle);
  const templatesOf = records => records.filter(r => r.kind === "template" && readable(r)).sort(byTitle);
  /** An id for a new view: the title as a slug, numbered when taken. */
  function newId(title, records) {
    const base = (String(title).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^[^a-z]+/, "").replace(/-+$/, "").slice(0, 56)) || "view";
    const taken = new Set(records.map(r => r.id));
    for (let n = 1; ; n++) { const id = n === 1 ? base : `${base}-${n}`; if (!taken.has(id)) return id; }
  }
  const screensOn = (walls, id) => walls.filter(w => w.layout === id).length;
  const item = (href, label, current) => `<button type="button" role="menuitem" data-href="${esc(href)}"${current ? ' aria-current="page"' : ""}>${esc(label)}</button>`;
  /** The menu: Overview, Projects…, the views, New view. */
  function menuMarkup(views, projects, route, openProjects = false, failure = "") {
    const home = !route.project && !route.view && !route.overlay;
    return item("#/", T.overview, home)
      + `<button type="button" role="menuitem" data-projects aria-expanded="${openProjects}" aria-haspopup="true"><span class="grow">${T.projects}</span>${ic("chev", "sm")}</button>`
      + `<div class="vw-projects" role="group" aria-label="Projects"${openProjects ? "" : " hidden"}>${projects.map(p => item(BM.router.href(p), p, route.project === p)).join("")}</div>`
      + `<div class="vw-sep" role="separator"></div>`
      + (views.length ? `<div class="vw-h" aria-hidden="true">${T.yours}</div>` + views.map(r => item(BM.router.href(null, null, null, r.id), r.document.title, route.view === r.id)).join("")
        : `<p class="vw-hint${failure ? " c-danger" : ""}">${esc(failure || T.none)}</p>`)
      + `<div class="vw-sep" role="separator"></div>`
      + `<button type="button" role="menuitem" data-new>${ic("plus", "sm")}<span>${T.newView}</span></button>`;
  }

  /* ---------- layouts ---------- */
  let records = [], failure = "";
  const titleOf = id => records.find(r => r.id === id)?.document?.title || id;
  async function load(maxAge = REFRESH_MS) {
    try { records = (await BM.cache.read(LAYOUTS, {maxAge})).layouts; }
    catch (error) { failure = BM.words.say(error.message, T.loadFailed); throw error; }
    failure = "";
    BM.emit("views", records);
    return records;
  }
  const reload = () => { BM.cache.invalidate(LAYOUTS); return load(0); };
  async function send(method, path, body) {
    const response = await fetch(path, {method, headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
    if (response.status === 401) { BM.emit("session-expired"); throw new Error("Your sign-in ended. Sign in again."); }
    let value;
    try { value = JSON.parse(await response.text()); } catch { throw new Error(`The box answered HTTP ${response.status} without data.`); }
    if (!response.ok || !value.ok) throw new Error(value.error?.reasons?.[0] || value.error?.message || `The box refused this (HTTP ${response.status}).`);
    return value.data;
  }

  /* ---------- New view ---------- */
  async function create() {
    let all;
    try { all = await load(); } catch (error) { BM.ui.toast(BM.words.say(error.message, T.loadFailed), "warn", "warn"); return; }
    const templates = templatesOf(all);
    const choices = [...templates.map(r => ({value: r.id, label: r.document.title, detail: r.document.scope === "project" ? "Shows one project of your choice." : "A copy you can change."})),
      {value: BLANK, label: T.blank, detail: T.blankHelp}];
    const from = await BM.sheets.ask({title: T.newTitle, help: T.newHelp, confirmLabel: "Next", choices});
    if (!from) return;
    const template = templates.find(r => r.id === from);
    const projects = BM.store.projects().map(row => row.project);
    const scoped = template?.document.scope === "project";
    const fields = [{name: "title", label: T.name, type: "string", required: true, maxLength: 80, value: template && !scoped ? template.document.title : ""}];
    if (scoped) fields.push({name: "project", label: T.project, type: "enum", required: true, value: projects[0], help: T.projectHelp, options: projects.map(name => ({value: name, label: name}))});
    const values = await BM.sheets.ask({title: T.nameTitle, confirmLabel: T.create, fields});
    if (!values) return;
    try {
      const id = newId(values.title, all);
      if (from === BLANK) await send("PUT", `${LAYOUTS}/${id}`, {base_revision: null, layout: {format: "boxmunge.layout/1", id, title: values.title,
        grid: {columns: 12, density: "regular"}, panels: []}});
      else await send("POST", `${LAYOUTS}/${from}/duplicate`, {new_id: id, title: values.title, ...(scoped ? {project: values.project} : {})});
      await reload();
      if (innerWidth >= BM.customise.MIN_WIDTH) BM.router.go(null, "customise", id); else BM.router.go(null, null, null, id);
    } catch (error) { BM.ui.toast(BM.words.say(error.message, "The view could not be created."), "warn", "warn"); }
  }

  /* ---------- the menu ---------- */
  let button = null, menu = null, projectsOpen = false;
  function closeMenu() { if (!menu) return; menu.remove(); menu = null; button.setAttribute("aria-expanded", "false"); }
  function paintMenu() {
    menu.innerHTML = menuMarkup(viewsOf(records), BM.store.projects().map(row => row.project), BM.router.route, projectsOpen, failure);
  }
  async function openMenu() {
    menu = document.createElement("div"); menu.className = "menu vw-list"; menu.setAttribute("role", "menu");
    document.body.append(menu); button.setAttribute("aria-expanded", "true");
    paintMenu();
    const a = button.getBoundingClientRect();
    menu.style.left = Math.max(8, Math.min(innerWidth - menu.offsetWidth - 8, a.left)) + "px";
    menu.style.top = (a.bottom + 4) + "px";
    menu.querySelector("button")?.focus();
    // Fresh in the background; the menu repaints only if the list changed.
    const before = JSON.stringify(viewsOf(records).map(r => [r.id, r.document.title]));
    try { await load(); } catch { if (menu) paintMenu(); return; }
    if (menu && JSON.stringify(viewsOf(records).map(r => [r.id, r.document.title])) !== before) paintMenu();
  }
  function onMenuClick(event) {
    const target = event.target.closest("button");
    if (!target) return;
    if (target.dataset.projects !== undefined) { projectsOpen = !projectsOpen; paintMenu(); menu.querySelector("[data-projects]").focus(); return; }
    const wasNew = target.dataset.new !== undefined, href = target.dataset.href;
    closeMenu();
    if (wasNew) create(); else if (href) location.hash = href;
  }
  function onMenuKey(event) {
    if (!menu) return;
    if (event.key === "Escape") { event.stopPropagation(); closeMenu(); button.focus(); return; }
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    const items = [...menu.querySelectorAll("button:not([hidden])")].filter(node => node.offsetParent !== null);
    const at = items.indexOf(document.activeElement);
    event.preventDefault();
    items[(at + (event.key === "ArrowDown" ? 1 : items.length - 1)) % items.length]?.focus();
  }

  /* ---------- the view page ---------- */
  let page = null, el = {}, active = null, generation = 0, lastRender = 0, screensText = null;
  const mounted = () => !!active;
  function head(record, screens) {
    const edit = innerWidth >= BM.customise.MIN_WIDTH
      ? `<a class="btn" href="${esc(BM.router.href(null, "customise", record.id))}">${ic("edit", "sm")}${T.edit}</a>`
      : `<span class="t2 vw-narrow">${T.editNarrow}</span>`;
    BM.ui.patch(el.head, `<div class="vw-t"><h1 class="vw-title">${esc(record.document.title)}</h1>`
      + `<span class="vw-meta t2" data-tip="${esc(T.screensTip)}">${screens === null ? "" : esc(screens)}</span></div><div class="vw-acts">${edit}</div>`);
  }
  function message(text, back = true) {
    BM.ui.patch(el.head, "");
    el.grid.replaceChildren();
    BM.ui.patch(el.note, `<p class="empty">${esc(text)}</p>${back ? `<a class="btn" href="#/">${T.back}</a>` : ""}`);
  }
  async function screensLabel(id) {
    try {
      const value = await BM.http.post("/api/status-screens", {});
      return Array.isArray(value?.walls) ? T.screens(screensOn(value.walls, id)) : null;
    } catch (error) { return error.status === 403 ? null : T.screensFailed; }
  }
  async function render(id) {
    const turn = ++generation, current = () => turn === generation && active === id;
    try {
      const found = records.find(r => r.id === id);
      if (!found) return message(T.missing);
      if (found.kind !== "view") return message(T.notView);
      if (!readable(found)) return message(T.unreadable);
      BM.ui.patch(el.note, "");
      head(found, screensText);
      await BM.renderLayout(found, el.grid, {snapshot: BM.store.snap, catalog: BM.store.catalog || {actions: []}, projects: BM.store.projects().filter(row => BM.store.can("project.get", row.project)),
        events: [], includeInfrastructure: false, current, retry: () => render(id),
        openProject: name => BM.router.go(name), openJob: job => BM.router.go(null, "job", job, id), openIssue() {}});
      lastRender = Date.now();
    } catch (error) { if (current()) message(BM.words.say(error.message, T.loadFailed), false); }
  }
  async function show(id) {
    active = id; lastRender = 0; screensText = null;
    BM.ui.patch(el.head, ""); el.grid.replaceChildren(); BM.ui.patch(el.note, `<p class="empty">${T.loading}</p>`);
    try {
      await BM.ui.loadScripts(BM.panelFiles);
      await Promise.all([BM.store.loadCatalog(), reload()]);
    } catch (error) { if (active === id) message(BM.words.say(error.message, T.loadFailed), false); return; }
    if (active !== id) return;
    await render(id);
    const found = records.find(r => r.id === id);
    if (active === id && found?.kind === "view" && readable(found)) screensLabel(id).then(text => { if (active === id) { screensText = text; head(found, text); } });
  }
  function hide() { active = null; ++generation; }
  /** Live data: re-read at most every REFRESH_MS, only while the page is on screen and in view. */
  async function tick() {
    if (!mounted() || document.hidden || BM.router.route.overlay || Date.now() - lastRender < REFRESH_MS) return;
    lastRender = Date.now();
    try { await load(0); } catch { return; }
    if (mounted()) render(active);
  }
  function init(host) {
    page = host; button = BM.ui.$("#views-menu");
    page.innerHTML = `<header class="vw-head" id="vw-head"></header><div id="vw-note" role="status"></div><section class="bm-grid vw-grid" id="vw-grid" aria-label="View panels"></section>`;
    el = {head: BM.ui.$("#vw-head", page), note: BM.ui.$("#vw-note", page), grid: BM.ui.$("#vw-grid", page)};
    button.addEventListener("click", event => { event.stopPropagation(); if (menu) closeMenu(); else openMenu(); });
    document.addEventListener("click", event => {
      if (!menu) return;
      if (menu.contains(event.target)) onMenuClick(event); else if (!button.contains(event.target)) closeMenu();
    });
    document.addEventListener("keydown", onMenuKey, true);
    BM.on("route", closeMenu);
    BM.on("snapshot", tick);
    BM.on("session-expired", () => { records = []; closeMenu(); });
    load().catch(() => {});      // a failure is shown in the menu and on the view page, which both ask again
  }

  BM.views = {init, show, hide, titleOf, reload, create, logic: {viewsOf, templatesOf, newId, screensOn, menuMarkup, T}};
})();
