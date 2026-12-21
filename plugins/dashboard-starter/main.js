/* SPDX-License-Identifier: Apache-2.0 */
/* Boot and routing: wires the store to the screens and overlays. Screens own their own DOM. */
"use strict";
(() => {
  const {$} = BM.ui;
  const views = {home: $("#v-home"), project: $("#v-project")};
  let shown = {project: undefined};

  function showView(route) {
    if (shown.project === route.project) return;
    const t0 = performance.now();
    if (shown.project !== undefined) (shown.project ? BM.project : BM.home).hide();
    shown.project = route.project;
    views.home.hidden = !!route.project; views.project.hidden = !route.project;
    if (route.project) BM.project.show(route.project); else BM.home.show();
    window.scrollTo(0, 0);
    document.title = route.project ? `${route.project} · boxmunge` : "boxmunge";
    BM.lastSwitchMs = performance.now() - t0;       // read by the performance check
    BM.emit("view", route);
  }
  function showOverlay(route) {
    const o = route.overlay;
    $("#scrim").hidden = !o || o === "customise";
    if (o === "settings" || o === "screens") BM.settings.open(o, route.arg, route.project); else BM.settings.close();
    if (o === "job" || o === "jobs" || o === "logs") BM.sheets.open(o, route.arg, route.project); else BM.sheets.close();
    if (o === "customise") BM.customise?.enter(); else BM.customise?.exit?.();
    document.body.style.overflow = o && o !== "customise" ? "hidden" : "";
  }
  function onRoute(route) { showView(route); showOverlay(route); BM.shell.update(route); }

  document.addEventListener("keydown", e => { if (e.key === "Escape" && BM.router.route.overlay && !document.querySelector(".menu")) BM.router.closeOverlay(); });
  $("#scrim").addEventListener("click", () => BM.router.closeOverlay());
  BM.on("route", onRoute);
  BM.on("session-expired", () => BM.shell.expired());

  async function boot() {
    await BM.settings.applyAppearance().catch(() => {});
    BM.ui.initTips();
    BM.charts.start();
    BM.shell.init(); BM.home.init(views.home); BM.project.init(views.project); BM.settings.init(); BM.sheets.init();
    BM.store.connect();
    BM.store.loadUi().catch(() => {});
    BM.store.loadCatalog().catch(() => {});
    BM.store.loadSession();
    onRoute(BM.router.route);
  }
  boot();
})();
