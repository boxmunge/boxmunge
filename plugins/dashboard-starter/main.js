/* SPDX-License-Identifier: Apache-2.0 */
/* Boot and routing: wires the store to the screens and overlays. Screens own their own DOM. */
"use strict";
(() => {
  const {$} = BM.ui;
  const pages = {home: $("#v-home"), project: $("#v-project"), view: $("#v-view")};
  let shown = null;    // "home", "p:<project>" or "v:<view>"

  const keyOf = route => route.project ? "p:" + route.project : route.view ? "v:" + route.view : "home";
  const owner = key => key === "home" ? BM.home : key.startsWith("p:") ? BM.project : BM.views;
  function showView(route) {
    const key = keyOf(route);
    if (shown === key) return;
    const t0 = performance.now();
    if (shown !== null) owner(shown).hide();
    shown = key;
    pages.home.hidden = key !== "home"; pages.project.hidden = !route.project; pages.view.hidden = !route.view;
    if (route.project) BM.project.show(route.project); else if (route.view) BM.views.show(route.view); else BM.home.show();
    window.scrollTo(0, 0);
    document.title = route.project ? `${route.project} · boxmunge` : route.view ? `${BM.views.titleOf(route.view)} · boxmunge` : "boxmunge";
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
    BM.shell.init(); BM.home.init(pages.home); BM.project.init(pages.project); BM.views.init(pages.view); BM.settings.init(); BM.sheets.init();
    BM.store.connect();
    BM.store.loadUi().catch(() => {});
    BM.store.loadCatalog().catch(() => {});
    BM.store.loadSession();
    onRoute(BM.router.route);
  }
  boot();
})();
