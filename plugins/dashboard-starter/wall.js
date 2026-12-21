/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
(() => {
  const $ = id => document.getElementById(id), root = $("wall"), grid = $("wall-grid");
  const allowed = new Set(["stat", "sparkline", "heading", "health-strip", "table", "timeline", "status-grid", "chart", "feed", "donut"]);
  const builtin = new Set(["graphite", "fathom", "sodium", "phosphor"]);
  let stopped = false, poll = null, themeLink = null, activeTheme = null, lastUpdate = null, failures = 0, pollFailed = false;
  const controllers = new Set();
  const ended = "This status screen was turned off by the owner.";
  const fixed = message => Object.assign(new Error(message), {retry: false});
  function stop(expired = false, lost = false) {
    stopped = true; clearTimeout(poll); poll = null;
    for (const controller of controllers) controller.abort();
    grid.replaceChildren(); grid.setAttribute("aria-busy", "false");
    $("wall-state").hidden = false;
    $("wall-state").textContent = lost ? "This status screen lost contact with the box. Reload to try again." : expired ? "This status screen has expired. Ask the owner to create a new one from the dashboard." : ended;
    $("wall-freshness").textContent = ""; $("wall-expiry").hidden = true;
  }
  // Longer than the starter's own 15 s wait for a busy read lane, so a queued read is answered, not abandoned.
  const READ_DEADLINE = 20000;
  const MIN_POLL_GAP = 5000; // a slow poll never starts the next one sooner than this
  // A transient failure is retried quietly; the owner's message appears only for a failure that cannot recover.
  const quiet = error => error.retry === false || error.say ? error.message : "Updating…";
  async function read(path) {
    if (stopped) throw new Error(ended);
    const controller = new AbortController(); controllers.add(controller);
    const deadline = setTimeout(() => controller.abort(), READ_DEADLINE);
    try {
      const response = await fetch(path, {cache: "no-store", redirect: "error", signal: controller.signal});
      // The gate owns cookie handling and returns HTML for ended screens.
      if ([401, 410].includes(response.status)) {
        stop(response.status === 410); throw new Error(ended);
      }
      let value;
      try { value = JSON.parse(await response.text()); }
      catch {
        // Only the gate answers 403 with a non-JSON body, and it means the screen has ended.
        if (response.status === 403) { stop(); throw new Error(ended); }
        // An empty 502/503/504 comes from the proxy while the dashboard restarts; polling retries.
        if ([502, 503, 504].includes(response.status)) throw Object.assign(new Error("The dashboard is restarting. This status screen retries shortly."), {say: true});
        throw new Error("Cannot update this status screen. The box returned an unreadable response.");
      }
      if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Cannot update this status screen. The box returned an unreadable response.");
      const code = value.error?.code || "";
      if (["wall_ended", "wall_expired", "screen_ended", "screen_expired"].includes(code)) {
        stop(code.endsWith("expired")); throw new Error(ended);
      }
      if (!response.ok || value.ok === false) {
        const error = new Error(value.error?.message || "Cannot update this status screen.");
        // A JSON 403 (screen_refused) is shown on its panel and never ends the screen.
        error.retry = response.status >= 500; throw error;
      }
      return value.data;
    } finally { clearTimeout(deadline); controllers.delete(controller); }
  }
  function theme(appearance) {
    const name = appearance?.theme || "graphite";
    if (!/^[a-z][a-z0-9-]{1,31}$/.test(name)) throw fixed("This status screen has an invalid theme selection.");
    root.dataset.mode = ["dark", "light", "auto"].includes(appearance?.mode) ? appearance.mode : "dark";
    if (activeTheme === name) return;
    activeTheme = name; themeLink?.remove(); themeLink = null;
    root.dataset.theme = builtin.has(name) ? name : "graphite";
    $("wall-theme-state").hidden = true;
    if (!builtin.has(name)) {
      const link = document.createElement("link"); themeLink = link;
      link.rel = "stylesheet"; link.href = "/wall/theme/" + name + ".css";
      link.onload = () => { if (!stopped && themeLink === link) root.dataset.theme = name; };
      link.onerror = () => {
        if (stopped || themeLink !== link) return;
        link.remove(); themeLink = null; activeTheme = null; root.dataset.theme = "graphite";
        $("wall-theme-state").hidden = false;
        $("wall-theme-state").textContent = "This status screen could not load its theme. Showing the default theme.";
      };
      document.head.append(link);
    }
  }
  function expiry(value) {
    const date = new Date(value), remaining = date.valueOf() - Date.now();
    if (!value || !Number.isFinite(remaining)) throw fixed("This status screen did not receive its expiry date.");
    $("wall-expiry").hidden = remaining > 7 * 86400000;
    $("wall-expiry").textContent = `This status screen stops on ${date.toLocaleDateString(undefined, {year: "numeric", month: "long", day: "numeric"})}. Extend it from the dashboard.`;
  }
  function passive(body) {
    for (const element of body.querySelectorAll("button,a,input,select,textarea,summary")) {
      element.replaceWith(BM.protectedText("span", element.textContent, element.className || ""));
    }
    for (const element of body.querySelectorAll("details")) element.replaceWith(...element.childNodes);
  }
  function appValue(value, panel) {
    const rows = value.rows || [];
    if (panel.type === "table" || panel.type === "feed") return {data: rows, panel: {...panel, show: undefined}};
    const field = panel.show;
    const selected = rows.map(row => row[field]);
    return {data: ["chart", "sparkline"].includes(panel.type) ? selected : selected[0], panel: {...panel, show: undefined}};
  }
  function shell(spec) {
    if (!/^[a-z][a-z0-9_-]{0,62}$/.test(spec.id)) throw fixed("This status screen has an invalid panel identifier.");
    const at = spec.at;
    const valid = at && [at.x, at.y, at.w, at.h].every(Number.isSafeInteger) && at.x >= 0 && at.y >= 0 && at.y <= 255 &&
      at.w >= 1 && at.h >= 1 && at.h <= 64 && at.x + at.w <= Number(grid.dataset.columns);
    const article = BM.node("article", undefined, "bm-panel"), head = BM.node("div", undefined, "bm-panel__head");
    article.dataset.panelId = spec.id;
    if (valid) article.style.gridColumn = `${spec.at.x + 1} / span ${spec.at.w}`;
    if (valid) article.style.gridRow = `${spec.at.y + 1} / span ${spec.at.h}`;
    head.append(BM.node("h2", spec.title, "bm-panel__title"));
    const fresh = BM.node("p", "", "bm-panel__freshness"); head.append(fresh);
    const body = BM.node("div", undefined, "bm-panel__body");
    article.append(head, body); return {article, body, fresh, valid};
  }
  async function render(spec, slot, previous) {
    const {article, body, fresh} = slot;
    try {
      if (!slot.valid) throw fixed("This panel has an invalid layout position. Ask the owner to repair the layout.");
      if (spec.type === "action") {
        body.append(BM.protectedText("p", "Run this from the dashboard.", "bm-small"));
      } else {
        if (!allowed.has(spec.type)) throw fixed("This panel type is not shown on a status screen.");
        const value = await read("/api/wall/panel/" + spec.id);
        if (stopped) return;
        const adapted = Array.isArray(value.rows) ? appValue(value, spec) : {data: value, panel: spec};
        const node = (tag, text, cls) => BM.node(tag === "button" ? "span" : tag, text, cls);
        const protectedText = (tag, text, cls) => BM.protectedText(tag === "button" ? "span" : tag, text, cls);
        await BM.types.get(spec.type).render(body, adapted.data, adapted.panel, {node, protectedText, current: () => !stopped,
          project: undefined, events: spec.type === "feed" ? value.rows || [] : []});
        if (value.notice) body.append(BM.protectedText("p", value.notice, "bm-small"));
        passive(body);
        // These owner-view rows refer to fields deliberately absent from the
        // screen projection. Keep only the status and timing the screen knows.
        if (spec.type === "health-strip") {
          const line = body.querySelector(".bm-small");
          if (line) line.textContent = `${value.checks?.length || 0} checks reported.`;
        }
        if (spec.type === "status-grid") for (const line of body.querySelectorAll(".bm-tile__row")) line.remove();
      }
      if (stopped) return;
      article.dataset.updatedAt = String(Date.now()); fresh.textContent = "Updated just now";
    } catch (error) {
      if (stopped) return;
      if (error.retry !== false) pollFailed = true;
      const old = previous.get(spec.id);
      if (old && old.dataset.binding === article.dataset.binding && old.dataset.updatedAt) {
        const oldBody = old.querySelector(".bm-panel__body");
        if (oldBody) body.replaceChildren(...oldBody.childNodes);
        article.dataset.updatedAt = old.dataset.updatedAt;
        const seconds = Math.max(0, Math.floor((Date.now() - Number(old.dataset.updatedAt)) / 1000));
        fresh.textContent = `Stale · updated ${seconds} s ago. ${quiet(error)}`;
        article.dataset.state = "stale";
      } else {
        article.dataset.state = "broken"; body.replaceChildren(BM.protectedText("p", quiet(error), error.retry === false ? "bm-broken" : "bm-small"));
      }
    }
  }
  async function refresh() {
    if (stopped) return;
    const started = Date.now(); pollFailed = false;
    grid.setAttribute("aria-busy", "true");
    try {
      const value = await read("/api/wall/layout");
      if (stopped) return;
      theme(value.appearance); expiry(value.expires);
      const record = value.layout;
      if (!record || record.error || !record.document) throw fixed(record?.error || "This status screen's layout was removed. Choose a layout from the dashboard.");
      const doc = record.document;
      $("wall-title").textContent = doc.title; document.title = `${doc.title} · Status screen`;
      if (!Number.isSafeInteger(doc.grid?.columns) || doc.grid.columns < 1 || doc.grid.columns > 12)
        throw fixed("This status screen has an invalid layout grid. Ask the owner to repair the layout.");
      grid.dataset.columns = String(doc.grid.columns);
      grid.style.gridTemplateColumns = `repeat(${doc.grid.columns}, minmax(0, 1fr))`;
      grid.dataset.density = doc.grid.density;
      const previous = new Map(Array.from(grid.childNodes).map(panel => [panel.dataset.panelId, panel]));
      const work = [...doc.panels].sort((a, b) => a.at?.y - b.at?.y || a.at?.x - b.at?.x).map(spec => {
        const slot = shell(spec); slot.article.dataset.binding = JSON.stringify(spec); return {spec, slot};
      });
      grid.replaceChildren(...work.map(item => item.slot.article));
      // Match the starter read lane: only two reads in flight, with no queued
      // work surviving an ended response.
      let index = 0;
      const worker = async () => { while (!stopped && index < work.length) { const {spec, slot} = work[index++]; await render(spec, slot, previous); } };
      await Promise.all([worker(), worker()]);
      if (!stopped && !pollFailed) {
        lastUpdate = Date.now(); $("wall-state").hidden = true;
        $("wall-freshness").textContent = "Updated just now";
      }
    } catch (error) {
      if (error.retry !== false) pollFailed = true;
      if (!stopped) {
        $("wall-state").hidden = false; $("wall-state").textContent = quiet(error);
        const age = lastUpdate ? Math.max(0, Math.floor((Date.now() - lastUpdate) / 1000)) : null;
        $("wall-freshness").textContent = age === null ? "Waiting for an update" : `Stale · updated ${age} s ago`;
        for (const panel of grid.childNodes) panel.dataset.state = "stale";
      }
    } finally {
      grid.setAttribute("aria-busy", "false");
      failures = pollFailed ? failures + 1 : 0;
      if (!stopped && failures >= 5) stop(false, true);
      if (!stopped) poll = setTimeout(refresh, Math.max(MIN_POLL_GAP, Math.min(240000, 15000 * 2 ** failures * (0.9 + 0.2 * Math.random())) - (Date.now() - started)));
    }
  }
  refresh();
})();
