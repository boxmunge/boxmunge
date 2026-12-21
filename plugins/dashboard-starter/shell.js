/* SPDX-License-Identifier: Apache-2.0 */
/* The shell: rail nav, crumbs, live button, job pill, banner and the account button.
   It patches itself in place on store events; screens own everything inside .wrap. */
"use strict";
(() => {
  const {esc, ic, tip} = BM.ui;

  /* ---------- pure logic (tests/starter_settings_shell.cjs) ---------- */
  const LIVE = {
    live: ["Live", "Updates every 2 s. Click to pause the charts."],
    paused: ["Paused", "Charts are paused. Click to resume."],
    connecting: ["Connecting", "Reaching the box for live updates."],
    off: ["Offline", "Live updates stopped. Retrying every few seconds."],
    stale: ["Delayed", "Some box data may be out of date."],
  };
  const SECTION = {status: "Projects", health: "Box checks", jobs: "Jobs"};
  /** What the live button shows for the stream state, the owner's pause, and the sections the box
      says may be out of date ([{section, reason}]): old data is never shown as current. */
  function liveView(streamState, paused, stale = []) {
    const state = streamState === "off" ? "off" : paused ? "paused" : streamState !== "live" ? "connecting"
      : stale.length ? "stale" : "live";
    const [label, text] = LIVE[state];
    const why = state === "stale" ? stale.map(s => `${SECTION[s.section] || s.section}: ${s.reason}`).join(" ") : "";
    return {state, label, tip: why ? `${text} ${why}` : text};
  }
  /** Running and queued jobs: the snapshot's plus the ones this browser tracks, newest first, one per id. */
  function activeJobs(snapJobs, tracked) {
    const rows = [...(snapJobs?.jobs || [])];
    // BM.actions.jobs maps id -> {job, ...}; plain job lists work too.
    if (tracked) for (const e of typeof tracked.values === "function" && !Array.isArray(tracked) ? tracked.values() : tracked) rows.push(e?.job || e);
    const byId = new Map();
    // Short jobs report on their own button; the pill is for jobs running longer than 3 s.
    const long = j => { const t = Date.parse(j.started_at || j.created_at || ""); return !Number.isFinite(t) || Date.now() - t > 3000; };
    for (const j of rows) if (j && (j.state === "running" || j.state === "queued") && long(j)) byId.set(j.id ?? byId.size, j);
    return [...byId.values()].sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")));
  }
  /** The pill: spinner + title for one job, a count for several. */
  function pillView(jobs) {
    if (!jobs.length) return null;
    if (jobs.length === 1) return {title: BM.words.jobTitle(jobs[0]), tip: "Show progress", job: jobs[0].id || null};
    const running = jobs.filter(j => j.state === "running").length;
    return {title: `${jobs.length} jobs ${running ? "running" : "queued"}`, tip: jobs.map(j => BM.words.jobTitle(j)).join(". "), job: null};
  }
  /** The most urgent need per project (needs() is sorted most urgent first). */
  function needByProject(needs) {
    const out = new Map();
    for (const n of needs) if (n.project && !out.has(n.project)) out.set(n.project, n);
    return out;
  }
  /** `box` is true while the Box page itself is shown (no project, no view). */
  function railMarkup(rows, needs, current, box = !current) {
    const need = needByProject(needs);
    return `<a href="#/"${box ? ' aria-current="page"' : ""}>${ic("tiles")}<span class="grow">Box</span></a>` +
      (rows.length ? `<div class="nav-h">Projects</div>` : "") +
      rows.map(r => {
        const s = BM.store.projectState(r), n = need.get(r.project);
        return `<a href="${esc(BM.router.href(r.project))}"${current === r.project ? ' aria-current="page"' : ""}${tip(n ? n.title : s.tip, s.label)}>` +
          `<span class="dot c-${s.tone}"></span><span class="grow">${esc(r.project)}</span>` +
          (n ? `<span class="k c-${n.tone}">${ic(n.icon, "sm")}</span>` : "") + `</a>`;
      }).join("");
  }
  /** The box's name from a host: a leading dashboard-style label is dropped
      ("dashboard.vps-01.example.com" -> "vps-01.example.com"); any other host and IPs stay as they are. */
  function boxNameOf(host) {
    const h = String(host || "").toLowerCase();
    if (!h || /^[\d.]+$|:/.test(h)) return h;
    const labels = h.split(".");
    return labels.length >= 3 && UI_LABEL.test(labels[0]) ? labels.slice(1).join(".") : h;
  }
  const UI_LABEL = /^(dashboard|dash|ui|admin|boxmunge|status)$/;
  // No adapter route carries the box hostname (platform.info is not relayed): the session's host, else this page's.
  const boxName = () => boxNameOf(BM.store.session?.host || location.hostname);
  /** Box, Box / project, or Box / view title. */
  function crumbsMarkup(project, view) {
    const name = project || view;
    return name ? `<a class="home-link" href="#/">Box</a><span class="home-link t3" aria-hidden="true">/</span><b>${esc(name)}</b>` : "<b>Box</b>";
  }

  /* ---------- DOM ---------- */
  const el = {};
  let route = {project: null}, paused = false, expired = false, liveDetail = "";
  const showSystem = () => !!BM.settings?.prefs?.().system;

  function rail() {
    BM.ui.patch(el.nav, railMarkup(BM.store.projects(showSystem()), BM.store.snap.status ? BM.words.needs(BM.store.snap) : [], route.project, !route.project && !route.view));
  }
  function host() {
    const h = boxName();
    if (el.host.textContent !== h) el.host.textContent = h;
    const s = BM.store.session;
    el.who.textContent = expired ? "Signed out" : s?.preview ? "Preview" : s?.test_mode ? "Test mode" : s ? "Signed in" : "Not signed in";
  }
  function live() {
    const v = liveView(BM.store.live, paused, BM.store.snap.stale);
    // The top bar is glass: write only what changed, so an unchanged snapshot repaints nothing.
    const set = (k, val) => { if (el.live.getAttribute(k) !== val) el.live.setAttribute(k, val); };
    set("data-state", v.state); set("aria-pressed", String(paused));
    const label = el.live.querySelector("span");
    if (label.textContent !== v.label) label.textContent = v.label;
    if (el.live.getAttribute("data-tip") !== v.tip) { set("data-tip", v.tip); BM.ui.refreshTip(el.live); }
    set("aria-label", `${v.label}. ${v.tip}`);
  }
  function pill() {
    const v = pillView(activeJobs(BM.store.snap.jobs, BM.actions?.jobs));
    el.pill.hidden = !v; if (!v) return;
    BM.ui.patch(el.pill, `<span class="spin" aria-hidden="true"></span><span class="pt">${esc(v.title)}</span>`);
    el.pill.dataset.job = v.job || "";
    el.pill.setAttribute("data-tip", v.tip); el.pill.setAttribute("aria-label", `${v.title}. ${v.tip}`);
  }
  function banner() {
    let markup = "";
    if (expired) markup = `<span class="c-warn">${ic("lock")}</span><span class="grow">Your sign-in ended.</span>` +
      `<a class="btn sm primary" href="${esc("/" + location.search + location.hash)}">Sign in</a>`;
    else if (BM.store.live === "off") markup = `<span class="c-warn">${ic("unplug")}</span><span class="grow">Live updates stopped. ${esc(BM.words.say(liveDetail, ""))}</span>` +
      `<button class="btn sm" type="button" data-reconnect>${ic("refresh", "sm")}Retry</button>`;
    el.banner.hidden = !markup;
    BM.ui.patch(el.banner, markup);
  }
  const openSettings = () => { const r = BM.router.route; BM.router.go(r.project, "settings", null, r.view); };

  function init() {
    const $ = BM.ui.$;
    Object.assign(el, {nav: $("#rail-nav"), host: $("#rail-host"), who: $("#rail-who"), crumbs: $("#crumbs"),
      live: $("#live"), pill: $("#jobpill"), banner: $("#banner")});
    el.live.addEventListener("click", () => {
      if (BM.store.live === "off") { BM.store.connect(); return; }
      paused = !paused; BM.charts.setLive(!paused); live();
    });
    el.pill.addEventListener("click", () => {
      const r = BM.router.route;
      if (el.pill.dataset.job) BM.router.go(r.project, "job", el.pill.dataset.job, r.view); else BM.router.go(r.project, "jobs", null, r.view);
    });
    el.banner.addEventListener("click", e => { if (e.target.closest("[data-reconnect]")) BM.store.connect(); });
    $("#rail-account").addEventListener("click", openSettings);
    $("#open-settings").addEventListener("click", openSettings);
    BM.on("snapshot", () => { rail(); pill(); live(); });
    BM.on("job", pill);
    BM.on("prefs", rail);
    BM.on("views", () => crumbs());
    BM.on("live", d => { liveDetail = d?.detail || ""; live(); banner(); });
    // The live dot's halo flips with each sample: a beat that only shows real data arriving,
    // drawn in the frame the charts already take (an endless CSS pulse repaints the glass bar every frame).
    BM.on("metrics", () => { if (!document.hidden) el.live.toggleAttribute("data-beat"); });
    BM.on("session", () => { if (BM.store.session) expired = false; host(); banner(); });
    BM.store.loadUi().then(host, () => {});
    rail(); host(); live(); pill(); banner();
  }
  const crumbs = () => BM.ui.patch(el.crumbs, crumbsMarkup(route.project, route.view && BM.views.titleOf(route.view)));
  function update(next) {
    route = next;
    crumbs(); rail();
  }
  function markExpired() { expired = true; host(); banner(); }

  BM.shell = {init, update, expired: markExpired, boxName, logic: {boxNameOf, liveView, activeJobs, pillView, needByProject, railMarkup, crumbsMarkup}};
})();
