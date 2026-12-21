/* SPDX-License-Identifier: Apache-2.0 */
/* The Project screen: header with the grouped action bar, the why-it-needs-you line, live CPU and
   memory, App (appdata.js), Releases, Backups, Vulnerabilities, Activity, and the logs sheet body.
   One DOM root per project is kept, so switching back is instant; sections patch in place. */
"use strict";
(() => {
  const {$, esc, ic, tip, when, patch} = BM.ui;
  const {abs, ago, bytes, pct, humanise, time} = BM.fmt;
  const {q} = BM.http;
  const NO_ACCESS = "Needs access: Settings → Access";
  const PK_NOTE = "Asks for your passkey.";
  const paths = {
    project: p => q("/api/project", {project: p}),
    backups: p => q("/api/backups", {project: p}),
    security: p => q("/api/security", {project: p}),
    logs: (p, service) => q("/api/logs", {project: p, service, tail: 200}),
  };

  /* ---------- pure derivations (tested in tests/starter_project.cjs) ---------- */
  /** A release ref's own timestamp ("shop-2026-12-18T220237"), or NaN. */
  function refTime(ref) {
    const m = /(\d{4})-(\d\d)-(\d\d)T(\d\d)(\d\d)(\d\d)/.exec(String(ref || ""));
    return m ? Date.UTC(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6]) : NaN;
  }
  /** Who asked, in owner words; null when the platform did not attribute the release. */
  function byWords(by) {
    const m = /^(operator|agent|plugin|timer|assistant|gate):?(.*)$/.exec(by || "");
    if (!m) return by || null;
    const name = m[2].replace(/^mcp\((.*)\)$/, "$1");
    if (m[1] === "timer") return /update/.test(name) ? "automatic (update)" : "automatic";
    return {operator: "the owner", agent: name === "mcp-serve" ? "an agent" : `agent ${name}`, plugin: `plugin ${name}`, assistant: "the assistant", gate: "the gate"}[m[1]];
  }
  /** Change text, short commit and how the release went, from the release's own record (`meta`) or any of the usual field names. */
  function notes(h) {
    const m = h.meta || {};
    const change = [m.change, h.change, h.message, h.summary, h.title].find(v => typeof v === "string" && v.trim());
    const commit = [m.commit, h.commit, h.git_sha, h.sha, h.git_commit].find(v => typeof v === "string" && v.trim());
    return {change: change ? change.trim().split("\n")[0] : null, commit: commit ? commit.trim().slice(0, 7) : null,
      by: byWords(m.by), via: m.via || null, failed: m.outcome === "failed", took: Number.isFinite(m.duration_s) ? m.duration_s : null};
  }
  /** A public host for the site link, from any host-like field; null when there is none. */
  function siteHost(...srcs) {
    for (const o of srcs) for (const k of ["domain", "hostname", "public_address", "host", "domains", "hosts"]) {
      const v = Array.isArray(o?.[k]) ? o[k][0] : o?.[k];
      const h = typeof v === "string" ? v.trim().replace(/^https?:\/\//, "").replace(/\/.*$/, "") : "";
      if (/^[a-z0-9.-]+\.[a-z]{2,}(:\d+)?$/i.test(h)) return h;
    }
    return null;
  }
  /** A release ref for display: a full git SHA shortens to 7 characters, anything else shows as recorded. */
  const refLabel = ref => /^[0-9a-f]{40}$/i.test(ref) ? ref.slice(0, 7) : String(ref);
  /** Releases newest first: staged, live, then older ones. Only the previous release can be rolled back to. */
  function releaseRows(p) {
    const rows = [], dep = p?.deploy || {}, stg = p?.staging;
    if (stg?.active && stg.ref) rows.push({ref: stg.ref, at: refTime(stg.ref), state: "staged", ready: stg.state === "ready"});
    if (dep.current_ref) rows.push({ref: dep.current_ref, at: time(dep.deployed_at), state: "live", ...notes(dep)});
    const old = (dep.history || []).filter(h => h?.ref && h.ref !== dep.current_ref)
      .map(h => ({ref: h.ref, at: time(h.deployed_at), state: "old", ...notes(h)}))
      .sort((a, b) => (b.at || 0) - (a.at || 0));
    old.forEach((r, i) => { r.rollback = i === 0; });
    return rows.concat(old);
  }
  /** Backups newest first, in owner words. */
  function backupRows(list) {
    return (list?.snapshots || []).filter(s => s?.name).map(s => ({
      name: s.name, at: time(s.taken_at), kind: BM.words.backupKind(s.kind), size: s.size == null ? null : bytes(s.size),
      status: s.status === "unsigned" ? null : BM.words.backupStatus(s.status), unsigned: s.status === "unsigned",
      restorable: s.status === "signed" || s.status === "adopted",
    })).sort((a, b) => (b.at || 0) - (a.at || 0));
  }
  /** "Failing" when the newest backup job for the project failed after the newest snapshot. */
  function backupHealth(rows, jobs, project) {
    const job = (jobs || []).filter(j => j.project === project && j.action === "project.backup")
      .sort((a, b) => time(b.created_at) - time(a.created_at))[0];
    const latest = rows[0]?.at;
    if (job?.state === "failed" && !(latest > time(job.finished_at || job.created_at))) return {failing: true, job};
    return {failing: false, latest};
  }
  const jobsFor = (snap, project) => (snap?.jobs?.jobs || []).filter(j => j.project === project)
    .sort((a, b) => time(b.created_at) - time(a.created_at)).slice(0, 5);

  /* ---------- action buttons ---------- */
  function actSpec(name, project) {
    const w = BM.words.action(name, BM.store.entry(name));
    return {...w, allowed: BM.store.can(name, project)};
  }
  /** An action button; refused ones are disabled with the access tooltip, never silently absent. */
  function actBtn(name, project, {cls = "btn ibtn", text = false, why = "", attrs = "", label, icon, help} = {}) {
    const a = actSpec(name, project), l = label || a.label;
    const off = !a.allowed ? NO_ACCESS : why;
    const tipText = [help ?? a.help, a.passkey ? PK_NOTE : "", off].filter(Boolean).join(" ");
    return `<button class="${cls}${a.passkey ? " pk" : ""}" type="button" data-act="${esc(name)}" aria-label="${esc(l)}"${off ? ` aria-disabled="true"` : ""}${tip(tipText, l)}${attrs}>${ic(icon || a.icon, cls.includes(" sm") ? "sm" : "")}${text ? esc(l) : ""}</button>`;
  }
  const paused = st => ["paused", "awaiting_deploy", "pause_incomplete"].includes(st);

  /* ---------- per-project roots ---------- */
  const roots = new Map();
  let host = null, current = null, menu = null;
  const busy = name => !!BM.actions?.busy?.(name);

  function build(name) {
    const root = document.createElement("div");
    root.className = "proj"; root.dataset.project = name;
    root.innerHTML = `
      <header class="phead"><div class="id" data-part="id"></div><div class="acts"><div class="bar" role="toolbar" aria-label="Project actions" data-part="bar"></div></div></header>
      <div data-part="why"></div>
      <div class="jobslot" data-part="job"></div>
      <section class="sec" aria-label="Resources">
        <div class="sec-h"><h2>Live</h2><span class="meta" data-part="livemeta"></span></div>
        <div class="panel"><div class="strip two">
          <div class="cell"><div class="cell-h"><span class="lbl"${tip("Share of the whole box")}>CPU</span><span class="val" data-read="cpu"></span></div><canvas data-group="proj" aria-label="CPU, last 15 minutes"></canvas></div>
          <div class="cell"><div class="cell-h"><span class="lbl" data-part="memlbl">Memory</span><span class="val" data-read="mem"></span></div><canvas data-group="proj" aria-label="Memory, last 15 minutes"></canvas></div>
        </div><div class="stg-live" data-part="stg" hidden><div class="stg-h"${tip("The staged release, on the staging address. Not live.")}>Staging</div><div class="strip two">
          <div class="cell"><div class="cell-h"><span class="lbl">CPU</span><span class="val" data-read="stg-cpu"></span></div><canvas data-env="staging" data-group="proj" aria-label="Staging CPU, last 15 minutes"></canvas></div>
          <div class="cell"><div class="cell-h"><span class="lbl">Memory</span><span class="val" data-read="stg-mem"></span></div><canvas data-env="staging" data-group="proj" aria-label="Staging memory, last 15 minutes"></canvas></div>
        </div></div><div class="strip-f" data-group="proj"><span>15 min ago</span><span class="t">now</span></div></div>
      </section>
      <section class="sec" aria-label="App" data-part="app"></section>
      <div class="pgrid">
        <div class="col">
          <section class="sec" aria-label="Releases"><div class="sec-h"><h2>Releases</h2></div><div data-part="rel"></div></section>
        </div>
        <div class="col">
          <section class="sec" aria-label="Backups"><div class="sec-h"><h2>Backups</h2><span class="meta" data-part="bkmeta"></span></div><div data-part="bk"></div></section>
          <section class="sec" aria-label="Vulnerabilities" data-part="vuln" hidden></section>
          <section class="sec" aria-label="Project activity"><div class="sec-h"><h2>Activity</h2></div><div class="panel rows" data-part="act"></div></section>
        </div>
      </div>`;
    const part = k => root.querySelector(`[data-part="${k}"]`);
    const r = {name, root, part, proj: null, projErr: null, backups: null, bkErr: null, sec: null, secErr: null};
    r.app = BM.appdata.section(name, part("app"), {visible: () => current === name && !document.hidden});
    mountCharts(r);
    root.addEventListener("click", e => onClick(r, e));
    roots.set(name, r);
    host.append(root);
    return r;
  }
  function metricsOf(name) { return BM.store.metrics.projects.get(name); }
  /* States whose containers are stopped (same rule as the Box list); "—" and a flat line, never a dim figure. */
  let FLAT = null;
  /** The shared Box rule (BM.words.running): {live, tip}. */
  const runState = name => BM.words.running(BM.store.project(name)?.status, metricsOf(name) || null);
  function stopped(name) { return !runState(name).live; }
  function mountCharts(r) {
    const [cpu, mem] = r.root.querySelectorAll(".panel > .strip canvas"), m = () => metricsOf(r.name);
    FLAT ||= new Array(BM.store.metrics.N).fill(0);
    const pick = k => () => stopped(r.name) ? FLAT : m()?.[k];
    BM.charts.mount(cpu, {kind: "strip", group: "proj", series: [pick("cpu")], color: ["series-1"], floor: 5, dim: () => stopped(r.name)});
    BM.charts.mount(mem, {kind: "strip", group: "proj", series: [pick("mem")], color: ["series-2"], floor: 64e6, dim: () => stopped(r.name),
      limit: () => m()?.memLimit ?? null});
    const fmtUnit = (v, f) => { if (v == null) return `—`; const [n, u] = f(v).split(" "); return `${esc(n)}<small>${esc(u ?? "")}</small>`; };
    const unit = (v, f) => stopped(r.name) ? `—` : fmtUnit(v, f);
    BM.charts.readout(r.root.querySelector('[data-read="cpu"]'), {group: "proj", series: [() => m()?.cpu], format: ([v]) => unit(v, x => pct(x).replace("%", " %"))});
    BM.charts.readout(r.root.querySelector('[data-read="mem"]'), {group: "proj", series: [() => m()?.mem], format: ([v]) => unit(v, x => bytes(x))});
    // Staging's own line: drawn only while its containers run (the section is hidden otherwise).
    const [scpu, smem] = r.root.querySelectorAll('canvas[data-env="staging"]'), s = () => m()?.staging;
    const off = () => !runState(r.name).staging, sunit = (v, f) => off() ? `—` : fmtUnit(v, f);
    BM.charts.mount(scpu, {kind: "strip", group: "proj", series: [() => off() ? FLAT : s()?.cpu], color: ["series-1"], floor: 5, dim: off});
    BM.charts.mount(smem, {kind: "strip", group: "proj", series: [() => off() ? FLAT : s()?.mem], color: ["series-2"], floor: 64e6, dim: off});
    BM.charts.readout(r.root.querySelector('[data-read="stg-cpu"]'), {group: "proj", series: [() => s()?.cpu], format: ([v]) => sunit(v, x => pct(x).replace("%", " %"))});
    BM.charts.readout(r.root.querySelector('[data-read="stg-mem"]'), {group: "proj", series: [() => s()?.mem], format: ([v]) => sunit(v, x => bytes(x))});
  }

  /* ---------- section renderers ---------- */
  function stateOf(r) {
    const row = BM.store.project(r.name);
    if (row?.status) return BM.store.projectState(row);
    const key = r.proj ? (r.proj.lifecycle === "running" ? r.proj.health?.status : r.proj.lifecycle) : null;
    return BM.words.state(key || "unknown");
  }
  function drawHead(r) {
    const s = stateOf(r), p = r.proj, row = BM.store.project(r.name);
    const ref = p?.deploy?.current_ref, rt = refTime(ref), dep = p?.deploy?.deployed_at || row?.deployed_at;
    const addr = siteHost(p, row);
    const meta = [
      ref ? `<span${tip(`Release ${ref}`, "Live release")}>${ic("box", "sm")}${esc(Number.isFinite(rt) ? abs(rt) : "Live release")}</span>` : "",
      dep ? `<span${tip(abs(dep), "Deployed")}>${ic("upgrade", "sm")}${esc(ago(dep))}</span>` : (s.key === "pre_registered" ? `<span>${ic("upgrade", "sm")}Never deployed</span>` : ""),
      addr ? `<a class="site" href="https://${esc(addr)}" target="_blank" rel="noopener noreferrer"${tip("Open the site in a new tab")}>${ic("unplug", "sm")}${esc(addr)}</a>` : "",
    ].join("");
    patch(r.part("id"), `<h1>${esc(r.name)} <span class="st c-${s.tone}"${tip(s.tip)}>${esc(s.label)}</span></h1><div class="meta">${meta}</div>`);
    if (busy(r.name)) return;                       // keep a running button node (BM.actions owns it)
    const hasHistory = !!p?.deploy?.history?.length, nBk = r.backups?.snapshots?.length;
    const pauseAct = paused(s.key) ? "project.resume" : "project.pause", pauseBtn = actBtn(pauseAct, r.name);
    const viewOnly = ["project.deploy", "project.rollback", "project.backup", "project.restore", pauseAct].some(n => !BM.store.can(n, r.name));
    patch(r.part("bar"), [
      `<div class="seg">${actBtn("project.deploy", r.name)}${actBtn("project.rollback", r.name, {why: p && !hasHistory ? "No earlier release to go back to." : ""})}</div>`,
      `<div class="seg">${actBtn("project.backup", r.name, {why: p?.backup_available === false ? "Backups are off for this project." : ""})}${actBtn("project.restore", r.name, {icon: "restore", why: r.backups && !nBk ? "No backups yet." : r.backups && !backupRows(r.backups).some(b => b.restorable) ? "No verified backups. Unsigned ones restore only from the server." : ""})}</div>`,
      `<div class="seg">${pauseBtn}</div>`,
      `<div class="seg"><a class="btn ibtn" href="${esc(BM.router.href(r.name, "logs"))}" aria-label="Logs"${tip("Recent output from the app's containers.", "Logs")}>${ic("list")}</a>`
        + `<button class="btn ibtn" type="button" data-menu="more" aria-label="More" aria-haspopup="menu"${tip("Check for vulnerabilities, staged release", "More")}>${ic("more")}</button></div>`,
      viewOnly && BM.store.catalog ? allowLink(r.name, "View only · Allow actions ›") : "",
    ].join(""));
  }
  /** The one visible cue for grant-disabled actions: opens Settings at this project's Access row. */
  const allowLink = (name, text) => `<a class="allow" href="${esc(BM.router.href(name, "settings", "access"))}"${tip("This dashboard can view this project but not act on it.")}>${esc(text)}</a>`;
  function drawWhy(r) {
    if (busy(r.name) && r.part("why").querySelector(".busy")) return;
    const needs = BM.words.needs(BM.store.snap).filter(x => x.project === r.name).slice(0, 2);
    patch(r.part("why"), needs.map(n => {
      let fix = n.act === "project.deploy" ? actBtn(n.act, r.name, {cls: "btn sm", text: true, label: "Deploy fix", help: "Deploy a fixed release. The project comes back on its own once it is clean."})
        : n.act === "project.backup" ? actBtn(n.act, r.name, {cls: "btn sm", text: true, label: "Retry backup", icon: "refresh"}) : "";
      if (fix && !BM.store.can(n.act, r.name) && BM.store.catalog) fix = `<span class="fix">${fix}${allowLink(r.name, "Allow actions ›")}</span>`;
      return `<div class="alert c-${esc(n.tone)}" role="status">${ic(n.icon)}<span${tip(n.tip)}><b>${esc(n.title)}</b><span class="why">${esc(n.why)}</span></span>${fix}</div>`;
    }).join(""));
  }
  function drawLive(r) {
    const m = metricsOf(r.name), failed = BM.store.metrics.failed, rs = runState(r.name);
    const meta = failed ? `<span${tip(BM.words.say(failed))}>${ic("warn", "sm")}Charts stopped</span>`
      : !m ? `${ic("chart", "sm")}Waiting for data`
      : !rs.live && rs.staging ? `<span${tip(rs.tip)}>${ic("pause", "sm")}Only staging is running</span>`
      : !rs.live ? `<span${tip(rs.tip || "Nothing is running, so there is nothing to measure.")}>${ic("pause", "sm")}Not running</span>`
      : rs.still ? `<span${tip(rs.tip)}>${ic("warn", "sm")}Still running</span>`
      : `${ic("chart", "sm")}Last 15 min`;
    patch(r.part("livemeta"), meta);
    const stg = r.part("stg");
    if (stg.hidden === !!rs.staging) stg.hidden = !rs.staging;
    const lim = m?.memLimit;
    patch(r.part("memlbl"), lim ? `<span${tip(`Limit ${bytes(lim)}. The app restarts if it goes over.`)}>Memory</span>` : "Memory");
  }
  function problem(text, tone = "warn") { return `<div class="panel problem c-${tone}">${ic("warn")}<span class="grow">${esc(text)}</span></div>`; }
  const errText = e => e?.refused ? null : BM.words.say(e?.message, "Could not read this.");
  function drawReleases(r) {
    if (busy(r.name) && r.part("rel").querySelector(".busy")) return;
    if (!r.proj) {
      patch(r.part("rel"), r.projErr ? (r.projErr.refused ? `<div class="panel empty">No access ${allowLink(r.name, "Allow ›")}</div>` : problem(errText(r.projErr))) : `<div class="panel"><span class="skel"></span></div>`);
      return;
    }
    const rows = releaseRows(r.proj);
    if (!rows.length) { patch(r.part("rel"), `<div class="panel empty">Not deployed yet</div>`); return; }
    const hasChange = rows.some(x => x.change), hasCommit = rows.some(x => x.commit);
    const body = rows.map(x => {
      const tag = x.state === "live" ? ` <span class="tag c-ok"${tip("Serving traffic now")}>Live</span>`
        : x.state === "staged" ? ` <span class="tag c-info"${tip(x.ready ? "Built and tested on the staging address, not live yet." : "Still starting on the staging address.")}>Staged</span>` : "";
      const act = x.state === "staged" ? actBtn("project.promote", r.name, {cls: "btn sm primary", text: true, label: "Make live", why: x.ready ? "" : "Wait until the staged release is ready."})
        : x.rollback ? actBtn("project.rollback", r.name, {cls: "btn ibtn sm ghost", label: "Roll back to this", help: "Go back to this release. The current one is kept."}) : "";
      const known = Number.isFinite(x.at);
      const when = known ? `<span class="rel-when">${esc(abs(x.at))}</span> <span class="t3">${esc(ago(x.at))}</span>` : "–";
      const failed = x.failed ? ` <span class="tag c-warn"${tip("It started but did not pass its checks.")}>Failed checks</span>` : "";
      const how = [x.via === "rollback" ? "Rolled back" : x.via === "promote" ? "Promoted" : "", x.by ? `by ${x.by}` : "", x.took != null ? (x.took < 60 ? `${x.took} s` : `${Math.round(x.took / 60)} min`) : ""].filter(Boolean).join(" · ");
      const sub = how ? `<div class="rel-sub t3">${esc(how)}</div>` : "";
      const id = `<button class="ref mono t2" type="button" data-copy="${esc(x.ref)}"${tip(`Release ${x.ref}. Click to copy.`)}>${esc(refLabel(x.ref))}</button>`;
      const cols = (hasChange ? `<td data-l="">${esc(x.change || "")}</td>` : "") + (hasCommit ? `<td data-l="">${x.commit ? `<span class="mono t2">${esc(x.commit)}</span>` : ""}</td>` : "");
      return `<tr class="${x.state === "live" ? "live-row" : ""}"${act ? ` data-row-act` : ""}><td>${when}${tag}${failed}${sub}</td><td>${id}</td>${cols}<td class="act-c">${act}</td></tr>`;
    }).join("");
    const head = `<th>Released</th><th>Release</th>${hasChange ? "<th>Change</th>" : ""}${hasCommit ? "<th>Commit</th>" : ""}<th></th>`;
    patch(r.part("rel"), `<div class="panel"><table class="tbl"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`);
  }
  function drawBackups(r) {
    const rows = backupRows(r.backups), h = backupHealth(rows, BM.store.snap.jobs?.jobs, r.name);
    patch(r.part("bkmeta"), h.failing ? `<span class="c-warn st"${tip(BM.words.failure?.(h.job.error?.message, h.job.action)?.what || BM.words.say(h.job.error?.message, "The last backup failed."), "Failing")}>Failing</span>`
      : Number.isFinite(h.latest) ? `<span${tip(`Latest backup ${abs(h.latest)}`)}>${ic("check", "sm")}${esc(ago(h.latest))}</span>` : "");
    if (busy(r.name) && r.part("bk").querySelector(".busy")) return;
    if (!BM.store.catalog) { patch(r.part("bk"), `<div class="panel"><span class="skel"></span></div>`); return; }
    if (!BM.store.can("backups.list", r.name) || r.bkErr?.refused) { patch(r.part("bk"), `<div class="panel empty">No access ${allowLink(r.name, "Allow ›")}</div>`); return; }
    if (!r.backups) { patch(r.part("bk"), r.bkErr ? problem(errText(r.bkErr)) : `<div class="panel"><span class="skel"></span></div>`); return; }
    if (!rows.length) { patch(r.part("bk"), `<div class="panel empty">No backups yet</div>`); return; }
    const body = rows.slice(0, 8).map(b => `<tr data-row-act><td class="nw">${when(b.at)}</td><td data-l="">${esc(b.kind)}${b.status ? ` <span class="tag c-${b.status.tone}"${tip(b.status.tip)}>${esc(b.status.label)}</span>` : ""}</td>`
      + `<td class="r nw" data-l="">${esc(b.size ?? "–")}</td>`
      + `<td class="act-c">${actBtn("project.restore", r.name, {cls: "btn ibtn sm ghost", label: "Restore this", icon: "restore", help: "Restore this backup. A backup of now is taken first.", why: b.restorable ? "" : b.unsigned ? "Not signed by this box, so it restores only from the server." : "Its signature does not check out, so it restores only from the server.", attrs: ` data-snapshot="${esc(b.name)}"`})}</td></tr>`).join("");
    patch(r.part("bk"), `<div class="panel"><table class="tbl"><tbody>${body}</tbody></table></div>`);
  }
  function jobSub(j) {
    if (j.state === "failed") return BM.words.failure?.(j.error?.message, j.action)?.what || BM.words.say(j.error?.message, "It failed.");
    if (j.state === "running") return "Running";
    if (j.state === "queued") return "Waiting to start";
    return "";
  }
  function drawActivity(r) {
    const jobs = jobsFor(BM.store.snap, r.name);
    patch(r.part("act"), jobs.length ? jobs.map(j => {
      const tone = BM.words.JOB_TONE[j.state] || "stale", sub = jobSub(j);
      return `<a class="act c-${tone}" href="${esc(BM.router.href(r.name, "job", j.id))}">${ic(BM.words.JOB_ICON[j.state] || "stale")}<span>${esc(BM.words.jobTitle(j))}${sub ? `<span class="sub">${esc(sub)}</span>` : ""}</span>${when(j.finished_at || j.started_at || j.created_at)}</a>`;
    }).join("") : `<div class="empty">Nothing yet</div>`);
  }
  /* Vulnerabilities: only when root shares security.project with the dashboard for this project. */
  const AT_RISK = new Set(["quarantine", "still_running_at_risk"]);
  function vulnSummary(sec) {
    const f = sec?.findings || [], c = {risk: 0, waiting: 0, info: 0, handled: 0};
    for (const x of f) {
      if (AT_RISK.has(x.disposition)) c.risk++; else if (x.disposition === "awaiting_fix") c.waiting++;
      else if (x.disposition === "informational") c.info++; else c.handled++;
    }
    const top = f.filter(x => AT_RISK.has(x.disposition) || x.disposition === "awaiting_fix").slice(0, 3);
    return {c, top, total: f.length};
  }
  const secShared = name => !!BM.store.tier("security.project", name);
  function drawVuln(r) {
    const el = r.part("vuln"), on = secShared(r.name);
    el.hidden = !on; if (!on) return;
    let body;
    if (r.secErr) body = r.secErr.refused ? `<div class="panel empty"${tip("Root turned this view off.")}>Not shared</div>` : problem(errText(r.secErr));
    else if (!r.sec) body = `<div class="panel"><span class="skel"></span></div>`;
    else {
      const {c, top} = vulnSummary(r.sec);
      const tile = (l, n, tone, t) => `<div class="stat"${tip(t)}><div class="l">${l}</div><div class="n${n && tone ? ` c-${tone} tone` : ""}">${n}</div></div>`;
      body = `<div class="panel"><div class="stats">${tile("At risk", c.risk, "danger", "Exploitable flaws in running images.")}${tile("Awaiting fix", c.waiting, "warn", "No fixed version exists yet.")}${tile("Low risk", c.info, "", "Recorded, no action needed.")}</div>`
        + (top.length ? `<table class="tbl"><tbody>${top.map(x => `<tr><td><span class="mono">${esc(x.cve_id)}</span></td><td data-l="">${esc(x.package || x.title || "")}</td><td class="tagc"><span class="tag c-${AT_RISK.has(x.disposition) ? "danger" : "warn"}">${esc(humanise(x.effective_severity || ""))}</span></td></tr>`).join("")}</tbody></table>` : "")
        + `</div>`;
    }
    const scan = r.sec?.last_scan ? `<span class="meta">${ic("shield", "sm")}<span${tip(`Last checked ${abs(r.sec.last_scan)}`)}>${esc(ago(r.sec.last_scan))}</span></span>` : "";
    patch(el, `<div class="sec-h"><h2>Vulnerabilities</h2>${scan}</div>${body}`);
  }
  function drawJob(r) { patch(r.part("job"), BM.actions?.jobline?.(r.name) || ""); }
  function drawAll(r) { drawHead(r); drawWhy(r); drawJob(r); drawLive(r); r.app.render(); drawReleases(r); drawBackups(r); drawVuln(r); drawActivity(r); }

  /* ---------- reads: render from cache at once, then refresh in the background ---------- */
  function fromCache(r) {
    r.proj = BM.cache.peek(paths.project(r.name)) || r.proj;
    r.backups = BM.cache.peek(paths.backups(r.name)) || r.backups;
    r.sec = BM.cache.peek(paths.security(r.name)) || r.sec;
  }
  async function load(r, key, path, opts) {
    try { r[key] = await BM.cache.read(path, opts); r[key + "Err"] = null; }
    catch (e) { r[key + "Err"] = e; }
  }
  async function refresh(r, {force = false, app = true} = {}) {
    const jobs = [load(r, "proj", paths.project(r.name), {force}).then(() => { drawHead(r); drawReleases(r); })];
    if (BM.store.can("backups.list", r.name)) jobs.push(load(r, "backups", paths.backups(r.name), {force}).then(() => { drawBackups(r); drawHead(r); }));
    else r.backups = null;
    // Sensitive read: never forced, at most once a minute per project, and only while its page is shown.
    if (secShared(r.name)) jobs.push(load(r, "sec", paths.security(r.name), {maxAge: 60000}).then(() => drawVuln(r)));
    if (app) jobs.push(r.app.refresh({force}));
    await Promise.all(jobs);
  }

  /* ---------- clicks ---------- */
  async function runPlatform(r, action, button, params = {}) {
    if (button.getAttribute("aria-disabled") === "true") return;
    if (!BM.actions?.run) { BM.ui.toast("Actions are not available yet. Reload the page.", "warn", "warn"); return; }
    const a = actSpec(action, r.name);
    await BM.actions.run({action, project: r.name, params: {project: r.name, ...params}, label: a.label, passkey: a.passkey}, button);
  }
  async function restore(r, button, snapshot) {
    if (button.getAttribute("aria-disabled") === "true") return;
    if (!snapshot) {
      // Only verified backups can be restored from the dashboard (unsigned ones need the server).
      const list = backupRows(r.backups).filter(b => b.restorable).slice(0, 20);
      if (!list.length || !BM.sheets?.ask) return;
      snapshot = await BM.sheets.ask({title: `Restore ${r.name}`, help: "A backup of now is taken first.", confirmLabel: "Restore", passkey: true,
        choices: list.map(b => ({value: b.name, label: `${b.kind}, ${ago(b.at)}`, detail: [abs(b.at), b.size].filter(Boolean).join(", "), tone: b.status?.tone}))});
      if (!snapshot) return;
    }
    runPlatform(r, "project.restore", button, {snapshot});
  }
  const phone = () => matchMedia("(max-width:640px)").matches;
  function onClick(r, e) {
    let b = e.target.closest("button,a");
    // On a phone the whole backup or release row is the target: forward to the row's action button.
    if (!b && phone()) { const tr = e.target.closest("tr[data-row-act]"); b = tr?.querySelector(".act-c [data-act]"); if (b) return b.click(); }
    if (!b || !r.root.contains(b)) return;
    if (b.dataset.copy) { BM.ui.copy(b.dataset.copy); return; }
    if (b.dataset.menu === "more") { e.stopPropagation(); toggleMenu(r, b); return; }
    const act = b.dataset.act; if (!act) return;
    if (act === "project.restore") restore(r, b, b.dataset.snapshot);
    else runPlatform(r, act, b);
  }
  function closeMenu() { if (menu) { menu.remove(); menu = null; } }
  function toggleMenu(r, anchor) {
    if (menu) { closeMenu(); return; }
    const staged = !!r.proj?.staging?.active;
    // Staged-release items only exist while something is staged; a disabled item says why on its own line.
    const item = (name, label) => {
      const a = actSpec(name, r.name), why = a.allowed ? "" : "View only. Allow actions in Settings → Access.";
      return `<button type="button" role="menuitem" data-act="${esc(name)}"${why ? ` aria-disabled="true"` : ""}${tip([a.help, a.passkey ? PK_NOTE : ""].filter(Boolean).join(" "))}>`
        + `${ic(a.icon)}<span class="mi-l">${esc(label || a.label)}${why ? `<small class="mi-why">${esc(why)}</small>` : ""}</span>`
        + `${a.passkey ? `<span class="dot c-passkey" aria-hidden="true"></span>` : ""}</button>`;
    };
    const items = [item("project.rescan")].concat(staged ? [item("project.promote", "Make staged release live"), item("project.unstage", "Discard staged release")] : []);
    menu = document.createElement("div"); menu.className = "menu"; menu.setAttribute("role", "menu");
    menu.innerHTML = items.join("");
    document.body.append(menu);
    const a = anchor.getBoundingClientRect(), w = menu.offsetWidth;
    menu.style.left = Math.max(8, Math.min(innerWidth - w - 8, a.right - w)) + "px";
    menu.style.top = (a.bottom + 4) + "px";
    menu.addEventListener("click", ev => {
      const m = ev.target.closest("button[data-act]"); if (!m) return;
      if (m.getAttribute("aria-disabled") === "true") return;
      closeMenu(); runPlatform(r, m.dataset.act, anchor);
    });
    menu.querySelector("button:not([aria-disabled])")?.focus();
  }
  document.addEventListener("click", e => { if (menu && !menu.contains(e.target)) closeMenu(); });
  document.addEventListener("keydown", e => { if (e.key === "Escape" && menu) { e.stopPropagation(); closeMenu(); } }, true);

  /* ---------- logs (filled into the logs sheet by BM.sheets) ---------- */
  function services(name) {
    const sc = BM.cache.peek(paths.security(name))?.supply_chain;
    return Array.isArray(sc) ? [...new Set(sc.map(s => s.service).filter(Boolean))] : [];
  }
  /* project.logs lines arrive time-ordered as "YYYY-MM-DD HH:MM:SS.mmm service  | message"
     (Docker's own receive time, UTC); a line without that head is a continuation or foreign text. */
  const LOG_LINE = /^\d{4}-(\d\d-\d\d) (\d\d:\d\d:\d\d)\.\d+ (\S+)\s+\| (.*)$/;
  function logRow(line) {
    const m = LOG_LINE.exec(line);
    return m ? `<div class="logrow"><span class="logt t3" title="UTC">${esc(m[1])} ${esc(m[2])}</span> <span class="logsvc-name t2">${esc(m[3])}</span> ${esc(m[4])}</div>`
             : `<div class="logrow">${esc(line)}</div>`;
  }
  function renderLogs(container, name) {
    if (!BM.store.catalog) {                         // a deep link can open the sheet before the catalog arrives
      container.innerHTML = `<span class="skel"></span>`;
      BM.store.loadCatalog().then(() => renderLogs(container, name),
        e => { container.innerHTML = `<div class="empty">${esc(BM.words.say(e.message, "Could not check what is shared."))}</div>`; });
      return;
    }
    if (!BM.store.tier("project.logs", name)) {
      container.innerHTML = `<div class="empty"${tip("Root can share logs with the dashboard. See Settings → Access.")}>Logs are not shared with the dashboard for this project.</div>`;
      return;
    }
    const svcs = services(name);
    container.innerHTML = `<div class="logbar">${svcs.length > 1 ? `<label class="field logsvc"><span class="sr">Service</span><select class="input"><option value="">All services</option>${svcs.map(s => `<option value="${esc(s)}">${esc(s)}</option>`).join("")}</select></label>` : ""}`
      + `<span class="t3 logmeta">Last 200 lines</span><button class="btn ibtn sm ghost" type="button" data-logs-refresh aria-label="Refresh"${tip("Refresh")}>${ic("refresh", "sm")}</button></div><div class="logs"><span class="skel"></span></div>`;
    const out = $(".logs", container), sel = $("select", container), btn = $("[data-logs-refresh]", container);
    async function read(force) {
      btn.classList.add("busy");
      try {
        const d = await BM.cache.read(paths.logs(name, sel?.value || null), {force, maxAge: 10000});
        const lines = Array.isArray(d?.lines) ? d.lines : String(d?.lines ?? "").split("\n");
        out.innerHTML = lines.length && lines.some(Boolean) ? `<div class="logtext mono">${lines.slice(-200).map(logRow).join("")}</div>` : `<div class="empty">No log lines yet.</div>`;
        out.scrollTop = out.scrollHeight;
      } catch (e) {
        out.innerHTML = `<div class="empty">${esc(e.refused ? "Logs are not shared with the dashboard for this project any more." : BM.words.say(e.message, "Could not read the logs."))}</div>`;
      } finally { btn.classList.remove("busy"); }
    }
    btn.addEventListener("click", () => read(true));
    sel?.addEventListener("change", () => read(false));
    read(false);
  }

  /* ---------- events ---------- */
  function wire() {
    BM.on("snapshot", () => { const r = roots.get(current); if (r) { drawHead(r); drawWhy(r); drawBackups(r); drawActivity(r); } });
    BM.on("metrics", () => { const r = roots.get(current); if (r) drawLive(r); });
    BM.on("catalog", () => { const r = roots.get(current); if (r) { drawAll(r); refresh(r); } for (const x of roots.values()) if (x.name !== current) x.app.reset(); });
    BM.on("app", d => { const r = roots.get(d?.project); if (r) r.app.onEvent(d); });
    BM.on("job", d => {
      const r = roots.get(d?.job?.project); if (!r) return;
      drawJob(r);
      if (["succeeded", "failed"].includes(d.job.state)) { refresh(r, {force: true}); drawActivity(r); }
      else drawHead(r);
    });
    document.addEventListener("visibilitychange", () => { if (!document.hidden) roots.get(current)?.app.wake(); });
  }

  BM.project = {
    init(el) { host = el; wire(); },
    show(name) {
      current = name; closeMenu();
      const r = roots.get(name) || build(name);
      for (const x of roots.values()) x.root.hidden = x !== r;
      fromCache(r); drawAll(r);
      refresh(r, {app: !r.app.wake()});
    },
    hide() { current = null; closeMenu(); },
    renderLogs,
    /* pure helpers, for tests */
    refTime, refLabel, byWords, releaseRows, backupRows, backupHealth, jobsFor, vulnSummary, siteHost, stopped,
  };
})();
