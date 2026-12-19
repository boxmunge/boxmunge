/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
(() => {
  const $ = id => document.getElementById(id);
  let records = [], snapshot = null, catalog = {actions: []}, active = "overview", selectedProject = null;
  let fleet = null, jobStream = null, generation = 0, selectedJob = null, sequence = 0;
  let rendering = false, queued = false, queuedForce = false, renderingKey = "";
  const recentEvents = new Map();
  let receivedAt = null, displayedAt = null, deferred = false, issueSection = null, includeInfrastructure = false;
  let focusAfterRender = false, connected = false;
  let liveTimer = null, renderBlocked = false;
  let layoutCheckAt = 0, checkingLayouts = false;
  let bootstrapping = false;
  const initial = BM.location?.read() || {};
  active = initial.layout || active; selectedProject = initial.project; issueSection = initial.section;
  function remember() { try { localStorage.setItem("bm.project", selectedProject || ""); } catch { /* storage is optional */ } }
  function storedProject() { try { return localStorage.getItem("bm.project"); } catch { return null; } }
  function saveLocation(replace = false) { BM.location?.write({layout: active, project: selectedProject, section: issueSection, job: selectedJob}, replace); remember(); }
  function freshness() {
    $("updated").textContent = `Received: ${receivedAt || "waiting"} · Displayed: ${displayedAt || "waiting"}${deferred ? " · Updates waiting for editing to finish" : ""}`;
    const stale = !connected || deferred;
    $("connection-banner").hidden = !stale;
    $("connection-banner-title").textContent = connected ? "New data is waiting" : "Connection lost";
    $("connection-banner-line").textContent = connected ? "Panels hold still while you edit or focus them. Show the latest now, or finish editing." : `Panels show data as of ${displayedAt || "no snapshot yet"}; nothing on screen is live. Reconnect, or check the plugin logs if this persists.`;
    $("connection-retry").textContent = connected ? "Show latest" : "Reconnect";
    $("connection-banner").dataset.conn = connected ? "snapshot" : "disconnected";
    for (const panel of $("layout-grid").children) if (!connected && !["loading", "broken", "error"].includes(panel.dataset.state)) panel.dataset.state = "stale";
  }
  function openIssue(check) {
    const target = $("issue-detail"); target.hidden = false;
    const head = BM.node("div", undefined, "bm-panel__head"), badge = BM.protectedText("span", check.status, "bm-badge"), close = BM.node("button", "Close", "bm-btn");
    badge.dataset.status = check.status; close.type = "button"; close.dataset.size = "sm";
    close.addEventListener("click", () => { target.hidden = true; $("layout-title").focus?.(); });
    const end = BM.node("span", undefined, "bm-panel__end"); end.append(close);
    head.append(BM.protectedText("h3", `Host check: ${check.name || check.check}`, "bm-h4"), badge, end);
    target.replaceChildren(head, BM.protectedText("p", check.detail || check.message || "No detail reported."), BM.node("p", "For the full diagnosis run boxmunge doctor over SSH.", "bm-small bm-t3"));
    target.tabIndex = -1; target.focus?.(); target.scrollIntoView?.({block: "nearest"});
  }
  const editor = BM.createEditor?.({host: $("layout-editor"), grid: $("layout-grid"), container: document.querySelector(".bm-app"),
    context: () => ({snapshot, catalog, project: selectedProject, projects: allowedProjects()}), render: () => render(true),
    reload: async (id, keepEditing = false) => {
      records = (await BM.api("/api/layouts")).layouts;
      if (!records.some(record => record.id === id)) id = records[0]?.id;
      active = id;
      layoutPicker();
      if (!keepEditing) ++generation;
      await render(true);
    }});
  function navigate(next) { if (editor) editor.leave(next); else next(); }
  function error(value) { $("error").textContent = value.message; $("error").hidden = false; }
  function connState(state, text) { $("connection").dataset.conn = state; $("connection-text").textContent = text; }
  function envelope(event) { const value = JSON.parse(event.data); if (!value.ok) throw new Error(value.error?.message || "Event stream failed."); return value.data; }
  function streamError(source, target, message, reconnect) {
    source.onerror = null; source.close();
    const button = BM.node("button", "Retry event stream", "bm-btn"); button.type = "button";
    button.addEventListener("click", reconnect);
    target.replaceChildren(BM.protectedText("span", message), button); target.hidden = false;
  }
  async function closedStream(source, path, target, reconnect, current) {
    // EventSource hides refused HTTP bodies. Close it before requesting the
    // reason, and release any stream accepted while capacity was changing.
    source.close();
    let message = "The event stream disconnected. Retry to reconnect.";
    const controller = new AbortController(), timeout = setTimeout(() => controller.abort(), 5000);
    try {
      const response = await fetch(path, {cache: "no-store", headers: {Accept: "text/event-stream"}, signal: controller.signal});
      if (response.ok) await response.body.cancel();
      else {
        const value = await BM.body(response);
        message = value.error?.message || `Event stream refused (HTTP ${response.status}). Retry or inspect the plugin logs.`;
      }
    } catch (value) { message = `Cannot reconnect the event stream: ${value.message}`; }
    finally { clearTimeout(timeout); }
    if (current()) streamError(source, target, message, reconnect);
  }
  function allowedProjects() {
    const entry = catalog.actions.find(action => action.name === "project.get");
    const rows = snapshot?.status.projects || [];
    return (BM.ux ? BM.ux.projects(rows, includeInfrastructure) : rows).filter(project => entry && (!entry.project_tiers || entry.all_tier || entry.project_tiers[project.project]));
  }
  function picker() {
    const names = allowedProjects();
    BM.screens?.context({layouts: records, projects: names});
    if (!names.some(project => project.project === selectedProject)) selectedProject = BM.ux?.select(names, storedProject(), includeInfrastructure) || names[0]?.project || null;
    $("project-picker").replaceChildren(...names.map(project => { const option = BM.protectedText("option", project.project); option.value = project.project; return option; }));
    $("project-picker").value = selectedProject || "";
  }
  function scheduleRender() {
    if (editor?.editing || renderBlocked) { deferred = true; freshness(); return; }
    if (liveTimer !== null) return;
    liveTimer = setTimeout(() => { liveTimer = null; render(); }, 2000);
  }
  async function render(force = false) {
    let record = records.find(item => item.id === active);
    if (!record || !snapshot) return;
    if (editor?.dragging || (!force && (editor?.editing || renderBlocked || $("layout-grid").contains(document.activeElement))) || $("confirm-action").open) { deferred = true; freshness(); return; }
    if (editor) record = editor.viewRecord(record);
    const key = active + ":" + selectedProject;
    if (rendering && !force) { deferred = true; freshness(); return; }
    if (rendering) { queued = true; queuedForce ||= force; if (key !== renderingKey) ++generation; return; }
    clearTimeout(liveTimer); liveTimer = null;
    if (force) { renderBlocked = false; $("layout-read-status").hidden = true; }
    rendering = true; renderingKey = key;
    const current = ++generation, received = receivedAt;
    deferred = false;
    $("layout-title").textContent = record.document?.title || record.id;
    $("layout-override").hidden = !record.differs;
    if (BM.editorStrings) $("layout-override").textContent = BM.editorStrings.changedShipped;
    $("project-picker-label").hidden = record.document?.scope !== "project";
    $("layout-picker").value = active;
    $("overview-tab").setAttribute("aria-current", active === "overview" ? "page" : "false");
    $("project-tab").setAttribute("aria-current", active === "project-ops" ? "page" : "false");
    try {
      editor?.beforeRender();
      await BM.renderLayout(record, $("layout-grid"), {editing: editor?.editing, snapshot, catalog, project: selectedProject,
        projects: allowedProjects(), current: () => current === generation, retry: () => render(true),
        panelReady: () => editor?.rendered(), onTimeout: spec => {
          renderBlocked = true; const target = $("layout-read-status");
          const retry = BM.node("button", BM.panelStrings.retry, "bm-btn"); retry.type = "button";
          retry.addEventListener("click", () => render(true));
          target.replaceChildren(BM.protectedText("span", BM.panelStrings.slowPanel(spec.title)), retry); target.hidden = false;
        },
        events: recentEvents.get(selectedProject) || [], includeInfrastructure, openProject, openJob, openIssue});
      if (current === generation) {
        editor?.rendered(); displayedAt = received;
        if (focusAfterRender) {
          focusAfterRender = false;
          const target = Array.from($("layout-grid").children).find(panel => panel.dataset.panelId === issueSection) || $("layout-title");
          target.tabIndex = -1; target.focus?.(); target.scrollIntoView?.({block: "nearest"});
        }
        freshness();
      }
    } finally { rendering = false; if (queued) { const force = queuedForce; queued = queuedForce = false; render(force); } else if (deferred && !editor?.editing && !renderBlocked) scheduleRender(); }
  }
  function openProject(project, section = "release") { navigate(() => { selectedProject = project; issueSection = section; active = "project-ops"; picker(); focusAfterRender = true; saveLocation(); render(true); }); }
  function openJob(id, reset = true) {
    if (!/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(id)) { error(new Error("Invalid job location. Choose a job from this dashboard.")); return; }
    selectedJob = id; if (reset) { sequence = 0; saveLocation(); }
    jobStream?.close(); $("events-panel").hidden = false; $("events-title").textContent = `Job ${id} · connecting`;
    $("job-stream-error").hidden = true;
    if (reset) $("events").replaceChildren();
    $("events-title").tabIndex = -1; $("events-title").focus?.(); $("events-panel").scrollIntoView?.({block: "nearest"});
    const source = new EventSource("/api/job-stream?" + new URLSearchParams({id})); jobStream = source;
    $("job-detail").textContent = "Loading job target and timing…";
    BM.api("/api/job?" + new URLSearchParams({id})).then(job => {
      if (jobStream !== source) return;
      $("job-detail").replaceChildren(BM.ux?.jobSummary ? BM.ux.jobSummary(job, BM) : BM.protectedText("p", JSON.stringify(job)));
    }).catch(value => { if (jobStream === source) $("job-detail").textContent = value.message; });
    source.addEventListener("job", event => {
      if (jobStream !== source) return;
      try { const update = envelope(event).event; if (!Number.isSafeInteger(update.seq) || update.seq <= 0) throw new Error("Invalid event sequence. Inspect job show."); if (update.seq <= sequence) return; sequence = update.seq;
        $("events").append(BM.protectedText("li", BM.ux?.eventText(update) || update.message || update.step || update.state || update.type, "bm-feed__ev")); $("events-title").textContent = `Job ${id} · live`;
      } catch (value) { error(value); }
    });
    source.addEventListener("complete", event => { if (jobStream !== source) return; try { const job = envelope(event); window.dispatchEvent(new CustomEvent("boxmunge-job-result", {detail: {...job, id}})); $("events-title").textContent = `Job ${id} · ${job.state}`; source.close(); } catch (value) { error(value); } });
    source.addEventListener("api_error", event => { if (jobStream !== source) return; try { envelope(event); } catch (value) { $("events-title").textContent = `Job ${id} · disconnected`; streamError(source, $("job-stream-error"), value.message, () => openJob(id, false)); } });
    source.onerror = () => {
      if (jobStream !== source || document.hidden) return;
      $("events-title").textContent = `Job ${id} · ${source.readyState === EventSource.CLOSED ? "disconnected" : "reconnecting"}`;
      if (source.readyState === EventSource.CLOSED) closedStream(source, source.url, $("job-stream-error"), () => openJob(id, false), () => jobStream === source);
    };
  }
  function connect() {
    fleet?.close();
    $("live-stream-error").hidden = true;
    const source = new EventSource("/api/live"); fleet = source;
    connState("reconnecting", "Connecting");
    source.addEventListener("open", async () => {
      if (fleet !== source) return;
      try { const states = await BM.api("/api/approvals"); for (const state of states.approvals) window.dispatchEvent(new CustomEvent("boxmunge-approval", {detail: state})); } catch (value) { error(value); }
    });
    source.addEventListener("snapshot", event => {
      if (fleet !== source) return;
      try { snapshot = envelope(event); connected = true; receivedAt = new Date().toLocaleTimeString(); picker(); render(); checkSavedLayout(); connState("live", "Live"); freshness(); $("error").hidden = true; }
      catch (value) { error(value); }
    });
    source.addEventListener("approval", event => { if (fleet !== source) return; try { window.dispatchEvent(new CustomEvent("boxmunge-approval", {detail: envelope(event)})); } catch (value) { error(value); } });
    source.addEventListener("app", event => {
      if (fleet !== source) return;
      try { const data = envelope(event); if (!allowedProjects().some(project => project.project === data.project)) return;
        const events = recentEvents.get(data.project) || []; events.push(data); if (/\.(dropped|reload|snapshot)$/.test(data.stream_event) || data.payload?.dropped) BM.clearAppPages?.(data.project); recentEvents.set(data.project, events.slice(-100)); scheduleRender();
      } catch (value) { error(value); }
    });
    source.addEventListener("api_error", event => { if (fleet !== source) return; try { envelope(event); } catch (value) { connected = false; freshness(); connState("disconnected", "Disconnected"); streamError(source, $("live-stream-error"), value.message, connect); } });
    source.addEventListener("reconnect", () => connState("reconnecting", "Renewing"));
    const liveNames = new Set(records.flatMap(record => record.document?.panels.map(panel => panel.live).filter(name => name && name !== "snapshot") || []));
    for (const name of liveNames) source.addEventListener(name, event => {
      if (fleet !== source) return;
      try { envelope(event); scheduleRender(); }
      catch (value) { error(value); }
    });
    source.onerror = () => {
      if (fleet !== source || document.hidden) return;
      connected = false; freshness();
      connState(source.readyState === EventSource.CLOSED ? "disconnected" : "reconnecting", source.readyState === EventSource.CLOSED ? "Disconnected" : "Reconnecting");
      if (source.readyState === EventSource.CLOSED) closedStream(source, source.url, $("live-stream-error"), connect, () => fleet === source);
      else error(new Error("The event stream disconnected. Reconnecting automatically; inspect the plugin logs if it persists."));
    };
  }
  async function checkSavedLayout() {
    if (!editor?.dirty || checkingLayouts || Date.now() - layoutCheckAt < 15000) return;
    checkingLayouts = true; layoutCheckAt = Date.now();
    try {
      const value = await BM.api("/api/layouts"); if (!editor.dirty || editor.busy) return; records = value.layouts;
      const saved = records.find(item => item.id === active); if (saved) editor.viewRecord(saved);
    } catch { /* Save still checks the revision if this background read fails. */ }
    finally { checkingLayouts = false; }
  }
  $("layout-picker").addEventListener("change", () => { const id = $("layout-picker").value; $("layout-picker").value = active; navigate(() => { active = id; issueSection = null; focusAfterRender = true; saveLocation(); render(true); }); });
  $("project-picker").addEventListener("change", () => { const project = $("project-picker").value; $("project-picker").value = selectedProject; navigate(() => { selectedProject = project; focusAfterRender = true; saveLocation(); render(true); }); });
  $("overview-tab").addEventListener("click", () => navigate(() => { active = "overview"; issueSection = null; focusAfterRender = true; saveLocation(); render(true); }));
  $("project-tab").addEventListener("click", () => navigate(() => { active = "project-ops"; focusAfterRender = true; saveLocation(); render(true); }));
  $("refresh").addEventListener("click", bootstrap);
  $("connection-retry").addEventListener("click", () => { if (connected) render(true); else connect(); });
  $("include-infrastructure").addEventListener("change", () => { includeInfrastructure = $("include-infrastructure").checked; picker(); render(true); });
  $("job-close").addEventListener("click", () => { jobStream?.close(); selectedJob = null; $("events-panel").hidden = true; saveLocation(); $("layout-title").focus?.(); });
  document.addEventListener("focusout", () => setTimeout(() => { if (deferred) render(); }, 0));
  $("confirm-action").addEventListener("close", () => { if (deferred) render(); });
  window.addEventListener("popstate", () => navigate(() => {
    const view = BM.location?.read() || {}; active = view.layout || "overview"; selectedProject = view.project; issueSection = view.section; picker(); focusAfterRender = true; render(true);
    if (view.job) openJob(view.job, false); else { selectedJob = null; jobStream?.close(); $("events-panel").hidden = true; }
  }));
  window.addEventListener("hashchange", () => { if (window.location?.hash === "#overview") { active = "overview"; focusAfterRender = true; render(true); } });
  window.addEventListener("boxmunge-job", event => { openJob(event.detail); connect(); });
  document.addEventListener("visibilitychange", () => { if (document.hidden) { fleet?.close(); jobStream?.close(); } else { connect(); if (selectedJob) openJob(selectedJob, false); } });
  window.addEventListener("pagehide", () => { fleet?.close(); jobStream?.close(); });
  async function bootstrap() {
    if (bootstrapping) return;
    bootstrapping = true;
    const target = $("layout-load-status"), restore = target.contains(document.activeElement);
    target.hidden = true;
    try {
      const waiting = () => { if (target.textContent !== BM.panelStrings.loadWaiting) target.textContent = BM.panelStrings.loadWaiting; target.hidden = false; };
      const results = await Promise.allSettled(["/api/layouts", "/api/catalog"].map(path => BM.retryRead(() => BM.api(path), waiting)));
      const failures = results.filter(result => result.status === "rejected");
      const failed = failures.find(result => !BM.isReadBacklog(result.reason)) || failures[0];
      for (const other of failures) if (other !== failed && !other.reason.expired && !BM.isReadBacklog(other.reason)) console.error(other.reason);
      if (failed) throw failed.reason;
      records = results[0].value.layouts; catalog = results[1].value;
      layoutPicker();
      if (!records.length) throw new Error(BM.panelStrings.noLayouts);
      if (!records.some(record => record.id === active)) active = records[0].id;
      target.replaceChildren(); target.hidden = true;
      connect();
      if (restore) $("layout-picker").focus();
      if (initial.job && !selectedJob) openJob(initial.job, false);
    } catch (value) {
      const transient = BM.isReadBacklog(value);
      target.replaceChildren(BM.protectedText("span", transient ? BM.panelStrings.loadFailed : BM.readError(value))); target.hidden = false;
      if (transient) {
        const retry = BM.node("button", BM.panelStrings.retry, "bm-btn"); retry.type = "button";
        retry.addEventListener("click", bootstrap); target.append(retry);
        if (restore) retry.focus();
      } else if (restore) { target.tabIndex = -1; target.focus(); }
    } finally { bootstrapping = false; }
  }
  function layoutPicker() {
    BM.screens?.context({layouts: records, projects: allowedProjects()});
    const counts = new Map(); for (const record of records) { const title = record.document?.title; if (title) counts.set(title, (counts.get(title) || 0) + 1); }
    $("layout-picker").replaceChildren(...records.map(record => {
      const title = record.document?.title;
      const label = record.error || !record.document ? BM.editorStrings ? `${record.id} (${BM.editorStrings.unreadable})` : record.id : counts.get(title) > 1 ? `${title} (${record.id})` : title;
      const option = BM.node("option", label); option.value = record.id; return option;
    }));
  }
  bootstrap();
  $("edit-layout-entry")?.addEventListener("click", async () => {
    if (editor && !editor.busy) { if (editor.editing) await editor.toggle(); else await editor.start(); }
    $("layout-editor").scrollIntoView?.({block: "start"});
  });
})();
