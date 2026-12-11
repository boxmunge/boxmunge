/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
(() => {
  const $ = id => document.getElementById(id);
  let records = [], snapshot = null, catalog = {actions: []}, active = "overview", selectedProject = null;
  let fleet = null, jobStream = null, generation = 0, selectedJob = null, sequence = 0;
  let rendering = false, queued = false, queuedForce = false, renderingKey = "";
  const recentEvents = new Map();
  const editor = BM.createEditor?.({host: $("layout-editor"), grid: $("layout-grid"), container: document.querySelector(".bm-app"),
    context: () => ({snapshot, catalog, project: selectedProject, projects: allowedProjects()}), render: () => render(true),
    reload: async (id, keepEditing = false) => {
      records = (await BM.api("/api/layouts")).layouts;
      if (!records.some(record => record.id === id)) id = records[0]?.id;
      active = id;
      $("layout-picker").replaceChildren(...records.map(record => { const option = BM.node("option", record.document?.title || record.id); option.value = record.id; return option; }));
      if (!keepEditing) ++generation;
      await render(true);
    }});
  function navigate(next) { if (editor) editor.leave(next); else next(); }
  function error(value) { $("error").textContent = value.message; $("error").hidden = false; }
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
        const value = await response.json();
        message = value.error?.message || `Event stream refused (HTTP ${response.status}). Retry or inspect the plugin logs.`;
      }
    } catch (value) { message = `Cannot reconnect the event stream: ${value.message}`; }
    finally { clearTimeout(timeout); }
    if (current()) streamError(source, target, message, reconnect);
  }
  function allowedProjects() {
    const entry = catalog.actions.find(action => action.name === "project.get");
    return (snapshot?.status.projects || []).filter(project => entry && (!entry.project_tiers || entry.all_tier || entry.project_tiers[project.project]));
  }
  function picker() {
    const names = allowedProjects();
    if (!names.some(project => project.project === selectedProject)) selectedProject = names[0]?.project || null;
    $("project-picker").replaceChildren(...names.map(project => { const option = BM.protectedText("option", project.project); option.value = project.project; return option; }));
    $("project-picker").value = selectedProject || "";
  }
  async function render(force = false) {
    let record = records.find(item => item.id === active);
    if (!record || !snapshot) return;
    if (editor?.dragging || (!force && !editor?.editing && $("layout-grid").contains(document.activeElement)) || $("confirm-action").open) return;
    if (editor) record = editor.viewRecord(record);
    const key = active + ":" + selectedProject;
    if (rendering) { queued = true; queuedForce ||= force; if (key !== renderingKey) ++generation; return; }
    rendering = true; renderingKey = key;
    const current = ++generation;
    $("layout-title").textContent = record.document?.title || record.id;
    $("layout-override").hidden = !record.differs;
    $("project-picker-label").hidden = record.document?.scope !== "project";
    $("layout-picker").value = active;
    $("overview-tab").setAttribute("aria-current", active === "overview" ? "page" : "false");
    $("project-tab").setAttribute("aria-current", active === "project-ops" ? "page" : "false");
    try {
      editor?.beforeRender();
      await BM.renderLayout(record, $("layout-grid"), {editing: editor?.editing, snapshot, catalog, project: selectedProject,
        projects: allowedProjects(), current: () => current === generation,
        events: recentEvents.get(selectedProject) || [], openProject, openJob});
      if (current === generation) editor?.rendered();
    } finally { rendering = false; if (queued) { const force = queuedForce; queued = queuedForce = false; render(force); } }
  }
  function openProject(project) { navigate(() => { selectedProject = project; active = "project-ops"; picker(); render(); }); }
  function openJob(id, reset = true) {
    selectedJob = id; if (reset) sequence = 0;
    jobStream?.close(); $("events-panel").hidden = false; $("events-title").textContent = `Job ${id} · connecting`;
    $("job-stream-error").hidden = true;
    if (reset) $("events").replaceChildren();
    const source = new EventSource("/api/job-stream?" + new URLSearchParams({id})); jobStream = source;
    source.addEventListener("job", event => {
      if (jobStream !== source) return;
      try { const update = envelope(event).event; if (!Number.isSafeInteger(update.seq) || update.seq <= 0) throw new Error("Invalid event sequence. Inspect job show."); if (update.seq <= sequence) return; sequence = update.seq;
        $("events").append(BM.protectedText("li", update.message || update.step || update.state || update.type, "bm-feed__ev")); $("events-title").textContent = `Job ${id} · live`;
      } catch (value) { error(value); }
    });
    source.addEventListener("complete", event => { if (jobStream !== source) return; try { const job = envelope(event); $("events-title").textContent = `Job ${id} · ${job.state}`; source.close(); } catch (value) { error(value); } });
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
    $("connection").dataset.conn = "reconnecting"; $("connection").textContent = "Connecting";
    source.addEventListener("open", async () => {
      if (fleet !== source) return;
      try { const states = await BM.api("/api/approvals"); for (const state of states.approvals) window.dispatchEvent(new CustomEvent("boxmunge-approval", {detail: state})); } catch (value) { error(value); }
    });
    source.addEventListener("snapshot", event => {
      if (fleet !== source) return;
      try { snapshot = envelope(event); picker(); render(); $("connection").dataset.conn = "live"; $("connection").textContent = "Live"; $("updated").textContent = `Updated ${new Date().toLocaleTimeString()}`; $("error").hidden = true; }
      catch (value) { error(value); }
    });
    source.addEventListener("approval", event => { if (fleet !== source) return; try { window.dispatchEvent(new CustomEvent("boxmunge-approval", {detail: envelope(event)})); } catch (value) { error(value); } });
    source.addEventListener("app", event => {
      if (fleet !== source) return;
      try { const data = envelope(event); if (!allowedProjects().some(project => project.project === data.project)) return;
        const events = recentEvents.get(data.project) || []; events.push(data); recentEvents.set(data.project, events.slice(-100)); render();
      } catch (value) { error(value); }
    });
    source.addEventListener("api_error", event => { if (fleet !== source) return; try { envelope(event); } catch (value) { $("connection").dataset.conn = "disconnected"; $("connection").textContent = "Disconnected"; streamError(source, $("live-stream-error"), value.message, connect); } });
    source.addEventListener("reconnect", () => { $("connection").dataset.conn = "reconnecting"; $("connection").textContent = "Renewing connection"; });
    const liveNames = new Set(records.flatMap(record => record.document?.panels.map(panel => panel.live).filter(name => name && name !== "snapshot") || []));
    for (const name of liveNames) source.addEventListener(name, event => {
      if (fleet !== source) return;
      try { envelope(event); render(); }
      catch (value) { error(value); }
    });
    source.onerror = () => {
      if (fleet !== source || document.hidden) return;
      $("connection").dataset.conn = "disconnected";
      $("connection").textContent = source.readyState === EventSource.CLOSED ? "Disconnected" : "Disconnected; reconnecting";
      if (source.readyState === EventSource.CLOSED) closedStream(source, source.url, $("live-stream-error"), connect, () => fleet === source);
      else error(new Error("The event stream disconnected. Reconnecting automatically; inspect the plugin logs if it persists."));
    };
  }
  $("layout-picker").addEventListener("change", () => { const id = $("layout-picker").value; $("layout-picker").value = active; navigate(() => { active = id; render(); }); });
  $("project-picker").addEventListener("change", () => { const project = $("project-picker").value; $("project-picker").value = selectedProject; navigate(() => { selectedProject = project; render(); }); });
  $("overview-tab").addEventListener("click", () => navigate(() => { active = "overview"; render(); }));
  $("project-tab").addEventListener("click", () => navigate(() => { active = "project-ops"; render(); }));
  $("refresh").addEventListener("click", connect);
  window.addEventListener("boxmunge-job", event => { openJob(event.detail); connect(); });
  document.addEventListener("visibilitychange", () => { if (document.hidden) { fleet?.close(); jobStream?.close(); } else { connect(); if (selectedJob) openJob(selectedJob, false); } });
  window.addEventListener("pagehide", () => { fleet?.close(); jobStream?.close(); });
  Promise.all([BM.api("/api/layouts"), BM.api("/api/catalog")]).then(([layouts, actions]) => {
    records = layouts.layouts; catalog = actions;
    $("layout-picker").replaceChildren(...records.map(record => { const option = BM.node("option", record.document?.title || record.id); option.value = record.id; return option; }));
    if (!records.length) throw new Error("No layouts were found. Restore layouts/overview.json and refresh.");
    connect();
  }).catch(error);
})();
