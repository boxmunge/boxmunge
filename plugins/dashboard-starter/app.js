/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
(() => {
  const $ = id => document.getElementById(id);
  let records = [], snapshot = null, catalog = {actions: []}, active = "overview", selectedProject = null;
  let fleet = null, jobStream = null, retry = null, generation = 0, selectedJob = null, sequence = 0;
  let rendering = false, queued = false, renderingKey = "";
  const recentEvents = new Map();
  function error(value) { $("error").textContent = value.message; $("error").hidden = false; }
  function envelope(event) { const value = JSON.parse(event.data); if (!value.ok) throw new Error(value.error?.message || "Event stream failed."); return value.data; }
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
  async function render() {
    const record = records.find(item => item.id === active);
    if (!record || !snapshot) return;
    if ($("layout-grid").contains(document.activeElement) || $("confirm-action").open) return;
    const key = active + ":" + selectedProject;
    if (rendering) { queued = true; if (key !== renderingKey) ++generation; return; }
    rendering = true; renderingKey = key;
    const current = ++generation;
    $("layout-title").textContent = record.document?.title || record.id;
    $("layout-override").hidden = !record.override;
    $("project-picker-label").hidden = record.document?.scope !== "project";
    $("layout-picker").value = active;
    $("overview-tab").setAttribute("aria-current", active === "overview" ? "page" : "false");
    $("project-tab").setAttribute("aria-current", active === "project-ops" ? "page" : "false");
    try {
      await BM.renderLayout(record, $("layout-grid"), {snapshot, catalog, project: selectedProject,
        projects: allowedProjects(), current: () => current === generation,
        events: recentEvents.get(selectedProject) || [], openProject, openJob});
    } finally { rendering = false; if (queued) { queued = false; render(); } }
  }
  function openProject(project) { selectedProject = project; active = "project-ops"; picker(); render(); }
  function openJob(id, reset = true) {
    selectedJob = id; if (reset) sequence = 0;
    jobStream?.close(); $("events-panel").hidden = false; $("events-title").textContent = `Job ${id} · connecting`;
    if (reset) $("events").replaceChildren();
    const source = new EventSource("/api/job-stream?" + new URLSearchParams({id})); jobStream = source;
    source.addEventListener("job", event => {
      if (jobStream !== source) return;
      try { const update = envelope(event).event; if (!Number.isSafeInteger(update.seq) || update.seq <= 0) throw new Error("Invalid event sequence. Inspect job show."); if (update.seq <= sequence) return; sequence = update.seq;
        $("events").append(BM.protectedText("li", update.message || update.step || update.state || update.type, "bm-feed__ev")); $("events-title").textContent = `Job ${id} · live`;
      } catch (value) { error(value); }
    });
    source.addEventListener("complete", event => { if (jobStream !== source) return; try { const job = envelope(event); $("events-title").textContent = `Job ${id} · ${job.state}`; source.close(); } catch (value) { error(value); } });
    source.addEventListener("api_error", event => { try { envelope(event); } catch (value) { error(value); } });
    source.onerror = () => { if (jobStream === source) $("events-title").textContent = `Job ${id} · reconnecting`; };
  }
  function connect() {
    fleet?.close(); clearTimeout(retry);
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
    source.addEventListener("api_error", event => { try { envelope(event); } catch (value) { error(value); } });
    source.addEventListener("reconnect", () => { $("connection").dataset.conn = "reconnecting"; $("connection").textContent = "Renewing connection"; });
    const liveNames = new Set(records.flatMap(record => record.document?.panels.map(panel => panel.live).filter(name => name && name !== "snapshot") || []));
    for (const name of liveNames) source.addEventListener(name, event => {
      if (fleet !== source) return;
      try { envelope(event); render(); }
      catch (value) { error(value); }
    });
    source.onerror = () => {
      if (fleet !== source || document.hidden) return;
      $("connection").dataset.conn = "disconnected"; $("connection").textContent = "Disconnected; reconnecting";
      error(new Error("The event stream disconnected. Reconnecting automatically; inspect the plugin logs if it persists."));
      if (source.readyState === EventSource.CLOSED) retry = setTimeout(connect, 2000);
    };
  }
  $("layout-picker").addEventListener("change", () => { active = $("layout-picker").value; render(); });
  $("project-picker").addEventListener("change", () => { selectedProject = $("project-picker").value; render(); });
  $("overview-tab").addEventListener("click", () => { active = "overview"; render(); });
  $("project-tab").addEventListener("click", () => { active = "project-ops"; render(); });
  $("refresh").addEventListener("click", connect);
  window.addEventListener("boxmunge-job", event => { openJob(event.detail); connect(); });
  document.addEventListener("visibilitychange", () => { if (document.hidden) { fleet?.close(); jobStream?.close(); clearTimeout(retry); } else { connect(); if (selectedJob) openJob(selectedJob, false); } });
  window.addEventListener("pagehide", () => { fleet?.close(); jobStream?.close(); clearTimeout(retry); });
  Promise.all([BM.api("/api/layouts"), BM.api("/api/catalog")]).then(([layouts, actions]) => {
    records = layouts.layouts; catalog = actions;
    $("layout-picker").replaceChildren(...records.map(record => { const option = BM.node("option", record.document?.title || record.id); option.value = record.id; return option; }));
    if (!records.length) throw new Error("No layouts were found. Restore layouts/overview.json and refresh.");
    connect();
  }).catch(error);
})();
