/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
const $ = (id) => document.getElementById(id);
let projects = [];
let selectedJob = null;
let selectedProject = null;
let fleetStream = null;
let jobStream = null;
let detailRequest = 0;
let lastSequence = 0;
const statusNames = {
  ok: ["Healthy", ""], failing: ["Needs attention", "bad"],
  quarantined: ["Quarantined", "bad"], paused: ["Paused", "warn"],
  pause_incomplete: ["Pause incomplete", "bad"], critical_stopped: ["Stopped", "bad"],
  staged: ["Staged", "warn"], pre_registered: ["Not deployed", "warn"],
  awaiting_deploy: ["Awaiting deploy", "warn"], error: ["Unreadable", "bad"],
  unknown: ["Unknown", "warn"]
};

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function pill(label, tone = "") { return el("span", label, `pill ${tone}`); }
function date(value) {
  if (!value) return "No release yet";
  const parsed = new Date(value);
  return Number.isNaN(parsed.valueOf()) ? "Unknown time" : parsed.toLocaleString([], {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit"
  });
}

async function api(path, signal) {
  const response = await fetch(path, {cache: "no-store", signal});
  let body;
  try { body = await response.json(); }
  catch { throw new Error("The preview returned an unreadable response. Restart plugins/dev_server.py."); }
  if (!response.ok || !body.ok) throw new Error(body.error?.message ||
    `The fixture returned HTTP ${response.status}. Restart boxmunge-apid --dev and refresh.`);
  return body.data;
}

function showError(error) {
  $("error").textContent = error.message;
  $("error").hidden = false;
  $("updated").textContent = "Refresh failed · displayed data may be stale";
}

function renderProjects() {
  const query = $("search").value.trim().toLowerCase();
  const cards = projects.filter((p) => p.project.toLowerCase().includes(query)).map((p) => {
    const card = el("article", undefined, "project-card");
    const [label, tone] = statusNames[p.status] || ["Other", "warn"];
    const top = el("div", undefined, "card-top");
    top.append(el("span", p.project.slice(0, 1).toUpperCase(), "monogram"), pill(label, tone));
    const copy = p.error || p.quarantine?.explanation ||
      (p.status === "ok" ? "Running smoothly. Your latest health check passed." :
        p.status === "paused" ? "Taking a pause. Production traffic is held." :
        p.status === "pre_registered" ? "Registered and ready for a first release." :
          "Open project notes for the latest state.");
    const bottom = el("div", undefined, "card-footer");
    const button = el("button", "Open notes ↗");
    button.type = "button";
    button.setAttribute("aria-label", `Open notes for ${p.project}`);
    button.addEventListener("click", () => openProject(p.project));
    bottom.append(el("span", date(p.deployed_at)), button);
    card.append(top, el("h3", p.project), el("p", copy, "card-copy"), bottom);
    return card;
  });
  $("project-list").replaceChildren(...(cards.length ? cards :
    [el("p", projects.length ? "No projects match. Try another name." :
      "This fixture has no projects. Recreate it with boxmunge-apid --make-fixture.", "empty")]));
}

async function openProject(name, scroll = true) {
  selectedProject = name;
  const request = ++detailRequest;
  $("detail-section").hidden = false;
  $("detail-title").textContent = name;
  $("detail").replaceChildren(el("p", "Reading project notes…"));
  if (scroll) $("detail-section").scrollIntoView({block: "nearest"});
  try {
    const [project, security] = await Promise.all([
      api(`/api/project?project=${encodeURIComponent(name)}`),
      api(`/api/security?project=${encodeURIComponent(name)}`)
    ]);
    if (request !== detailRequest || selectedProject !== name) return;
    const release = el("div");
    release.append(el("h3", "Release & health"),
      el("p", `Lifecycle: ${project.lifecycle}. ${project.health.failure_reason || "No health failure reported."}`),
      el("p", `Current release: ${project.deploy.current_ref || "None"}`),
      el("p", `Deployed: ${date(project.deploy.deployed_at)}`));
    if (project.staging.active) release.append(el("p", `Staging: ${project.staging.ref} (${project.staging.state})`));
    if (project.paused) release.append(el("p", `Paused: ${project.paused.reason || "No reason recorded"}`));
    if (project.install) release.append(el("p", `Open install: ${project.install.phase}. Inspect it over SSH before another deployment.`));
    const findings = el("div");
    findings.append(el("h3", "Security notes"));
    const list = el("ul");
    for (const finding of security.findings || []) {
      list.append(el("li", `${finding.cve_id} · ${finding.effective_severity || finding.base_severity || "Other"} · ${finding.disposition}`));
    }
    if (!list.childNodes.length) findings.append(el("p", "No findings reported in the fixture."));
    findings.append(list, el("p", "App data panels and control actions require the planned app bridge and passkey gate. This preview sends only observe calls."));
    $("detail").replaceChildren(release, findings);
  } catch (error) {
    if (request === detailRequest) $("detail").replaceChildren(el("p", error.message, "error"));
  }
}

function renderJobs(jobs) {
  const rows = jobs.map((job) => {
    const row = el("div", undefined, "job-row");
    const title = el("button", job.action.replaceAll(".", " / "), "job-label");
    title.type = "button";
    title.append(el("small", `${job.project || "Platform"} · ${job.id.slice(-8)}`));
    title.addEventListener("click", () => { selectedJob = job.id; loadEvents(true); });
    const time = el("time", date(job.finished_at || job.created_at));
    time.dateTime = job.finished_at || job.created_at;
    const tone = job.state === "failed" ? "bad" : job.state === "succeeded" ? "" : "warn";
    row.append(el("span", job.state === "succeeded" ? "↗" : "·", "job-icon"),
      title, time, pill(job.state, tone));
    return row;
  });
  $("jobs").replaceChildren(...(rows.length ? rows : [el("p", "No jobs recorded yet.", "empty")]));
}

function streamData(event) {
  const body = JSON.parse(event.data);
  if (!body.ok) throw new Error(body.error?.message || "Event stream failed; restart boxmunge-apid --dev.");
  return body.data;
}

function loadEvents(scroll = false) {
  if (!selectedJob) return;
  jobStream?.close();
  lastSequence = 0;
  $("events-panel").hidden = false;
  $("events-title").textContent = `Job ${selectedJob.slice(-8)} · connecting…`;
  $("events").replaceChildren();
  if (scroll) $("events-panel").scrollIntoView({block: "nearest"});
  const source = new EventSource(`/api/job-stream?id=${encodeURIComponent(selectedJob)}`);
  jobStream = source;
  source.addEventListener("job", (message) => {
    try {
      const event = streamData(message).event;
      if (!Number.isSafeInteger(event.seq) || event.seq <= 0) throw new Error("Invalid event sequence. Inspect job show.");
      if (event.seq <= lastSequence) return; // resumed delivery can overlap a displayed event
      lastSequence = event.seq;
      $("events-title").textContent = `Job ${selectedJob.slice(-8)} · live event log`;
      $("events").append(el("li", `${date(event.ts)} · ${event.message || event.step || event.state || event.type}`));
    } catch (error) { showError(error); }
  });
  source.addEventListener("complete", (message) => {
    try {
      const job = streamData(message);
      $("events-title").textContent = `Job ${job.id.slice(-8)} · ${job.state}`;
      if (job.error) $("events").append(el("li", job.error.message, "error"));
      if (!$("events").childNodes.length) $("events").append(el("li", "No events were recorded. The job record holds the outcome."));
      source.close();
    } catch (error) { showError(error); }
  });
  source.addEventListener("api_error", (message) => {
    try { streamData(message); } catch (error) { showError(error); }
  });
  source.onerror = () => {
    if (source.readyState !== EventSource.CLOSED) {
      $("events-title").textContent = `Job ${selectedJob.slice(-8)} · disconnected, reconnecting…`;
    }
  };
}

function renderSnapshot(data) {
  const {status, health, jobs} = data;
  projects = status.projects;
  $("total").textContent = projects.length;
  $("healthy").textContent = projects.filter((p) => p.status === "ok").length;
  $("attention").textContent = projects.filter((p) => p.status !== "ok" &&
    p.status !== "pre_registered" && p.status !== "staged").length;
  $("checks").textContent = `${health.checks.filter((c) => c.status === "ok").length}/${health.checks.length}`;
  $("check-label").textContent = health.healthy ? "host checks passing" : "host needs attention";
  renderProjects();
  renderJobs(jobs.jobs);
  if (jobs.unreadable?.length) throw new Error(
    `${jobs.unreadable.length} job record(s) cannot be read. Inspect jobs.list in the fixture API.`);
  $("updated").textContent = `Live · snapshot ${new Date().toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"})}`;
  $("error").hidden = true;
  if (selectedProject) openProject(selectedProject, false);
}

function refresh() {
  fleetStream?.close();
  $("updated").textContent = "Connecting to live fixture stream…";
  const source = new EventSource("/api/live");
  let rotating = false;
  fleetStream = source;
  source.addEventListener("snapshot", (event) => {
    try { rotating = false; renderSnapshot(streamData(event)); } catch (error) { showError(error); }
  });
  source.addEventListener("reconnect", () => {
    rotating = true;
    $("updated").textContent = "Renewing live connection…";
  });
  source.addEventListener("api_error", (event) => {
    try { streamData(event); } catch (error) { showError(error); }
  });
  source.onerror = () => {
    if (rotating) return;
    showError(new Error("The fixture event stream disconnected. Reconnecting automatically; start boxmunge-apid --dev if it stopped."));
  };
}

$("search").addEventListener("input", renderProjects);
$("refresh").addEventListener("click", refresh);
$("close-detail").addEventListener("click", () => {
  selectedProject = null; ++detailRequest; $("detail-section").hidden = true;
});
$("theme").addEventListener("change", () => { document.documentElement.dataset.theme = $("theme").value; });
$("mode").addEventListener("click", () => {
  const dark = document.documentElement.dataset.mode !== "dark";
  document.documentElement.dataset.mode = dark ? "dark" : "light";
  $("mode").textContent = dark ? "Light mode" : "Dark mode";
  $("mode").setAttribute("aria-pressed", String(dark));
});
document.addEventListener("visibilitychange", () => {
  if (document.hidden) { fleetStream?.close(); jobStream?.close(); }
  else { refresh(); if (selectedJob) loadEvents(); }
});
window.addEventListener("pagehide", () => { fleetStream?.close(); jobStream?.close(); });
refresh();
