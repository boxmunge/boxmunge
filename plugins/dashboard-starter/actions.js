/* SPDX-License-Identifier: Apache-2.0 */
/* Action runner: low-risk actions run on click; passkey actions open the gate popup in the click,
   wait for the approval on the live stream (with a catch-up read after its lifetime), then run.
   Jobs started here are followed by polling /api/job (job events are refused to plugins) until they end.
   The gate's plan page is the one confirmation: this file never shows a confirmation dialog.

   BM.actions.run(spec, button) -> Promise<outcome>; it never rejects.
     spec: {action, project, params?, label?, passkey, name? (app actions), inline? (fixed adapter path)}
     outcome: {ok: true, data, job} | {ok: false, reason: cancelled|blocked|busy|denied|failed, message, job?}
     Job actions resolve when the job ends. Call run() synchronously from the click (or straight after
     `await BM.sheets.ask(...)` with no other await) so window.open stays inside the user gesture.
     Clicking the same button again while it waits for the passkey cancels the wait. */
"use strict";
(() => {
  const ID = /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/;
  const NAME = /^[a-z][a-z0-9_]{0,62}$/;
  const LIFETIME_MS = 120000, RECHECK_MS = 5000, POLL_MS = 1500;
  /** Inline (non-job) passkey actions: adapter path -> the action the approval is for. */
  const INLINE = {
    "/api/status-screens/create": "walls.create", "/api/status-screens/extend": "walls.extend", "/api/status-screens/end": "walls.end",
    "/api/status-screens/allow": "walls.allow", "/api/status-screens/link": "walls.link",
    "/api/settings/set-offsite": "settings.set_offsite", "/api/settings/clear-offsite": "settings.clear_offsite",
    "/api/settings/set-alerts": "settings.set_alerts", "/api/settings/clear-alerts": "settings.clear_alerts",
    "/api/settings/set-alert-channel": "settings.set_alert_channel", "/api/settings/clear-alert-channel": "settings.clear_alert_channel",
  };
  const ENDED = {
    expired: "The passkey step timed out. Nothing ran.",
    failed: "The passkey step did not finish. Nothing ran.",
    unavailable: "The passkey step is no longer open. Nothing ran.",
  };
  const CANCELLED = "Cancelled. Nothing ran.";
  const BLOCKED = "Your browser blocked the passkey window. Allow pop-ups for this page, then try again.";
  const BUSY = "Finish or cancel the open passkey step first.";

  /* ================= plain functions (tests load these through BM.actions._pure) ================= */

  /** The gate URL to open, or throws when it is not exactly this box's gate page for this approval. */
  function approveUrl(ui, approval, origin) {
    if (!ui || typeof ui !== "object") throw new Error("The box did not say where to approve. Reload the page.");
    if (!ui.fixture && !/^https:\/\/[a-z0-9.-]+$/.test(String(ui.auth_origin))) throw new Error("The box gave an invalid sign-in address. Nothing was sent.");
    if (!ID.test(String(approval?.approval_id))) throw new Error("The box sent an invalid approval. Nothing was sent.");
    const url = new URL(String(approval.approve_url), origin);
    const testGate = ui.fixture && ui.test_gate === true;
    const expectOrigin = ui.fixture && !testGate ? origin : ui.auth_origin;
    const expectPath = (ui.fixture && !testGate ? "/fixture-approve/" : "/approve/") + approval.approval_id;
    if (url.origin !== expectOrigin || url.pathname !== expectPath || url.search || url.hash || url.username || url.password)
      throw new Error("The approval link did not point at this box's sign-in page. Nothing was sent.");
    return url.href;
  }
  /** What an approval state means for the approval we wait on: wait, execute, or end with a message. */
  function approvalStep(id, state) {
    if (!state || state.approval_id !== id || state.status === "pending") return {next: "wait"};
    if (state.status === "approved") return {next: "execute"};
    return {next: "end", message: ENDED[state.status] || "The passkey step ended. Nothing ran."};
  }
  /** The catch-up read: our approval's state from GET /api/approvals; gone means unavailable. */
  const catchUp = (id, list) => (list || []).find(a => a.approval_id === id) || {approval_id: id, status: "unavailable"};
  /** App action arguments: JSON text with sorted keys; empty optional values are left out. */
  function appArguments(values = {}) {
    const out = {};
    for (const k of Object.keys(values || {}).sort()) { const v = values[k]; if (v !== undefined && v !== null && v !== "") out[k] = v; }
    return JSON.stringify(out);
  }
  /** The params the approval is bound to; execution sends exactly these. */
  function approvalParams(spec) {
    if (spec.inline) return spec.params || {};
    if (spec.action === "app.action") return {project: spec.project, name: spec.name, arguments: appArguments(spec.params)};
    return {...(spec.params || {}), project: spec.project};
  }
  /** The adapter call that executes the action. */
  function request(spec, approvalId) {
    const id = approvalId ? {approval_id: approvalId} : {};
    if (spec.inline) return {path: spec.inline, body: {params: spec.params || {}, approval_id: approvalId}};
    if (spec.action === "app.action") return {path: "/api/app-action", body: {...approvalParams(spec), ...id}};
    return {path: "/api/platform-action", body: {action: spec.action, params: approvalParams(spec), ...id}};
  }
  /** A spec that cannot work is a programming error: fail at once and loudly. */
  function check(spec) {
    if (!spec || typeof spec.action !== "string") throw new Error("BM.actions.run needs spec.action.");
    if (typeof spec.passkey !== "boolean") throw new Error(`BM.actions.run(${spec.action}) needs spec.passkey true or false.`);
    if (spec.inline) {
      if (INLINE[spec.inline] !== spec.action) throw new Error(`${spec.inline} is not the inline path for ${spec.action}.`);
      if (!spec.passkey) throw new Error(`${spec.action} always needs a passkey approval.`);
      return;
    }
    if (typeof spec.project !== "string" || !spec.project) throw new Error(`BM.actions.run(${spec.action}) needs spec.project.`);
    if (spec.action === "app.action" && !(typeof spec.name === "string" && NAME.test(spec.name))) throw new Error("App actions need spec.name (the declared action name).");
  }
  const finished = job => job?.state === "succeeded" || job?.state === "failed";
  const isJob = d => !!d && typeof d === "object" && ID.test(String(d.id)) && typeof d.state === "string";
  /** Plain on-screen text (two short sentences at most) plus the technical detail for "Details". */
  function errorText(e) {
    const raw = String(e?.message || e || "");
    return {text: BM.words.say(raw, "That did not work. Try again."), detail: raw + (e?.code ? ` (${e.code})` : "")};
  }
  /** Form fields from an app action's params_schema (JSON text or object). */
  function fieldsFromSchema(schema) {
    const s = typeof schema === "string" ? (schema ? JSON.parse(schema) : {}) : schema || {};
    const required = new Set(s.required || []);
    return Object.entries(s.properties || {}).map(([name, p]) => {
      const type = Array.isArray(p.enum) ? "enum" : ["integer", "number", "boolean"].includes(p.type) ? p.type : "string";
      return {name, type, label: p.title || BM.fmt.humanise(name), help: p.description || "", required: required.has(name),
        min: p.minimum, max: p.maximum, minLength: p.minLength, maxLength: p.maxLength, value: p.default,
        options: type === "enum" ? p.enum.map(v => ({value: v, label: BM.fmt.humanise(String(v))})) : undefined};
    });
  }

  /* ================= words for a spec or job ================= */
  const verb = spec => BM.words.action(spec.action, BM.store.entry(spec.action));
  function runText(spec) { return spec.runText || (spec.action === "app.action" || spec.inline ? "Running…" : verb(spec).run + "…"); }
  function doneText(spec) { return spec.action === "app.action" || spec.inline ? "Done" : verb(spec).done; }
  function stepLabel(action, name) {
    if (action === "app.action") return name ? BM.fmt.humanise(name) : "Run";
    return BM.words.action(action).label;
  }
  const appName = job => { try { return JSON.parse(job.params || "{}").name || ""; } catch { return ""; } };
  /** The job-like record words.jobTitle understands, for a spec that has no job yet. */
  const draftJob = (spec, state = "queued") => ({action: spec.action, project: spec.project, state,
    params: spec.action === "app.action" ? JSON.stringify({name: spec.name}) : "{}"});
  const ms = (a, b) => { const x = BM.fmt.time(a), y = BM.fmt.time(b); return Number.isFinite(x) && Number.isFinite(y) ? y - x : null; };

  /** Steps in plain words for a tracked entry, the pending approval ({spec, startedAt}) or a bare job record.
      Each: {label, status: done|now|todo|failed, passkey?, ms?}. */
  function plan(x) {
    const job = x.job !== undefined ? x.job : x.spec ? null : x, spec = x.spec || null, out = [];
    if (spec?.passkey) out.push({label: "Approve with passkey", status: job ? "done" : "now", passkey: true,
      ms: job && x.approvedAt && x.waitedFrom ? x.approvedAt - x.waitedFrom : null});
    if (!job) { out.push({label: stepLabel(spec.action, spec.name), status: "todo"}); return out; }
    const st = job.state, started = !!job.started_at || st === "running" || st === "succeeded";
    out.push({label: "Start", status: st === "queued" ? "now" : started ? "done" : "failed", ms: ms(job.created_at, job.started_at)});
    out.push({label: stepLabel(job.action, appName(job)), status: !started ? "todo" : st === "running" ? "now" : st === "succeeded" ? "done" : "failed",
      ms: finished(job) && started ? ms(job.started_at, job.finished_at) : null});
    return out;
  }
  function progress(steps, job) {
    if (finished(job)) return 1;
    const done = steps.filter(s => s.status === "done").length, now = steps.some(s => s.status === "now") ? 0.5 : 0;
    return steps.length ? (done + now) / steps.length : 0;
  }

  /* ================= button state: busy, waiting, then the result on the button itself ================= */
  const {esc, ic} = BM.ui;
  const DONE_MS = 3000, FAIL_MS = 10000, LONG_MS = 3000;
  /** Remember the resting button once; its width is held so a result never shifts the group. */
  function hold(button) {
    if (button._bmRest) return;
    button._bmRest = {html: button.innerHTML, tip: button.getAttribute("data-tip"), aria: button.getAttribute("aria-label"), disabled: button.disabled};
    if (button.offsetWidth) button.style.minWidth = `${button.offsetWidth}px`;
  }
  function restore(button) {
    const rest = button?._bmRest; if (!rest) return;
    clearTimeout(button._bmFlash); button._bmFlash = 0;
    if (button._bmOpen) { button.removeEventListener("click", button._bmOpen, true); button._bmOpen = null; }
    button.innerHTML = rest.html; button.disabled = rest.disabled; button._bmRest = null; button.style.minWidth = "";
    button.classList.remove("busy", "waiting", "res-ok", "res-fail"); button.removeAttribute("aria-busy");
    for (const [k, v] of [["data-tip", rest.tip], ["aria-label", rest.aria]]) v == null ? button.removeAttribute(k) : button.setAttribute(k, v);
    BM.ui.refreshTip?.(button);
  }
  function setButton(button, mode, text) {
    if (!button) return;
    restore(button);
    if (mode === "rest") return;
    hold(button);
    button.classList.add("busy"); button.setAttribute("aria-busy", "true");
    if (mode === "wait") {
      button.classList.add("waiting"); button.disabled = false;
      if (!button.classList.contains("ibtn")) button.textContent = "Waiting for passkey…";
      button.setAttribute("data-tip", "Approve in the passkey window. Click to cancel.");
      button.setAttribute("aria-label", "Waiting for passkey. Activate to cancel.");
    } else {
      // Keep the label (the spinner replaces the icon) so the group does not move; the words go in the tooltip.
      button.disabled = true;
      button.setAttribute("data-tip", text); button.setAttribute("aria-label", text);
    }
    BM.ui.refreshTip?.(button);
  }
  /** Success on the button: a tick and "Done" for 3 s, then the button comes back. */
  function flashDone(button, text) {
    if (!button?.isConnected) return;
    restore(button); hold(button);
    button.classList.add("res-ok");
    button.innerHTML = button.classList.contains("ibtn") ? ic("check") : `${ic("check")}<span>${esc(text)}</span>`;
    button.setAttribute("data-tip", text); button.setAttribute("aria-label", text);
    button._bmFlash = setTimeout(() => restore(button), DONE_MS);
  }
  /** Failure on the button: "Failed · Details". A click opens the job sheet (or the error) instead of running again. */
  function flashFail(button, fail, job) {
    if (!button?.isConnected) return;
    restore(button); hold(button);
    button.classList.add("res-fail");
    button.innerHTML = button.classList.contains("ibtn") ? ic("fail") : `${ic("fail")}<span>Failed</span><span class="dl">Details</span>`;
    const words = [fail.what, fail.next].filter(Boolean).join(" ");
    button.setAttribute("data-tip", words); button.setAttribute("aria-label", `Failed. ${words} Activate for details.`);
    button._bmOpen = ev => { ev.stopImmediatePropagation(); ev.preventDefault(); restore(button); details(fail, job); };
    button.addEventListener("click", button._bmOpen, true);
    button._bmFlash = setTimeout(() => restore(button), FAIL_MS);
  }
  function details(fail, job) {
    if (job) { BM.router.go(BM.router.route.project, "job", job.id); return; }
    BM.sheets.show({title: "Failed", body: `<div class="result c-danger">${ic("fail")}<span><b>${esc(fail.what)}</b><span class="sub">${esc(fail.next || "")}</span></span></div>`
      + (fail.raw ? `<details class="tech"><summary>Details</summary><p class="d">${esc(fail.raw)}</p></details>` : "")});
  }
  /** Failure words: strings.js's classifier when present, else the plain sentence and a generic next step. */
  const NEXT = {
    worker_lost: "Check what it changed before you start it again.",
    expired: "It never started. Start it again if you still need it.",
    stale_approval: "The project changed after you approved. Start it again.",
  };
  // Box settings approvals bind the box's settings, not a project.
  const SETTINGS_NEXT = {stale_approval: "Your box settings changed after you approved; check them and try again."};
  const nextStep = (action, code) => (String(action || "").startsWith("settings.") && SETTINGS_NEXT[code]) || NEXT[code];
  function failure(message, action, code) {
    const raw = String(message || "");
    const f = BM.words.failure?.(raw, action), next = nextStep(action, code);
    if (f) return {what: f.what, next: next || f.next, raw: f.raw ?? raw};
    return {what: BM.words.say(raw, "It failed."), next: next || "Check the project, then try again.", raw};
  }
  /** Notices for things that ran nothing (blocked, busy, cancelled, timed out): one line, no layout change. */
  const notice = text => BM.ui.toast(text, "warn", "warn");

  /* ================= approvals ================= */
  let pending = null;          // {spec, button, popup, resolve, startedAt, id, timer}
  /** What became of the last passkey wait: {startedAt, jobId, done, message}; the job sheet follows it to the job. */
  let handoff = null;
  const emitPending = () => { BM.emit("job", {job: null, pending: pending && {spec: pending.spec, startedAt: pending.startedAt}}); tick(); };

  function run(spec, button) {
    check(spec);
    if (pending) {
      if (button && pending.button === button) { cancel(); return Promise.resolve({ok: false, reason: "cancelled", message: CANCELLED}); }
      notice(BUSY);
      return Promise.resolve({ok: false, reason: "busy", message: BUSY});
    }
    if (button?.getAttribute("aria-busy") === "true") return Promise.resolve({ok: false, reason: "busy", message: "Already running."});
    restore(button);
    if (!spec.passkey) { setButton(button, "busy", runText(spec)); return execute(spec, null, button, null); }
    // Open the window now, inside the click; it learns its address once the approval exists.
    const popup = window.open("about:blank", "_blank", "popup,width=560,height=720");
    if (!popup) { notice(BLOCKED); return Promise.resolve({ok: false, reason: "blocked", message: BLOCKED}); }
    return new Promise(resolve => {
      const p = pending = {spec, button, popup, resolve, startedAt: Date.now(), id: null, timer: 0};
      setButton(button, "wait"); emitPending(); requestApproval(p);
      setTimeout(() => { if (pending === p) emitPending(); }, LONG_MS + 100);   // now long enough for the jobline
    });
  }
  async function requestApproval(p) {
    try {
      const ui = await BM.store.loadUi();
      // No return_to: the gate then closes its passkey window instead of loading a second dashboard in it.
      const approval = await BM.http.post("/api/approval", {action: p.spec.action, params: approvalParams(p.spec)});
      const href = approveUrl(ui, approval, location.origin);
      if (pending !== p) return;                 // cancelled meanwhile; the unused approval expires
      p.id = approval.approval_id;
      later(p, LIFETIME_MS);
      p.popup.location.replace(href);
    } catch (e) {
      if (pending !== p) return;
      try { p.popup.close(); } catch { /* already gone */ }
      const t = errorText(e);
      end(p, {ok: false, reason: "failed", message: t.text}, failure(e?.message, p.spec.action, e?.code));
    }
  }
  function end(p, outcome, fail) {
    clearTimeout(p.timer); pending = null;
    handoff = {startedAt: p.startedAt, jobId: null, done: true, message: outcome.message};
    setButton(p.button, "rest");
    if (fail) flashFail(p.button, fail, null); else notice(outcome.message);
    emitPending(); p.resolve(outcome);
  }
  function settleApproval(p, state) {
    if (pending !== p || !p.id) return;
    const step = approvalStep(p.id, state);
    if (step.next === "wait") return;
    if (step.next === "end") { end(p, {ok: false, reason: "denied", message: step.message}); return; }
    const h = handoff = {startedAt: p.startedAt, jobId: null, done: false, message: ""};
    clearTimeout(p.timer); pending = null; emitPending();
    setButton(p.button, "busy", runText(p.spec));
    execute(p.spec, p.id, p.button, p.startedAt).then(o => {
      Object.assign(h, {done: true, jobId: o.job?.id || h.jobId, message: o.ok ? "Done." : o.message});
      if (!o.job) BM.emit("job", {job: null, pending: null});
      p.resolve(o);
    });
  }
  /** After the approval's lifetime, read its state rather than assume it expired. */
  function later(p, delay) {
    clearTimeout(p.timer);
    p.timer = setTimeout(async () => {
      if (pending !== p) return;
      const state = await readApproval(p);
      if (pending !== p) return;
      if (state) settleApproval(p, state);
      if (pending === p) later(p, RECHECK_MS);
    }, delay);
  }
  async function readApproval(p) {
    try { return catchUp(p.id, (await BM.http.get("/api/approvals")).approvals); }
    catch { return null; }                        // retried on the next recheck; Cancel stays available
  }
  /** Stop waiting for the passkey. A passkey used in the gate window afterwards runs nothing here. */
  function cancel() {
    if (!pending) return false;
    const p = pending;
    try { p.popup.close(); } catch { /* severed by COOP */ }
    end(p, {ok: false, reason: "cancelled", message: CANCELLED});
    return true;
  }
  BM.on("approval", state => { if (pending) settleApproval(pending, state); });
  // The stream came back: approval events may have been missed, so read the state once.
  BM.on("live", async ({state}) => {
    const p = pending;
    if (state !== "live" || !p?.id) return;
    const s = await readApproval(p);
    if (s) settleApproval(p, s);
  });

  /* ================= execution and job following ================= */
  const jobs = new Map();      // id -> {job, spec, button, resolve, startedAt, waitedFrom, approvedAt, steps, endedAt?}
  async function execute(spec, approvalId, button, waitedFrom) {
    const {path, body} = request(spec, approvalId);
    let data;
    try { data = await BM.http.post(path, body); }
    catch (e) {
      const t = errorText(e);
      flashFail(button, failure(e?.message, spec.action, e?.code), null);
      return {ok: false, reason: "failed", message: t.text};
    }
    if (spec.inline || !isJob(data)) {
      flashDone(button, doneText(spec));
      invalidate(spec); return {ok: true, data, job: null};
    }
    return new Promise(resolve => {
      const entry = {job: data, spec, button, resolve, startedAt: Date.now(), waitedFrom, approvedAt: approvalId ? Date.now() : null, steps: []};
      entry.steps = plan(entry);
      jobs.set(data.id, entry);
      if (handoff && waitedFrom && handoff.startedAt === waitedFrom) handoff.jobId = data.id;
      BM.emit("job", {job: data, entry});
      if (finished(data)) settle(entry);
      else { poll.schedule(); tick(); setTimeout(() => { if (!entry.endedAt) BM.emit("job", {job: entry.job, entry}); }, LONG_MS + 100); }
    });
  }
  const running = () => [...jobs.values()].filter(e => !e.endedAt && !e.lost);
  const poll = {
    timer: 0,
    schedule() { if (!this.timer && running().length) this.timer = setTimeout(() => this.run(), POLL_MS); },
    async run() {
      this.timer = 0;
      for (const entry of running()) {
        // While live, the box pushes a job's changes in its snapshot within a second: no need to ask.
        if (BM.store.live === "live" && BM.store.snap.jobs?.collected_at && (BM.store.snap.jobs.jobs || []).some(j => j.id === entry.job.id)) continue;
        try { update(entry, await BM.http.get(BM.http.q("/api/job", {id: entry.job.id}))); }
        catch (e) {
          // Signed out or refused: polling again cannot help. Say so on the job and stop following it.
          if (e.status === 401 || e.status === 403) { entry.lost = errorText(e).text; BM.emit("job", {job: entry.job, entry}); }
        }
      }
      this.schedule();
    },
  };
  function update(entry, job) {
    if (!isJob(job) || job.id !== entry.job.id) return;
    const before = entry.job;
    entry.job = job; entry.steps = plan(entry);
    if (job.state !== before.state || job.started_at !== before.started_at || job.finished_at !== before.finished_at) BM.emit("job", {job, entry});
    if (finished(job) && !entry.endedAt) settle(entry);
  }
  // The snapshot carries recent jobs too: take a newer state from it for free.
  BM.on("snapshot", snap => {
    for (const entry of running()) {
      const rec = (snap.jobs?.jobs || []).find(j => j.id === entry.job.id);
      if (rec && rec.state !== entry.job.state) update(entry, rec);
    }
  });
  function settle(entry) {
    const job = entry.job, ok = job.state === "succeeded", spec = entry.spec;
    entry.endedAt = Date.now();
    const fail = !ok && failure(job.error?.message, job.action, job.error?.code);
    const message = ok ? doneText(spec) : fail.what;
    if (ok) flashDone(entry.button, message); else flashFail(entry.button, fail, job);
    invalidate(spec);
    // One report: no toast while the project (or this job) is on screen; the button and Activity say it.
    const r = BM.router.route;
    if (!(r.overlay === "job" && r.arg === job.id) && r.project !== job.project) BM.ui.toast(BM.words.jobTitle(job), ok ? "check" : "fail", ok ? "" : "danger");
    BM.emit("job", {job, entry});
    entry.resolve(ok ? {ok: true, job, data: job.result ?? null} : {ok: false, reason: "failed", message, job});
  }
  function invalidate(spec) {
    if (spec.project) for (const p of ["/api/project", "/api/backups", "/api/app-data"]) BM.cache.invalidate(BM.http.q(p, {project: spec.project}));
    BM.cache.invalidate("/api/jobs");
    if (spec.inline) BM.cache.invalidate(spec.inline.split("/").slice(0, 3).join("/"));
  }

  /* ================= elapsed ticker (DOM only, never fetches) ================= */
  let ticker = 0;
  function tick() {
    const live = !!pending || running().length > 0;
    if (live && !ticker) ticker = setInterval(paintElapsed, 1000);
    if (!live && ticker) { clearInterval(ticker); ticker = 0; }
  }
  function paintElapsed() {
    tick();
    if (typeof document === "undefined") return;
    for (const el of document.querySelectorAll("[data-bm-since]")) el.textContent = BM.fmt.duration(Date.now() - Number(el.dataset.bmSince));
  }
  /** Elapsed markup: ticks while running; fixed once ended. */
  const elapsed = (from, to) => to ? `<span class="num">${esc(BM.fmt.duration(to - from))}</span>`
    : `<span class="num" data-bm-since="${Number(from)}">${esc(BM.fmt.duration(Date.now() - from))}</span>`;

  /* ================= jobline: the project screen's one-line follower ================= */
  /** The passkey wait or the newest job started here for a project, or null. */
  function latest(project) {
    if (pending && pending.spec.project === project) return {pending: {spec: pending.spec, startedAt: pending.startedAt}};
    let best = null;
    for (const e of jobs.values()) if (e.job.project === project && (!best || e.startedAt > best.startedAt)) best = e;
    return best && {entry: best};
  }
  function jobline(project) {
    const l = latest(project); if (!l) return "";
    const p = BM.router.route.project;
    if (!long(l.pending || l.entry)) return "";
    if (l.pending) {
      const s = l.pending.spec;
      return `<div class="jobline c-passkey" role="status"><span class="spin jl-mk"></span><span class="grow"><b>${esc(BM.words.jobTitle(draftJob(s)))}</b> <span class="t3">Waiting for passkey</span></span>`
        + `${elapsed(l.pending.startedAt)}<button class="btn sm ghost" type="button" data-bm-cancel${BM.ui.tip("Stop waiting. Nothing runs.")}>Cancel</button></div>`;
    }
    const e = l.entry, job = e.job, done = finished(job);
    const now = e.steps.find(s => s.status === "now");
    const sub = e.lost ? e.lost : done ? (job.state === "succeeded" ? doneText(e.spec) : failure(job.error?.message, job.action, job.error?.code).what) : now?.label || "";
    const mark = done ? ic(job.state === "succeeded" ? "check" : "fail", "jl-mk") : `<span class="spin jl-mk"></span>`;
    return `<div class="jobline c-${done ? BM.words.JOB_TONE[job.state] : "accent"}" role="status">${mark}<span class="grow"><b>${esc(BM.words.jobTitle(job))}</b> <span class="t3">${esc(sub)}</span></span>`
      + `${elapsed(e.startedAt, e.endedAt)}<a class="btn sm ghost" href="${esc(BM.router.href(p, "job", job.id))}">Details</a></div>`;
  }
  if (typeof document !== "undefined") document.addEventListener("click", ev => { if (ev.target.closest?.("[data-bm-cancel]")) cancel(); });

  /** Only jobs (and passkey waits) running longer than ~3 s earn a jobline or the top pill. */
  const long = x => !!x && ((x.endedAt || Date.now()) - x.startedAt) > LONG_MS;
  const busy = project => (pending?.spec.project === project) || running().some(e => e.job.project === project);

  BM.actions = {
    run, cancel, jobs, jobline, plan, progress, busy, latest, elapsed, fieldsFromSchema, draftJob, failure, long,
    get handoff() { return handoff; },
    get pending() { return pending && {spec: pending.spec, startedAt: pending.startedAt}; },
    _pure: {approveUrl, approvalStep, catchUp, appArguments, approvalParams, request, check, finished, errorText, plan, progress},
  };
})();
