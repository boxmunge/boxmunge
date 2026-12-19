/* SPDX-License-Identifier: Apache-2.0 */
/* Sheets: one side drawer (a bottom sheet on phones) for the job, the jobs list, logs, a generic
   show() and the action sheet ask() that collects input before an action runs.
   Routed kinds (job, jobs, logs) open and close through main.js; show() and ask() are unrouted,
   so this file handles their scrim, Escape and focus itself.

   ask({title, help?, fields? | choices?, confirmLabel, passkey?}) resolves inside the confirm click:
     fields -> {name: typedValue} (empty optional fields left out); choices -> the chosen value; null on cancel.
   Call BM.actions.run() straight after `await ask(...)`, with no other await, so the passkey window
   opens within the same click. */
"use strict";
(() => {
  const {$, esc, ic, tip, patch} = BM.ui;
  const ID = /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/;
  let el = null, cur = null;     // cur: {kind, arg, project, routed, resolve?, back, fields?, choices?}

  /* Result words per action (what happened). Candidates for strings.js. */
  const RESULT = {
    "project.backup": "Backup saved", "project.deploy": "New release is live", "project.rollback": "Previous release is live",
    "project.restore": "Data restored", "project.pause": "Maintenance page is showing", "project.resume": "Serving traffic",
    "project.promote": "Staged release is live", "project.unstage": "Staged release discarded", "project.rescan": "Scan finished",
    "project.stage": "Release staged",
  };
  const SHORT_MS = 2000;        // durations under this are noise and are not shown
  function by(principal, passkey) {
    const p = String(principal || "");
    const who = p.startsWith("operator") ? "Command line" : p.startsWith("plugin:") ? "Dashboard" : /system|timer|schedule/.test(p) ? "Schedule" : p ? BM.fmt.humanise(p.split(":").pop()) : "Unknown";
    return passkey ? `${who}, passkey` : who;
  }
  const secs = ms => ms == null || ms < SHORT_MS ? "" : ms < 60000 ? `${(ms / 1000).toFixed(1)} s` : BM.fmt.duration(ms);

  /* ================= frame, focus and closing ================= */
  function frame(title, closeTip) {
    el.innerHTML = `<div class="mh"><h2 id="sheet-h"></h2><button class="btn ghost ibtn" type="button" data-close aria-label="Close"${tip(closeTip || "Close")}>${ic("x")}</button></div>`
      + `<div class="mb"></div><div class="sheet-f"></div>`;
    setTitle(title);
  }
  const setTitle = t => { const h = $("#sheet-h", el); if (h.textContent !== t) h.textContent = t; };
  const body = () => $(".mb", el), foot = () => $(".sheet-f", el);
  /** The element the current state lives in: the sheet, or the ask popover on desktop. */
  const root = () => cur?.root || el;
  function enter(state) {
    const back = cur ? cur.back : document.activeElement;
    if (cur?.resolve) cur.resolve(null);
    if (cur?.root === pop && state.root !== pop) hidePop();
    cur = {...state, back};
    if (state.root === pop) return;
    el.hidden = false;
    if (!state.routed) $("#scrim").hidden = false;
  }
  function focusIn(target) { (target || $("[data-close]", root()))?.focus({preventScroll: true, focusVisible: false}); }
  function close() {
    if (!cur) return;
    const c = cur; cur = null;
    if (c.root === pop) hidePop();
    else {
      el.hidden = true; el.innerHTML = ""; el.removeAttribute("data-kind");
      if (!c.routed && !BM.router.route.overlay) $("#scrim").hidden = true;
    }
    if (c.resolve) c.resolve(null);
    if (c.back?.isConnected) c.back.focus({preventScroll: true, focusVisible: false});
  }

  /* ---------- the ask popover (desktop, a short form anchored to its button) ---------- */
  let pop = null, lastPress = null;
  function popEl() {
    if (pop) return pop;
    pop = document.createElement("div");
    pop.className = "popask"; pop.hidden = true;
    pop.setAttribute("role", "dialog"); pop.setAttribute("aria-labelledby", "pop-h");
    pop.addEventListener("click", onClick);
    pop.addEventListener("submit", e => e.preventDefault());
    document.body.append(pop);
    return pop;
  }
  function placePop() {
    const a = cur?.anchor; if (!pop || pop.hidden || !a?.isConnected) return;
    const r = a.getBoundingClientRect(), w = pop.offsetWidth, h = pop.offsetHeight;
    const left = Math.max(8, Math.min(innerWidth - w - 8, r.right - w));
    const top = r.bottom + 6 + h <= innerHeight - 8 ? r.bottom + 6 : Math.max(8, r.top - h - 6);
    pop.style.left = `${left}px`; pop.style.top = `${top}px`;
  }
  function hidePop() {
    pop.hidden = true; pop.innerHTML = "";
    removeEventListener("scroll", placePop, true); removeEventListener("resize", placePop);
  }
  /** The button the owner just pressed: ask() anchors to it when the caller passes no anchor. */
  function pressed() {
    if (lastPress && performance.now() - lastPress.at < 3000 && lastPress.btn?.isConnected) return lastPress.btn;
    const a = document.activeElement;
    return a?.tagName === "BUTTON" ? a : null;
  }
  /** Close from inside the sheet: routed kinds leave the route, unrouted ones just close. */
  const dismiss = () => cur?.routed ? BM.router.closeOverlay() : close();

  /* ================= routed: job, jobs, logs ================= */
  function open(kind, arg, project) {
    const same = cur && cur.kind === kind && cur.arg === arg && cur.project === project;
    if (!same) {
      enter({kind, arg, project, routed: true});
      el.dataset.kind = kind;
      frame(kind === "jobs" ? "Jobs" : kind === "logs" ? `${project || "Box"} logs` : "Job", kind === "job" ? "Close. The job keeps running." : "Close");
    }
    if (kind === "logs") {
      if (!same) {
        if (BM.project?.renderLogs) BM.project.renderLogs(body(), project);
        else body().innerHTML = `<p class="empty">Logs are not available here.</p>`;
        foot().hidden = true;
      }
    } else render();
    if (!same) focusIn();
  }
  function render() {
    if (cur?.kind === "job") renderJob();
    else if (cur?.kind === "jobs") renderJobs();
  }

  /** The job to show: the passkey wait, a job started here, the snapshot's record, or the cached read. */
  function source(arg, project) {
    const A = BM.actions;
    if (arg === "pending") {
      if (A.pending) return {x: A.pending};
      const h = A.handoff;
      if (h?.jobId) { location.replace(BM.router.href(BM.router.route.project, "job", h.jobId)); return {wait: true}; }
      if (h && !h.done) return {wait: true};
      return {missing: h?.message || "Nothing is waiting for your passkey."};
    }
    if (!ID.test(String(arg))) return {missing: "This job is not available."};
    const entry = A.jobs.get(arg);
    if (entry) return {x: entry, job: entry.job};
    const path = BM.http.q("/api/job", {id: arg});
    const rec = (BM.store.snap.jobs?.jobs || []).find(j => j.id === arg) || BM.cache.peek(path);
    if (rec) return {x: rec, job: rec};
    BM.cache.read(path).then(() => cur?.arg === arg && render())
      .catch(e => { if (cur?.arg === arg) patch(body(), `<p class="problem">${ic("warn")}<span class="grow">${esc(BM.words.say(e.message))}</span></p>`); });
    return {wait: true};
  }
  function renderJob() {
    const s = source(cur.arg, cur.project);
    if (s.wait) { if (!body()._bmHtml) body().innerHTML = `<span class="skel"></span><span class="skel"></span>`; return; }
    if (s.missing) { setTitle("Job"); patch(body(), `<p class="empty">${esc(s.missing)}</p>`); jobFoot(null); return; }
    const {x, job} = s, A = BM.actions, W = BM.words;
    const spec = x.spec || null, steps = A.plan(x);
    const state = job ? job.state : "approval";
    const done = job && (state === "succeeded" || state === "failed");
    const tone = !job ? "passkey" : done ? W.JOB_TONE[state] : "accent";
    const title = W.jobTitle(job || A.draftJob(spec));
    const action = job ? job.action : spec.action;
    const from = x.startedAt ? (x.waitedFrom || x.startedAt) : BM.fmt.time(job.created_at);
    const to = done ? (x.endedAt || BM.fmt.time(job.finished_at) || null) : null;
    setTitle(!job ? "Waiting for passkey" : state === "failed" ? "Failed" : done ? "Finished" : "In progress");
    const stepsHtml = steps.map(st => {
      const mk = st.status === "done" ? ic("check") : st.status === "failed" ? ic("x") : st.status === "now" ? `<span class="spin"></span>` : "";
      return `<li class="${st.status}${st.passkey ? " pkstep" : ""}"><span class="mk">${mk}</span>`
        + `<span>${esc(st.label)}${st.status === "now" && st.passkey ? `<span class="hint">Approve in the passkey window</span>` : ""}</span>`
        + `<span class="tm num">${esc(secs(st.ms))}</span></li>`;
    }).join("");
    let result = "";
    if (job && state === "succeeded") result = `<div class="result c-ok">${ic("ok")}<span><b>${esc(W.action(action).done || "Done")}</b>${RESULT[action] ? `<span class="sub">${esc(RESULT[action])}</span>` : ""}</span></div>`;
    else if (job && state === "failed") {
      const f = A.failure(job.error?.message, job.action, job.error?.code);
      result = `<div class="result c-danger">${ic("fail")}<span><b>${esc(f.what)}</b><span class="sub">${esc(f.next)}</span></span></div>`
        + (f.raw ? `<details class="tech"><summary>Details</summary><p class="d">${esc(f.raw)}</p></details>` : "");
    } else if (x.lost) result = `<div class="result c-warn">${ic("warn")}<span><b>Stopped following this job</b><span class="sub">${esc(x.lost)}</span></span></div>`;
    const startedAt = job ? job.created_at : x.startedAt;
    const quick = done && to && to - from < SHORT_MS;
    const timing = !done ? `${A.elapsed(from, null)} elapsed` : quick ? `Finished ${BM.ui.when(job.finished_at || to)}` : `Took ${A.elapsed(from, to)}`;
    const markup = `<div class="jhead c-${tone}"><span class="glyph">${ic(W.action(action).icon || "bolt")}</span>`
      + `<span class="jt"><b>${esc(title)}</b><span>${timing}</span></span></div>`
      + `<div class="prog${!done && job ? " run" : ""}${state === "failed" ? " bad" : ""}" role="progressbar" aria-label="Progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${Math.round(A.progress(steps, job) * 100)}"><i></i></div>`
      + `<ol class="steps">${stepsHtml}</ol>${result}`
      + `<dl class="kv"><dt>Project</dt><dd>${esc((job ? job.project : spec.project) || "Box")}</dd>`
      + `<dt>Started</dt><dd${tip(BM.fmt.ago(startedAt))}>${esc(BM.fmt.abs(startedAt))}</dd>`
      + `<dt>By</dt><dd>${esc(job ? by(job.principal, spec?.passkey) : "You, with passkey")}</dd></dl>`;
    patch(body(), markup);
    const bar = $(".prog i", body()); if (bar) bar.style.width = `${(A.progress(steps, job) * 100).toFixed(1)}%`;
    jobFoot(job ? (done ? "done" : "running") : "pending");
  }
  function jobFoot(mode) {
    // Desktop closes with ×; the footer Hide/Done buttons are for phones (class "ph").
    const all = `<a class="btn ghost" href="${esc(BM.router.href(BM.router.route.project, "jobs"))}">All jobs</a><span class="grow"></span>`;
    foot().classList.remove("ph-only");
    patch(foot(), mode === "pending" ? `${all}<button class="btn" type="button" data-bm-cancel${tip("Stop waiting. Nothing runs.")}>Cancel</button><button class="btn primary ph" type="button" data-close>Hide</button>`
      : mode === "running" ? `${all}<button class="btn ph" type="button" data-close${tip("The job keeps running.")}>Hide</button>`
        : `${all}<button class="btn primary ph" type="button" data-close>Done</button>`);
  }
  function renderJobs() {
    const W = BM.words, seen = new Set(), rows = [];
    for (const e of BM.actions.jobs.values()) { seen.add(e.job.id); rows.push(e.job); }
    for (const j of BM.store.snap.jobs?.jobs || []) if (!seen.has(j.id)) rows.push(j);
    rows.sort((a, b) => BM.fmt.time(b.created_at) - BM.fmt.time(a.created_at));
    let markup;
    if (!rows.length) markup = BM.store.snap.jobs ? `<p class="empty">No jobs yet. Backups, deploys and app actions show up here.</p>` : `<span class="skel"></span><span class="skel"></span>`;
    else markup = `<div class="rows jlist">${rows.slice(0, 40).map(j => {
      const run = j.state === "running" || j.state === "queued";
      const took = j.finished_at && j.started_at ? BM.fmt.time(j.finished_at) - BM.fmt.time(j.started_at) : NaN;
      const sub = j.state === "failed" ? BM.actions.failure(j.error?.message, j.action, j.error?.code).what
        : run ? (j.state === "queued" ? "Waiting to start" : "Running") : took >= SHORT_MS ? `Took ${BM.fmt.duration(took)}` : "";
      return `<a class="act c-${W.JOB_TONE[j.state] || "stale"}" href="${esc(BM.router.href(BM.router.route.project, "job", j.id))}">`
        + `${run ? `<span class="spin"></span>` : ic(W.JOB_ICON[j.state] || "stale")}<span>${esc(W.jobTitle(j))}${sub ? `<span class="sub">${esc(sub)}</span>` : ""}</span>${BM.ui.when(j.created_at)}</a>`;
    }).join("")}</div>`;
    patch(body(), markup);
    foot().classList.add("ph-only");
    patch(foot(), `<button class="btn primary" type="button" data-close>Done</button>`);
  }

  /* ================= unrouted: show and ask ================= */
  /** A generic sheet. body/foot are markup the caller has escaped. Returns the body element. */
  function show({title, body: markup = "", foot: footMarkup = ""}) {
    enter({kind: "show", routed: false});
    el.dataset.kind = "show";
    frame(title);
    body().innerHTML = markup;
    if (footMarkup) foot().innerHTML = footMarkup; else foot().hidden = true;
    focusIn();
    return body();
  }

  function fieldHtml(f, i) {
    const id = `ask-${i}`, label = esc(f.label || BM.fmt.humanise(f.name));
    // Pre-fill: the schema default, else a number's minimum.
    const req = f.required ? " required" : "", v = f.value ?? ((f.type === "integer" || f.type === "number") ? f.min : undefined);
    let input;
    if (f.type === "boolean") input = `<input id="${id}" type="checkbox" class="toggle"${v ? " checked" : ""}>`;
    else if (f.type === "enum") input = `<select id="${id}" class="input"${req}>${f.required ? "" : `<option value="">Not set</option>`}`
      + (f.options || []).map((o, k) => `<option value="${k}"${o.value === v ? " selected" : ""}>${esc(o.label ?? o.value)}</option>`).join("") + `</select>`;
    else if (f.type === "integer" || f.type === "number")
      input = `<input id="${id}" class="input num" type="number" inputmode="${f.type === "integer" ? "numeric" : "decimal"}" step="${f.type === "integer" ? 1 : "any"}"`
        + `${f.min != null ? ` min="${esc(f.min)}"` : ""}${f.max != null ? ` max="${esc(f.max)}"` : ""}${v != null ? ` value="${esc(v)}"` : ""}${req}>`;
    else input = `<input id="${id}" class="input" type="text" autocomplete="off"${f.maxLength != null ? ` maxlength="${esc(f.maxLength)}"` : ""}${v != null ? ` value="${esc(v)}"` : ""}${req}>`;
    const range = f.min != null && f.max != null ? `${f.min} to ${f.max}` : f.min != null ? `${f.min} or more` : f.max != null ? `Up to ${f.max}` : "";
    return f.type === "boolean"
      ? `<div class="askf bool"><label for="${id}">${label}</label>${input}${f.help ? `<span class="hint">${esc(f.help)}</span>` : ""}<span class="err" aria-live="polite"></span></div>`
      : `<div class="askf field"><label for="${id}">${label}${f.required ? "" : ` <span class="opt">optional</span>`}</label>${input}`
        + `${f.help || range ? `<span class="hint">${esc([f.help, range].filter(Boolean).join(". "))}</span>` : ""}<span class="err" aria-live="polite"></span></div>`;
  }
  function choiceHtml(c, i) {
    return `<label class="choice"><input type="radio" name="ask-choice" value="${i}"${i === 0 ? " checked" : ""}>`
      + `<span class="cl"><b>${esc(c.label)}</b>${c.detail || c.sub ? `<span class="sub">${esc(c.detail || c.sub)}</span>` : ""}</span>`
      + `${c.tone ? `<span class="dot c-${esc(c.tone)}"></span>` : ""}</label>`;
  }
  /** Read and check the form. Returns {values} or {errors: [[index, text]]}. */
  function collect() {
    if (cur.choices) {
      const r = root().querySelector("input[name=ask-choice]:checked");
      return r ? {values: cur.choices[Number(r.value)].value} : {errors: [[-1, "Choose one."]]};
    }
    const values = {}, errors = [];
    cur.fields.forEach((f, i) => {
      const input = $(`#ask-${i}`, root());
      if (f.type === "boolean") { values[f.name] = input.checked; return; }
      const raw = input.value.trim();
      if (raw === "") { if (f.required) errors.push([i, "Required."]); return; }
      if (f.type === "enum") { values[f.name] = f.options[Number(raw)].value; return; }
      if (f.type === "integer" || f.type === "number") {
        const n = Number(raw);
        if (!Number.isFinite(n) || (f.type === "integer" && !Number.isInteger(n))) { errors.push([i, f.type === "integer" ? "A whole number." : "A number."]); return; }
        if ((f.min != null && n < f.min) || (f.max != null && n > f.max)) { errors.push([i, `From ${f.min ?? "any"} to ${f.max ?? "any"}.`]); return; }
        values[f.name] = n; return;
      }
      if (f.minLength != null && raw.length < f.minLength) { errors.push([i, `At least ${f.minLength} characters.`]); return; }
      if (f.maxLength != null && raw.length > f.maxLength) { errors.push([i, `At most ${f.maxLength} characters.`]); return; }
      values[f.name] = raw;
    });
    return errors.length ? {errors} : {values};
  }
  /** ask({title, help?, fields? | choices?, confirmLabel, passkey?, anchor?}). On desktop a form of at most two
      fields opens as a popover under its button (anchor, else the button just pressed); otherwise the sheet. */
  function ask({title, help, fields, choices, confirmLabel = "Continue", passkey = false, anchor}) {
    if (!fields?.length && !choices?.length) throw new Error("BM.sheets.ask needs fields or choices.");
    const target = anchor || pressed();
    const popover = !choices?.length && fields.length <= 2 && !!target?.isConnected && innerWidth > 640 && el.hidden;
    return new Promise(resolve => {
      const r = popover ? popEl() : el;
      enter({kind: "ask", routed: false, resolve, fields, choices: choices?.length ? choices : null, root: r, anchor: target});
      const form = `<form class="ask" novalidate>${help ? `<p class="ask-help">${esc(help)}</p>` : ""}`
        + (cur.choices ? `<div class="choices" role="radiogroup" aria-labelledby="sheet-h">${choices.map(choiceHtml).join("")}</div>` : fields.map(fieldHtml).join(""))
        + `<p class="err" data-err-all aria-live="polite"></p></form>`;
      const buttons = `<button class="btn${popover ? " sm" : ""}" type="button" data-close>Cancel</button>`
        + `<button class="btn primary${popover ? " sm" : ""}${passkey ? " pk" : ""}" type="button" data-confirm${passkey ? tip("Asks for your passkey.") : ""}>${esc(confirmLabel)}</button>`;
      if (popover) {
        r.innerHTML = `<b class="pop-h" id="pop-h">${esc(title)}</b>${form}<div class="pop-f">${buttons}</div>`;
        r.hidden = false; placePop();
        addEventListener("scroll", placePop, true); addEventListener("resize", placePop);
      } else {
        el.dataset.kind = "ask";
        frame(title, "Cancel");
        body().innerHTML = form;
        foot().innerHTML = buttons;
      }
      focusIn(r.querySelector(".ask input:not([type=radio]), .ask select, .ask input:checked") || $("[data-confirm]", r));
      r.querySelector(".ask input[type=number], .ask input[type=text]")?.select?.();
    });
  }
  /** Confirm: resolve inside this click so the caller's run() can open the passkey window. */
  function confirm() {
    if (!cur?.resolve) return;
    const r0 = root();
    for (const e of r0.querySelectorAll(".err")) e.textContent = "";
    for (const e of r0.querySelectorAll("[aria-invalid]")) e.removeAttribute("aria-invalid");
    const r = collect();
    if (r.errors) {
      for (const [i, text] of r.errors) {
        if (i < 0) { $("[data-err-all]", r0).textContent = text; continue; }
        const input = $(`#ask-${i}`, r0); input.setAttribute("aria-invalid", "true");
        input.closest(".askf").querySelector(".err").textContent = text;
      }
      $("[aria-invalid]", r0)?.focus();
      placePop();
      return;
    }
    const resolve = cur.resolve; cur.resolve = null;
    close();
    resolve(r.values);
  }

  /* ================= events ================= */
  function onClick(e) {
    if (e.target.closest("[data-close]")) { dismiss(); return; }
    if (e.target.closest("[data-confirm]")) { confirm(); return; }
    // Following a job link inside the sheet keeps it open (the route changes it); nothing to do here.
  }
  function onKey(e) {
    if (!cur || root().hidden) return;
    if (e.key === "Escape" && !cur.routed) { e.preventDefault(); e.stopPropagation(); close(); return; }
    if (e.key === "Enter" && cur.kind === "ask" && e.target.closest?.(".ask") && e.target.tagName !== "SELECT") { e.preventDefault(); confirm(); return; }
    if (e.key === "Tab") {        // keep focus inside the sheet or popover
      const items = [...root().querySelectorAll("button:not([disabled]),a[href],input:not([disabled]),select,summary,[tabindex]:not([tabindex='-1'])")].filter(n => n.offsetParent !== null);
      if (!items.length) return;
      const first = items[0], last = items[items.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
  }
  function init() {
    el = $("#sheet");
    el.addEventListener("click", onClick);
    document.addEventListener("keydown", onKey);
    el.addEventListener("submit", e => e.preventDefault());
    // Remember the pressed button (Safari does not focus buttons on click); a press outside the popover dismisses it.
    document.addEventListener("pointerdown", e => {
      lastPress = {btn: e.target.closest?.("button"), at: performance.now()};
      if (cur?.root === pop && pop && !pop.contains(e.target)) close();
    }, true);
    const refresh = () => { if (cur && !el.hidden) render(); };
    BM.on("job", refresh);
    BM.on("snapshot", refresh);
  }

  BM.sheets = {init, open, close, show, ask, get kind() { return cur?.kind || null; }};
})();
