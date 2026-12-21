/* SPDX-License-Identifier: Apache-2.0 */
/* Box screen "Running now": the box's scheduled jobs from a schedule.get document. Running jobs first with a
   beating dot, failures explained, then one quiet line per job (last result, next run).
   `summary` is pure (no DOM) so tests/starter_schedule.cjs can load it. The dot's halo flips once a second
   from a timer, only while a job runs and the tab is visible: no endless CSS animation over glass. */
"use strict";
(() => {
  const {esc, ic, tip} = BM.ui;

  const REASONS = {
    "schedule not recorded yet": "Not read yet. The first reading comes within 5 minutes.",
    "schedule record stale": "Not refreshed for over 15 minutes: the box's 5-minute check may have stopped.",
    "schedule record not trusted": "The job list could not be trusted, so it is not shown.",
    "schedule record dated in the future": "The box clock looks wrong, so the job list was set aside.",
    "source unreadable": "The box could not ask systemd for its jobs.",
    "source output too large": "systemd's answer was too large to read.",
    "unexpected source format": "systemd's answer was not understood.",
  };
  /** Why a run failed, in plain words, from systemd's result and exit status. */
  function failure(last) {
    const n = last.exit_status;
    const what = {
      exit_code: n ? `stopped with an error (code ${n})` : "stopped with an error",
      signal: n ? `was stopped by signal ${n}` : "was stopped by a signal",
      core_dump: "crashed", timeout: "took too long and was stopped", watchdog: "stopped responding",
      start_limit_hit: "failed several times in a row, so it was not retried",
      resources: "could not start (a file, user or directory it needs is missing)",
      oom_kill: "ran out of memory", exec_condition: "was skipped by its start check",
      protocol: "did not start properly",
    }[last.result];
    return what || "failed";
  }
  const hhmm = t => new Date(t).toLocaleTimeString("en-GB", {hour: "2-digit", minute: "2-digit"});
  const refused = e => e?.status === 403 ? "This dashboard cannot read the job list yet. Settings, Access shows why." : (e?.message ? String(e.message) : "The job list could not be read.");

  /** The view model: {state: "loading" | "off" | "ok", text, running, failed, jobs, asOf, asOfTip, note}. */
  function summary(doc, error) {
    if (error) return {state: "off", text: refused(error)};
    if (!doc) return {state: "loading"};
    const jobs = doc.jobs || [];
    const reason = doc.unavailable ? REASONS[doc.unavailable] || "The job list could not be read." : "";
    if (!jobs.length) return {state: "off", text: reason || "No scheduled jobs found on this box."};
    const asOf = doc.as_of ? hhmm(doc.as_of) : "";
    const line = j => {
      const tail = `To see its output, run journalctl -u ${j.unit} on the box.`;
      if (j.state === "missing") return {...j, tone: "warn", lastText: "Not installed", tip: `systemd does not know ${j.unit.replace(".service", ".timer")}. An upgrade or install reinstalls it.`};
      if (j.last && !j.last.ok) return {...j, tone: "danger", lastText: "Failed", what: `Last run ${failure(j.last)}.`, tip: `Last run ${failure(j.last)}. ${tail}`};
      if (j.last) return {...j, tone: "ok", lastText: "OK", tip: "Its last run finished without an error."};
      if (j.last_trigger_at) return {...j, tone: "stale", lastText: "Ran", tip: "Ran before the box last restarted; its result is not kept across restarts."};
      return {...j, tone: "stale", lastText: "Not run yet", tip: "It has not run since the box started."};
    };
    const lines = jobs.filter(j => j.state !== "running").map(line);
    return {
      state: "ok", asOf, note: reason,
      asOfTip: `As of ${asOf || "the last check"}: the box checks its jobs every 5 minutes, so one that started or ended since then shows at the next check.`,
      running: jobs.filter(j => j.state === "running"),
      failed: lines.filter(l => l.tone === "danger"),
      jobs: lines,
    };
  }

  /** Markup for the panel from a summary. */
  function markup(s) {
    if (s.state === "loading") return `<span class="skel"></span>`;
    if (s.state !== "ok") return `<div class="tline">${ic("info", "sm")}<span>${esc(s.text)}</span></div>`;
    const run = s.running.map(j => `<div class="act run" role="status"${tip(j.started_at ? `Running since ${BM.fmt.abs(j.started_at)}.` : "Running now.")}>`
      + `<span class="beat" aria-hidden="true"></span><span>${esc(j.label)}<span class="sub">${j.started_at ? "Started " + esc(BM.fmt.ago(j.started_at)) : "Running"}</span></span>`
      + `<span class="when">running</span></div>`).join("");
    const idle = s.running.length ? "" : `<div class="tline">${ic("check", "sm")}<span>Nothing running now.</span></div>`;
    const failed = s.failed.map(l => `<div class="act c-danger">${ic("fail")}<span>${esc(l.label)}<span class="sub"${tip(l.tip)}>${esc(l.what)}</span></span>`
      + (l.last.ended_at ? BM.ui.when(l.last.ended_at) : "") + `</div>`).join("");
    // A failed job is said above, with why; the quiet list holds the rest.
    const rows = s.jobs.filter(l => l.tone !== "danger").map(l => {
      const next = l.state === "missing" ? "" : l.next_at ? `next ${esc(BM.fmt.ago(l.next_at))}` : "off";
      const nextTip = l.next_at ? `Next run ${BM.fmt.abs(l.next_at)}.` : l.state === "off" ? "Its timer is stopped: it runs only when started by hand." : "";
      return `<div class="sj c-${l.tone}"><span class="jl">${esc(l.label)}</span><span class="jr"${tip(l.tip)}>${esc(l.lastText)}</span>`
        + `<span class="jn"${tip(nextTip)}>${next}</span></div>`;
    }).join("");
    const note = s.note ? `<div class="tline">${ic("stale", "sm")}<span>${esc(s.note)}</span></div>` : "";
    return `${note}${run}${idle}${failed}<div class="sjs" aria-label="Scheduled jobs">${rows}</div>`;
  }

  /* ---------- the beat: a halo flip a second, only while something runs and the tab is visible ---------- */
  let beatTimer = 0, beatEl = null, wanted = false;
  function tick(on) {
    if (on && !beatTimer) beatTimer = setInterval(() => beatEl?.toggleAttribute("data-beat"), 1000);
    if (!on && beatTimer) { clearInterval(beatTimer); beatTimer = 0; beatEl?.removeAttribute("data-beat"); }
  }
  function beat(el, on) { beatEl = el; wanted = on; tick(on && !document.hidden); }
  // A hidden tab keeps no timer; it starts again when the tab is shown and a job still runs.
  document.addEventListener("visibilitychange", () => tick(wanted && !document.hidden));

  /** Patch `el` from a schedule.get document (or the error its read raised); `meta` gets "as of HH:MM". */
  function render(el, meta, doc, error, visible) {
    const s = summary(doc, error);
    BM.ui.patch(el, markup(s));
    BM.ui.patch(meta, s.state === "ok" && s.asOf ? `<span${tip(s.asOfTip)}>as of ${esc(s.asOf)}</span>` : "");
    beat(el, visible && s.state === "ok" && s.running.length > 0);
  }

  BM.schedule = {summary, markup, render, beat, failure};
})();
