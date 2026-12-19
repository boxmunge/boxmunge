/* SPDX-License-Identifier: Apache-2.0 */
/* The owner's vocabulary: every enum, check id, verb and server message passes through here,
   so no raw identifier, SSH command or JSON reaches an owner screen (direction.md glossary). */
"use strict";
(() => {
  const {humanise} = BM.fmt;

  /* Project states: label (one word where possible), tone, icon, tooltip. */
  const STATES = {
    ok: ["Running", "ok", "ok", "Serving traffic. Health checks pass."],
    failing: ["Not responding", "danger", "fail", "Health checks are failing."],
    critical_stopped: ["Stopped", "danger", "fail", "A critical service stopped. boxmunge is not restarting it."],
    unknown: ["Unknown", "stale", "unknown", "Not checked yet."],
    quarantined: ["Offline", "danger", "quar", "Taken offline to protect the box: a known-exploited flaw."],
    paused: ["Paused", "stale", "pause", "Stopped on purpose. A maintenance page is showing."],
    pause_incomplete: ["Pausing", "warn", "pause", "The pause did not finish."],
    awaiting_deploy: ["Paused", "stale", "pause", "Starts again with the next deploy."],
    staged: ["Staged", "info", "up", "Built and tested, not deployed yet."],
    pre_registered: ["Not deployed yet", "stale", "stale", "Registered, waiting for its first deploy."],
    error: ["Unreadable", "warn", "warn", "boxmunge could not read this project's state."],
  };
  function state(status) {
    const s = STATES[status] || [humanise(status || "unknown"), "stale", "unknown", ""];
    return {key: status, label: s[0], tone: s[1], icon: s[2], tip: s[3]};
  }

  /* Box checks: plain names. */
  const CHECKS = {
    docker: "Containers", caddy: "Web server", "system-container": "System service", permissions: "File permissions",
    "age-key": "Backup key", "project-containers": "Project containers", lifecycle: "Projects", "config-drift": "Config matches",
    "recent-errors": "Recent errors", ufw: "Firewall", crowdsec: "Shield", "auto-updates": "Security updates",
    timers: "Scheduled tasks", "dashboard-claim": "Dashboard", "dashboard-version": "Dashboard version", alerts: "Alerts",
    backups: "Backups", "offsite-backup": "Off-site backup", disk: "Disk space", memory: "Memory", certs: "Certificates",
  };
  const check = name => CHECKS[name] || humanise(name);

  /* Platform verbs. passkey: the gate asks for a passkey. input: an action sheet collects it first. */
  const ACTIONS = {
    "project.deploy": {label: "Deploy", icon: "upgrade", help: "Ship the latest release.", passkey: true, run: "Deploying", done: "Deployed"},
    "project.rollback": {label: "Roll back", icon: "revert", help: "Go back to the previous release. The current one is kept.", passkey: true, run: "Rolling back", done: "Rolled back"},
    "project.backup": {label: "Back up", noun: "Backup", icon: "archive", help: "Back up now. Runs straight away.", passkey: false, run: "Backing up", done: "Backed up"},
    "project.restore": {label: "Restore", noun: "Restore", icon: "download", help: "Restore a backup. A backup of now is taken first.", passkey: true, input: true, run: "Restoring", done: "Restored"},
    "project.pause": {label: "Pause", icon: "pause", help: "Stop the app and show a maintenance page.", passkey: true, run: "Pausing", done: "Paused"},
    "project.resume": {label: "Resume", icon: "chevr", help: "Start the app again.", passkey: false, run: "Resuming", done: "Resumed"},
    "project.promote": {label: "Make live", icon: "up", help: "Make the staged release live.", passkey: true, run: "Making live", done: "Made live"},
    "project.unstage": {label: "Discard staged", icon: "x", help: "Discard the staged release.", passkey: true, run: "Discarding", done: "Discarded"},
    "project.rescan": {label: "Check for vulnerabilities", icon: "shield", help: "Scan the images again now.", passkey: true, run: "Checking", done: "Checked"},
    "project.stage": {label: "Stage", icon: "up", help: "Build and test a release on the staging address.", passkey: true, run: "Staging", done: "Staged"},
    "app.action": {label: "Run", icon: "bolt", help: "", passkey: true, run: "Running", done: "Done"},
  };
  function action(name, catalogEntry) {
    const a = ACTIONS[name] || {label: humanise(String(name).split(".").pop()), icon: "bolt", help: "", passkey: true, run: "Running", done: "Done"};
    // The catalog's risk is the authority on whether a passkey is needed.
    const passkey = catalogEntry?.risk ? catalogEntry.risk !== "low" : a.passkey;
    return {...a, passkey};
  }
  /** An app-declared action: manifest label/help when present, else a humanised name. */
  function appAction(declared) {
    const label = declared.label || humanise(declared.name);
    return {label, help: declared.help || declared.description || "", passkey: declared.risk !== "low", icon: "bolt"};
  }

  /* Jobs: what is happening, in words. */
  function jobTitle(job) {
    const a = ACTIONS[job.action], p = job.project || "box";
    if (job.action === "app.action") {
      let name = ""; try { name = JSON.parse(job.params || "{}").name || ""; } catch { /* params are compact JSON text */ }
      const what = name ? humanise(name) : "App action";
      return job.state === "failed" ? `${what} failed on ${p}` : job.state === "succeeded" ? `${what} on ${p}` : `${what} on ${p}`;
    }
    if (!a) return `${humanise(String(job.action).split(".").pop())} ${p}`;
    if (job.state === "failed") return `${a.noun || a.label} of ${p} failed`;
    if (job.state === "succeeded") return `${p} ${a.done.toLowerCase()}`;
    return `${a.run} ${p}`;
  }
  const JOB_TONE = {queued: "stale", running: "info", succeeded: "ok", failed: "danger"};
  const JOB_ICON = {queued: "stale", running: "refresh", succeeded: "check", failed: "fail"};
  const STEP = {build: "Build image", pull: "Fetch images", scan: "Check for vulnerabilities", snapshot: "Back up", backup: "Back up",
    start: "Start", health: "Health check", switch: "Switch traffic", stop: "Stop", restore: "Restore data", upload: "Upload off-site",
    verify: "Verify", encrypt: "Encrypt", maintenance: "Show maintenance page"};
  const step = name => STEP[name] || humanise(name);

  /* Backups. */
  const KINDS = {nightly: "Nightly", predeploy: "Before deploy", preupdate: "Before update", plugin: "Plugin", manual: "Manual",
    prerestore: "Before restore", premigrate: "Before migration", prechown: "Before permissions fix", prepause: "Before pause"};
  const backupKind = k => KINDS[k] || humanise(k);
  function backupStatus(s) {
    if (s === "signed" || s === "adopted") return {label: "Verified", tone: "ok", tip: "Signed by this box. Safe to restore."};
    if (s === "unsigned") return {label: "Unsigned", tone: "warn", tip: "Not signed by this box. Restore asks you to confirm it."};
    return {label: "Can't verify", tone: "danger", tip: "This backup's signature does not check out."};
  }

  /* Server text: keep the plain sentence, drop SSH commands, code, paths and JSON. Two sentences at most. */
  function say(text, fallback = "Something went wrong.") {
    let t = String(text ?? "").replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f]/g, " ");
    t = t.replace(/`[^`]*`/g, "").replace(/\{[^{}]*\}/g, "").replace(/(?<!\w)\/(?:[\w.-]+\/)+[\w.-]*/g, "");
    const sentences = t.split(/(?<=[.!?])\s+/).map(s => s.trim()).filter(Boolean)
      .filter(s => !/\bsudo\b|\bssh\b|boxmunge-server|over SSH|deploy shell|\brun\s*[.:]?$/i.test(s));
    t = sentences.slice(0, 2).join(" ").replace(/\s+/g, " ").replace(/\s+([.,;:])/g, "$1").trim();
    if (t.length > 220) t = t.slice(0, 219).trimEnd() + "…";
    return t || fallback;
  }

  /* What needs the owner, per project, from the snapshot. Most urgent first. */
  function needs(snap) {
    const out = [];
    const rows = snap.status?.projects || [];
    const failedBackups = new Map();
    for (const job of snap.jobs?.jobs || []) {
      if (job.action === "project.backup" && job.project && !failedBackups.has(job.project)) failedBackups.set(job.project, job);
    }
    for (const r of rows) {
      const p = r.project;
      if (r.status === "quarantined") out.push({project: p, tone: "danger", icon: "quar", title: `${p} is offline`,
        why: `Known-exploited flaw ${r.quarantine?.cve_id || ""}`.trim(), tip: say(r.quarantine?.explanation, "A known-exploited flaw is in its images. Deploy a fixed release and it comes back on its own."), act: "project.deploy"});
      else if (r.status === "failing" || r.status === "critical_stopped") out.push({project: p, tone: "danger", icon: "fail", title: `${p} is not responding`,
        why: r.last_check ? `Checked ${BM.fmt.ago(r.last_check)}` : "Health checks failing", tip: "Its health checks fail. Open it to see recent activity and logs."});
      else if (r.status === "error") out.push({project: p, tone: "warn", icon: "warn", title: `${p} cannot be read`, why: say(r.error, "boxmunge could not read its state"), tip: ""});
      else if (r.status === "pause_incomplete") out.push({project: p, tone: "warn", icon: "pause", title: `${p} did not finish pausing`, why: "Pause again or resume it", tip: ""});
      const backup = failedBackups.get(p);
      if (backup?.state === "failed") out.push({project: p, tone: "warn", icon: "warn", title: `${p} backups failing`,
        why: `Since ${BM.fmt.abs(backup.finished_at || backup.created_at)}`, tip: say(backup.error?.message, "The last backup failed."), act: "project.backup"});
    }
    for (const c of snap.health?.checks || []) {
      if (c.name === "dashboard-claim" && c.status === "warn") {
        const m = /switches off at (\d{4}-\d\d-\d\d \d\d:\d\d) UTC/.exec(c.detail || "");
        const at = m ? Date.parse(m[1].replace(" ", "T") + ":00Z") : NaN;
        out.push({project: null, tone: "warn", icon: "stale", title: Number.isFinite(at) ? `Dashboard switches off at ${BM.fmt.abs(at)}` : "Dashboard is switching off",
          why: "Unless you sign in with a passkey", tip: "One passkey sign-in keeps it on.", claim: true});
      }
    }
    const rank = {danger: 0, warn: 1};
    return out.sort((a, b) => (rank[a.tone] ?? 2) - (rank[b.tone] ?? 2));
  }

  BM.words = {state, check, action, appAction, jobTitle, JOB_TONE, JOB_ICON, step, backupKind, backupStatus, say, needs, humanise};
})();
