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
    checking: ["Checking…", "info", "refresh", "Its state changed moments ago. The next health check runs within a few minutes."],
  };
  function state(status) {
    const s = STATES[status] || [humanise(status || "unknown"), "stale", "unknown", ""];
    return {key: status, label: s[0], tone: s[1], icon: s[2], tip: s[3]};
  }
  /* A project's health is read by the box's health timer (every 5 min), not by deploy, promote or resume,
     so a project that just went live has no reading yet. For a while after such a change "unknown"
     reads "Checking…"; after that it is "Unknown" again, so a timer that never runs still shows. */
  const SETTLING_MS = 6 * 60e3, SKEW_MS = 60e3;
  /** Whether a box time is within the settling window of `now`, allowing the browser's clock to be up to 60 s behind. */
  function settling(v, now = Date.now()) {
    const at = BM.fmt.time(v), age = now - at;
    return Number.isFinite(at) && age >= -SKEW_MS && age < SETTLING_MS;
  }
  const SETTLED_BY = new Set(["project.deploy", "project.promote", "project.resume", "project.rollback", "project.restore"]);
  const jobAt = j => BM.fmt.time(j.finished_at || j.started_at || j.created_at);
  /** A status row's state word. Anchored on box times only (deployed_at and the newest deploy, promote, resume,
      rollback or restore job of any outcome), so it does not flap; a later failed job ends "Checking…". */
  function projectState(row, {jobs = [], now = Date.now()} = {}) {
    const status = row?.status || "unknown";
    if (status !== "unknown") return state(status);
    let job = null;
    for (const j of jobs) if (j.project === row?.project && SETTLED_BY.has(j.action) && (!job || jobAt(j) > jobAt(job))) job = j;
    const deployedAt = BM.fmt.time(row?.deployed_at);
    if (job?.state === "failed" && !(jobAt(job) < deployedAt)) return state(status);
    const jobDone = job?.state === "succeeded" && settling(job.finished_at, now);
    return settling(row?.deployed_at, now) || jobDone ? state("checking") : state(status);
  }

  /* Box checks: plain names. */
  const CHECKS = {
    docker: "Containers", caddy: "Web server", "system-container": "System service", permissions: "File permissions",
    "age-key": "Backup key", "project-containers": "Project containers", lifecycle: "Projects", "config-drift": "Config matches",
    "recent-errors": "Recent errors", ufw: "Firewall", crowdsec: "Shield", "auto-updates": "Security updates",
    timers: "Scheduled tasks", "dashboard-claim": "Dashboard", "dashboard-version": "Dashboard version", alerts: "Alerts",
    backups: "Backups", "offsite-backup": "Off-site backups", "platform-updates": "Automatic updates", "backup-freshness": "Backup freshness",
    "cve-scan": "CVE scan", disk: "Disk space", memory: "Memory", certs: "Certificates",
  };
  const check = name => CHECKS[name] || humanise(name);
  // Labels that name many things take a plural verb: "Backups need attention", "Projects are failing".
  const PLURAL = new Set(["Containers", "File permissions", "Project containers", "Projects", "Recent errors", "Security updates",
    "Scheduled tasks", "Alerts", "Backups", "Certificates"]);
  const verb = (label, one, many) => PLURAL.has(label) ? many : one;
  /** One reading of a box check's status for every view: "ok" (passing or skipped), "danger" (failing) or
      "warn". It fails closed: any status not known to be fine (missing, unknown, a new word) needs attention. */
  const CHECK_TONE = {ok: "ok", skip: "ok", error: "danger", fail: "danger", failed: "danger", critical: "danger"};
  const checkTone = status => CHECK_TONE[status] || "warn";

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
  const CONTROL = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f]/g;
  function say(text, fallback = "Something went wrong.") {
    let t = String(text ?? "").replace(CONTROL, " ");
    t = t.replace(/`[^`]*`/g, "").replace(/\{[^{}]*\}/g, "").replace(/(?<!\w)\/(?:[\w.-]+\/)+(?:[\w-]|\.(?=[\w-]))*/g, "")   // a path, never the full stop after it
      .replace(/:\s*(?=[.!?]|$)/g, "");                                         // "not found: <path>." reads "not found."
    const sentences = t.split(/(?<=[.!?])\s+/).map(s => s.trim()).filter(Boolean)
      .filter(s => !/\bsudo\b|\bssh\b|boxmunge-server|over SSH|deploy shell|\brun\s*[.:]?$/i.test(s));
    t = sentences.slice(0, 2).join(" ").replace(/\s+/g, " ").replace(/\s+([.,;:])/g, "$1").trim();
    if (t.length > 220) t = t.slice(0, 219).trimEnd() + "…";
    return t || fallback;
  }

  /* Failures: one plain "what" and one "next" from raw error text. The raw text is kept for Details only. */
  const DB = /\b(pg_dump|pg_restore|postgres\w*|psql|mysql\w*|mariadb|database|redis|mongo\w*)\b|password authentication failed|access denied for user/i;
  const FAILURES = [
    [/out of memory|oom-?kill|OOMKilled|cannot allocate memory|ENOMEM|exit(?:ed)?(?: with)?(?: code| status)? 137\b/i, () => ["Ran out of memory", "It ran out of memory", "Free some memory or raise the limit, then retry."]],
    [/no space left|disk (?:is )?full|ENOSPC|quota exceeded/i, () => ["Disk full", "The disk is full", "Free some space on the box, then retry."]],
    [/password authentication failed|authentication failed|access denied for user|login failed|invalid (?:credentials|password)|unauthori[sz]ed|\b401\b/i,
      db => db ? ["Database refused the login", "The database refused the login", "Check the project's database password, then retry."]
        : ["Login refused", "The login was refused", "Check the project's credentials, then retry."]],
    [/connection refused|ECONNREFUSED|could not connect|connection reset|ECONNRESET/i,
      db => db ? ["Database refused", "The database refused the connection", "Check the database is running, then retry."]
        : ["Connection refused", "A service refused the connection", "Check the service is running, then retry."]],
    [/name resolution|could not resolve|no such host|getaddrinfo|ENOTFOUND|NXDOMAIN|unknown host/i, () => ["Name lookup failed", "A name could not be looked up", "Check the address and the box's network, then retry."]],
    [/timed? ?out|timeout|deadline exceeded|took too long/i, () => ["Timed out", "It took too long and was stopped", "Retry. If it keeps happening, open the logs."]],
    [/pull access denied|manifest unknown|failed to pull|image not found|error pulling|toomanyrequests|registry/i, () => ["Image fetch failed", "The image could not be fetched", "Check the image name and registry access, then retry."]],
    [/health ?check|unhealthy/i, () => ["Health check fails", "The app failed its health check", "Open the logs to see why it did not start."]],
    [/permission denied|EACCES|operation not permitted|EPERM|read-only file system/i, () => ["Permission denied", "The box was not allowed to touch a file", "Run the box checks; file permissions may need fixing."]],
  ];
  /** failure(message, action) -> {what, next, short, raw}. `what` and `next` are one plain sentence each
      (no full stop on `what`); `short` is 1-3 words for tight rows; `raw` is the untouched text for Details. */
  function failure(message, actionName) {
    const raw = String(message ?? "");
    for (const [re, words] of FAILURES) if (re.test(raw)) { const [short, what, next] = words(DB.test(raw)); return {what, next, short, raw}; }
    const a = ACTIONS[actionName], noun = actionName === "app.action" ? "App action" : a ? (a.noun || a.label) : "It";
    return {what: `${noun} failed`, next: "Open Details for the full message.", short: `${noun} failed`, raw};
  }

  /** A box check's detail in owner words: platform states become their labels ("quarantined: billing" -> "billing offline"). */
  const STATE_WORD = new RegExp(`\\b(${Object.keys(STATES).filter(k => !["ok", "error", "checking"].includes(k)).join("|")})\\b`, "g");
  /** The lifecycle check's detail ("failing: wiki; paused: blog (x)") as [[state, [names]]]; [] when not in that form. */
  function lifecycleParts(detail) {
    const text = String(detail ?? "");
    if (!/^\s*[a-z_]+:/.test(text)) return [];
    return text.split(";").map(part => /^\s*([a-z_]+):\s*(.*)$/.exec(part)).filter(Boolean)
      .map(m => [m[1], m[2].replace(/\([^)]*\)/g, "").split(",").map(x => x.trim()).filter(Boolean)]);
  }
  const lifecycleNames = detail => lifecycleParts(detail).flatMap(([, names]) => names);
  /* Owner sentences for check details written for the CLI: check -> [[pattern on the detail, sentence]].
     The first match wins; a detail that matches none (a passing one, a new wording) goes to plainClauses.
     Patterns are anchored on the check's own wording, so a different fault never borrows a sentence. */
  const count = (list, sep) => list.split(sep).filter(s => s.trim()).length;
  const many = (n, one, more) => n === 1 ? one : more.replace("N", n);
  const SSH_SETTINGS = "The box's SSH security settings";
  const OWNER_CHECKS = {
    "backup-freshness": [[/^waiting for the first backup/, () => "Waiting for the first backup tonight."],
      [/no backup yet/, () => "A project has no backup yet. Back it up from its page, or tonight's run will."],
      [/no good backup for \d+ h/, () => "A project has not been backed up for over a day."],
      [/scheduled backup failing/, () => "A scheduled backup is failing."],
      [/off-site (?:sync|copy)|successful off-site/, () => "Off-site copies are behind or failing."]],
    "cve-scan": [[/^waiting for the first scan/, () => "Waiting for the first CVE scan tonight."],
      [/never scanned/, () => "A project has not been scanned yet, so CVE quarantine does not cover it. Tonight's scan will, or run one from its page."],
      [/last scanned/, () => "A project's last scan is out of date, so CVE quarantine may miss new flaws."],
      [/./, () => "Some projects have no current scan, so CVE quarantine does not fully cover them."]],
    alerts: [[/^Pushover is not configured/, () => "Alerts aren't set up yet: set them up in Settings."],
      [/^no alert can be sent until this is corrected/, () => "Alerts can't be sent because a setting is wrong: check them in Settings."],
      [/^Pushover configured/, () => "Alerts are set up."]],
    "platform-updates": [[/^this box runs the pre-release (\S+?),/, m => `This box runs the test version ${m[1]}, so it gets no automatic updates, security fixes included, until it moves to a final release.`]],
    crowdsec: [[/^CrowdSec not active/, () => "The shield is not running, so nothing detects attacks."],
      [/^CrowdSec active, but systemd restarted it/, () => "The shield is running, but it failed and was restarted recently."]],
    "crowdsec-online": [[/^crowdsec\.service failed \(/, () => "The shield is not running, so nothing detects attacks until it starts again."],
      [/^crowdsec\.service crashed and is waiting/, () => "The shield crashed. It keeps restarting on its own and runs again once the cause is gone."],
      [/^CrowdSec steps pending:/, () => "Some shield setup steps are still pending. The shield keeps running on the rules it already has, and the steps are retried later."],
      [/^the record of CrowdSec's pending steps cannot be trusted/, () => "The shield's record of its pending setup steps cannot be read."]],
    "cdn-trust": [[/^hosts behind a CDN .* has no 'cdn' block/, () => "Some sites are behind a CDN, but the shield sees the CDN's address instead of the visitor's, so one ban could shut out every visitor."],
      [/'cdn' block is not in the Caddyfile yet/, () => "The CDN settings are saved but the web server does not use them yet."],
      [/^CrowdSec is installed but its CDN allowlist is missing/, () => "The shield's list of CDN addresses is missing, so it could ban the CDN itself."],
      [/^cannot (?:tell|read)/, () => "The box could not check how sites behind a CDN are handled."]],
    "jobs-runner": [[/^\S+ is \S+ \(result [^)]*\), rate-limited/, () => "The job runner failed to start too often and was stopped, so queued jobs do not run until it starts again."],
      [/^\S+ is \S+ \(result /, () => "The job runner is stopped, so queued jobs do not run until it starts again."],
      [/^cannot tell whether/, () => "The box could not tell whether the job runner is running."],
      [/^(?:queue record|job \S+ )/, (_, d) => {
        const stuck = (d.match(/has been queued for/g) || []).length, bad = (d.match(/^queue record|; queue record/g) || []).length;
        return [stuck && many(stuck, "A queued job has not started.", "N queued jobs have not started."), bad && many(bad, "A queued job's record cannot be read.", "N queued jobs' records cannot be read.")].filter(Boolean).join(" ");
      }]],
    timers: [[/^Inactive: (.*)$/, m => many(count(m[1], ","), "A scheduled task is not running, so its job does not happen.", "N scheduled tasks are not running, so their jobs do not happen.")],
      [/userns-commit\.service failed/, () => "A setup step for container isolation failed."],
      [/has no next elapse|cannot read/, (_, d) => many(count(d, /;\s+/), "A scheduled task is not set to run again.", "N scheduled tasks are not set to run again.")],
      [/^All boxmunge timers active/, () => "Every scheduled task is active."]],
    sysctl: [[/^Non-hardened: (.*)$/, m => many(count(m[1], ";"), "A kernel security setting is not at its hardened value.", "N kernel security settings are not at their hardened values.")],
      [/^Kernel parameters hardened/, () => "Kernel security settings are hardened."]],
    "host-config": [[/^(\d+) setting\(s\) need correcting/, m => `${many(+m[1], "A setting in the box's config needs", "N settings in the box's config need")} correcting. Jobs that use ${+m[1] === 1 ? "it" : "them"} refuse to run until then; everything else carries on.`],
      [/legacy unsigned webhook/, (_, d) => many((d.match(/is a legacy unsigned webhook/g) || []).length, "A webhook has no signing secret yet.", "N webhooks have no signing secret yet.")],
      [/^the host config cannot be loaded/, () => "The box's config cannot be read."],
      [/^every setting in boxmunge\.yml is valid/, () => "Every setting in the box's config is valid."]],
    "sshd-deploy-env": [[/^deploy accepts only /, () => "The deploy login takes no unsafe settings from clients and always runs the restricted shell."],
      [/^`\S*sshd -T` (?:failed|did not answer|could not be run)/, () => "The deploy login's SSH settings could not be checked."],
      [/^sshd reads deploy's keys from /, () => "SSH reads the deploy login's keys from another file, so adding or revoking a key changes nothing."],
      [/from clients, not exactly|PermitUserEnvironment|ForceCommand/, () => "The deploy login's SSH settings allow more than boxmunge permits; they were changed after install."]],
    "sshd-hardening": [[/ is missing: /, () => `${SSH_SETTINGS} file is missing.`],
      [/^cannot read /, () => `${SSH_SETTINGS} file cannot be read.`],
      [/ differs from the copy this release ships, and sshd does not enforce /, () => `${SSH_SETTINGS} were changed, and some that boxmunge needs are not in force.`],
      [/ differs from the copy this release ships, and `\S*sshd -T` /, () => `${SSH_SETTINGS} were changed, and what is in force could not be checked.`],
      [/ differs from the copy this release ships, but sshd still enforces /, () => `${SSH_SETTINGS} differ from what this release ships, but everything it needs is in force.`],
      [/ differs from the copy this release ships/, () => `${SSH_SETTINGS} were changed from what this release ships.`],
      [/ as shipped$/, () => `${SSH_SETTINGS} are as shipped.`]],
    "deploy-keys": [[/^sshd takes deploy's keys from the access store/, () => "The deploy login's keys are up to date."],
      [/^sshd does not take deploy's keys from the access store/, () => "SSH does not use the keys boxmunge manages for the deploy login."],
      [/^sshd could not be asked /, () => "Where SSH reads the deploy login's keys could not be checked."],
      [/^\S+ (?:cannot be used: |lacks \d+ of the keys in force|still has \d+ that )/, () => "The deploy login's key files do not match the access list."],
      [/^deploy's keys could not be compared/, () => "The deploy login's keys could not be compared with the access list."],
      [/ is not read since \S+, and has a line that cannot be imported/, () => "The deploy login's old key file has a line that cannot be imported."],
      [/ is not read since \S+, and has keys that are not enrolled/, () => "The deploy login's old key file has keys that do not work until they are imported."],
      [/ is not read since \S+: a key removed from it still works/, () => "A key removed from the deploy login's old key file still works until it is revoked."]],
    "audit-log": [[/^\S+ is missing, so every audited action is refused/, () => "The audit log is missing, so every audited action is refused."],
      [/^not append-only: this host cannot set/, () => "The audit log is not protected against tampering on this host."],
      [/^\S+ is not append-only/, () => "The audit log is not protected against tampering."],
      [/had been left closed to deploy/, () => "The audit log's folder had been left locked by a step that stopped. The health check unlocked it again."],
      [/may have been left closed/, () => "The audit log's folder may have been left locked by a step that stopped."],
      [/^rotation in progress/, () => "The audit log is switching to a new month's file. This clears in a moment."],
      [/^append-only$/, () => "The audit log is protected against tampering."]],
    "upgrade-slot": [[/ points at .*, not env-a or env-b/, () => "The link to the live release is broken, so upgrades are refused until it is repaired."],
      [/ holds '.*', not a or b| says '.*' but env-active points at/, () => "The record of which release is live is wrong, so upgrades are refused until it is fixed."],
      [/^cannot read /, () => "The record of which release is live cannot be read."]],
    "upgrade-probation": [[/^the probation of (\S+) expired (.+?) ago and was not promoted/, m => `The trial period of ${m[1]} ended ${m[2]} ago without being confirmed.`],
      [/has no usable expires_at .* the probation of (\S+?);/, m => `The trial period record of ${m[1]} is damaged, so the trial cannot end on its own.`],
      [/^cannot read the upgrade probation marker/, () => "The upgrade trial record cannot be read."]],
  };
  /* Where CLI detail turns into instructions: commands, code, paths, config keys, privileged steps.
     Case-sensitive: "SSH (2222/tcp)" is a firewall rule's name, `ssh` a command. */
  const COMMAND = /`|\{|\bsudo\b|\bssh\b|over SSH|boxmunge-server|deploy shell|as supervisor|supervisor user|journalctl|systemctl|(?<!\w)\/(?:[\w.-]+\/)+|\b[a-z]+\.[a-z]+_[a-z_]+\b|\s--[a-z]/;
  /* A kept head that only says to do something ("run", "set it again as root") is no reason; it is dropped. */
  const IMPERATIVE = /^(?:then\s+)?(?:run|start|stop|set|see|inspect|repair|remove|recreate|fix|put|check|reload|restart|use|try|edit)\b/i;
  const sentences = t => t.split(/(?<=[.!?])\s+/).filter(Boolean);
  /** A text an owner cannot read as whole sentences: a sentence starting in lower case or of two words or fewer. */
  const fragment = t => sentences(t).some(s => /^[a-z]/.test(s) || s.split(/\s+/).length <= 2);
  /** The whole clauses before the first instruction, joined with "; " as written (up to three). A clause that
      leads into one with "X: `cmd`" or "X (`cmd`…" keeps X; any other clause holding one ends the text there,
      so no sentence is left with its command cut out. "" when what is left is a fragment. */
  function plainClauses(text) {
    const kept = [];
    for (const piece of text.split(/(;\s+|(?<=[.!?])\s+)/)) {
      if (/^(;\s+|\s+)$/.test(piece)) { if (kept.length) kept.push(piece.startsWith(";") ? "; " : " "); continue; }
      const m = COMMAND.exec(piece);
      if (!m) { kept.push(piece); continue; }
      const head = piece.slice(0, m.index), paren = head.lastIndexOf(" (");
      const cut = Math.max(head.lastIndexOf(": "), paren > head.lastIndexOf(")") ? paren : -1);
      const keep = cut > 0 ? head.slice(0, cut).trim() : "";
      if (keep && !IMPERATIVE.test(keep)) kept.push(keep);
      break;
    }
    const parts = [];
    for (let i = 0, n = 0; i < kept.length && n < 3; i++) { if (i % 2 === 0) n++; parts.push(kept[i]); }
    let t = parts.join("").replace(/\s+/g, " ").replace(/[\s;:,]+$/, "").trim();
    if (!t) return "";
    // A leading "name: …" (a project, a host) keeps its case; anything else starts a sentence.
    if (!/^[\w.-]+:\s/.test(t)) t = t[0].toUpperCase() + t.slice(1);
    t += /[.!?]$/.test(t) ? "" : ".";
    return fragment(t.replace(/^[\w.-]+:\s/, "X ")) ? "" : t;
  }
  /** What a not-fine check says when its own detail has nothing plain left. */
  const NEEDS_LOOK = "Needs a look: the health report has the details.";
  /** One to three whole, plain clauses for a box check's detail; "" when nothing plain is left. */
  function checkDetail(name, detail) {
    const text = String(detail ?? "").replace(CONTROL, " ");
    for (const [re, words] of OWNER_CHECKS[name] || []) { const m = re.exec(text); if (m) return words(m, text); }
    if (name === "lifecycle") {
      const parts = lifecycleParts(text).map(([key, names]) => names.length ? `${names.join(", ")} ${state(key).label.toLowerCase()}` : "").filter(Boolean);
      if (parts.length) return parts.join("; ") + ".";
    }
    return plainClauses(text.replace(STATE_WORD, k => state(k).label.toLowerCase()).replace(/\s*\(\s*\d+ blocked[^)]*\)/g, ""));
  }

  /* Setup gaps: a box check whose warning only says something is not set up yet. They are listed apart
     ("to set up") and never count as a need. Only a warning in the setup wording qualifies: a failure, a
     wrong setting or any other warning from the same check stays a need. wall_views.SETUP_CHECKS matches. */
  const SETUP = {
    alerts: {re: /^Pushover is not configured/, section: "alerts", },
    "offsite-backup": {re: /^No off-site backup is set up/, section: "backups", why: "Off-site backups aren't set up yet: set them up in Settings."},
    "platform-updates": {re: /^this box runs the pre-release /},
    // A young box has had no night yet: its first backup and scan are pending, not a fault.
    "backup-freshness": {re: /^waiting for the first backup/},
    "cve-scan": {re: /^waiting for the first scan/},
  };
  const isSetup = c => c?.status === "warn" && !!SETUP[c.name]?.re.test(String(c.detail ?? ""));
  /** The box's setup gaps from the snapshot: [{check, title, why, section}]; section is the Settings row, when one covers it. */
  function setup(snap) {
    return (snap.health?.checks || []).filter(isSetup).map(c => {
      const s = SETUP[c.name];
      return {check: c.name, title: check(c.name), why: s.why || checkDetail(c.name, c.detail) || NEEDS_LOOK, section: s.section || null};
    });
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
        why: "Known-exploited flaw · deploy a fixed release", tip: [r.quarantine?.cve_id, say(r.quarantine?.explanation, "A known-exploited flaw is in its images. Deploy a fixed release and it comes back on its own.")].filter(Boolean).join(": "), act: "project.deploy"});
      else if (r.status === "failing" || r.status === "critical_stopped") out.push({project: p, tone: "danger", icon: "fail", title: `${p} is not responding`,
        why: "Health check fails · see logs", tip: `Its health checks fail${r.last_check ? ` (checked ${BM.fmt.ago(r.last_check)})` : ""}. Open it to see recent activity and logs.`});
      else if (r.status === "error") out.push({project: p, tone: "warn", icon: "warn", title: `${p} cannot be read`, why: say(r.error, "boxmunge could not read its state"), tip: ""});
      else if (r.status === "pause_incomplete") out.push({project: p, tone: "warn", icon: "pause", title: `${p} did not finish pausing`, why: "Pause again or resume it", tip: ""});
      const backup = failedBackups.get(p);
      if (backup?.state === "failed") {
        const f = failure(backup.error?.message, "project.backup"), at = backup.finished_at || backup.created_at;
        out.push({project: p, tone: "warn", icon: "warn", title: `${p} backups failing`,
          why: at ? `${f.short} · ${BM.fmt.ago(at)}` : f.short, tip: `${f.what}. ${f.next}`, act: "project.backup"});
      }
    }
    // A box that has no such count is an older one. Null is a count the box could not make.
    const asked = snap.health?.access_requests_waiting;
    if (asked) out.push({project: null, tone: "warn", icon: "key", title: `${many(asked, "1 access request is", "N access requests are")} waiting`,
      why: "Approve or deny on the sign-in page", tip: "Nothing changes until you decide. It takes a passkey that may approve access.", approvals: true});
    else if (asked === null) out.push({project: null, tone: "warn", icon: "key", title: "Access requests cannot be read",
      why: "See the reason over SSH: boxmunge-server access requests", tip: "Until it is put right, no request can be made or approved."});
    // Every box check that is not fine needs the owner: the verdict counts these, so it can never say
    // "All fine" while the checks grid shows one failing. The projects check is left out only when every
    // project it names is already listed above.
    const listed = new Set(out.map(n => n.project));
    for (const c of snap.health?.checks || []) {
      const tone = checkTone(c.status);
      if (tone === "ok" || isSetup(c)) continue;
      if (c.name === "lifecycle") { const named = lifecycleNames(c.detail); if (named.length && named.every(p => listed.has(p))) continue; }
      if (c.name === "dashboard-claim" && tone === "warn") {
        const m = /switches off at (\d{4}-\d\d-\d\d \d\d:\d\d) UTC/.exec(c.detail || "");
        const at = m ? Date.parse(m[1].replace(" ", "T") + ":00Z") : NaN;
        out.push({project: null, tone: "warn", icon: "stale", title: Number.isFinite(at) ? `Dashboard switches off at ${BM.fmt.abs(at)}` : "Dashboard is switching off",
          why: "Unless you sign in with a passkey", tip: "One passkey sign-in keeps it on.", claim: true});
        continue;
      }
      const detail = checkDetail(c.name, c.detail);
      out.push({project: null, check: c.name, tone, icon: tone === "danger" ? "fail" : "warn",
        title: tone === "danger" ? `${check(c.name)} ${verb(check(c.name), "is", "are")} failing` : `${check(c.name)} ${verb(check(c.name), "needs", "need")} attention`,
        why: detail || NEEDS_LOOK, tip: "Box checks run on their own; this clears once the check passes."});
    }
    const rank = {danger: 0, warn: 1};
    return out.sort((a, b) => (rank[a.tone] ?? 2) - (rank[b.tone] ?? 2));
  }

  /* Whether a project's live figures mean anything. One rule for Box and the project page: nothing
     running means a dash and a flat line; containers running in a stopped state are worth saying.
     `row` may carry `staging: {containers}`: `live` is production's, `staging` whether staging runs,
     `still` that production's containers run in a stopped state. */
  const STOPPED = new Set(["paused", "awaiting_deploy", "quarantined", "pre_registered", "critical_stopped"]);
  function running(status, row) {
    const label = state(status).label, n = row ? row.containers || 0 : null, staging = (row?.staging?.containers || 0) > 0;
    const prod = prodRunning(status, label, n);
    if (!staging) return {...prod, staging: false};
    if (!prod.live) return {live: false, staging: true, tip: STOPPED.has(status) ? `${label}: staging is running; production is not.` : "Staging is running; production is not."};
    return {...prod, staging: true, tip: prod.tip ? `${prod.tip} Staging is running too.` : "Staging is running too."};
  }
  function prodRunning(status, label, n) {
    if (n === null) return STOPPED.has(status) ? {live: false, tip: `${label}: nothing is running.`} : {live: true, tip: ""};
    if (!n) return {live: false, tip: STOPPED.has(status) ? `${label}: nothing is running.` : "No containers are running."};
    if (STOPPED.has(status)) return {live: true, still: true, tip: `${label}, but ${n === 1 ? "1 container is" : `${n} containers are`} still running.`};
    return {live: true, tip: ""};
  }

  BM.words = {running, state, projectState, settling, check, action, appAction, jobTitle, JOB_TONE, JOB_ICON, step, backupKind, backupStatus, say, failure, checkTone, checkDetail, NEEDS_LOOK, needs, setup, isSetup, humanise};
})();
