/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
// Box screen summaries: verdict words, box checks, traffic and shield (including unavailable answers), activity lines.
const vm = require('node:vm'), fs = require('node:fs'), assert = require('node:assert/strict');
const noop = () => {};
const context = {console, Intl, URLSearchParams, location: {hash: '#/'}, addEventListener: noop, matchMedia: () => ({matches: false}),
  document: {addEventListener: noop}, setTimeout: () => 1, clearTimeout: noop, setInterval: () => 2, clearInterval: noop};
context.window = context; vm.createContext(context);
for (const f of ['core.js', 'strings.js']) vm.runInContext(fs.readFileSync('plugins/dashboard-starter/' + f, 'utf8'), context, {filename: f});
vm.runInContext('BM.store = {metrics: {N: 4, box: {cpu: [], mem: [], netIn: [], netOut: [], diskRead: [], diskWrite: []}, projects: new Map()}};', context);
vm.runInContext(fs.readFileSync('plugins/dashboard-starter/home.js', 'utf8'), context, {filename: 'home.js'});
const H = context.BM.home;

// Verdict
assert.deepEqual({...H.verdict([])}, {text: 'All fine', tone: 'ok', icon: 'ok', tip: ''});
assert.equal(H.verdict([{tone: 'warn'}]).text, '1 thing needs attention');
const two = H.verdict([{tone: 'warn'}, {tone: 'danger'}]);
assert.equal(two.text, '2 things need you'); assert.equal(two.tone, 'danger');

// Verdict from a snapshot: it reads the same checks the grid shows, and only says "All fine" when they are in and current.
const W0 = context.BM.words;
const verdictOf = snap => H.verdict(W0.needs(snap), H.checksState(snap));
const snapWith = (checks, extra = {}) => ({status: {projects: [{project: 'wiki', status: 'ok'}]}, jobs: {jobs: []}, health: {checks}, stale: [], ...extra});
const errV = verdictOf(snapWith([{name: 'docker', status: 'ok', detail: 'fine'}, {name: 'audit-log', status: 'error', detail: 'The audit log cannot be written.'}]));
assert.notEqual(errV.text, 'All fine'); assert.equal(errV.tone, 'danger'); assert.equal(errV.text, '1 thing needs you');
const errNeed = W0.needs(snapWith([{name: 'audit-log', status: 'error', detail: 'The audit log cannot be written.'}]))[0];
assert.equal(errNeed.title, 'Audit log is failing'); assert.equal(errNeed.why, 'The audit log cannot be written.'); assert.ok(errNeed.check);
const warnV = verdictOf(snapWith([{name: 'backups', status: 'warn', detail: 'dashboard: no backup yet'}]));
assert.equal(warnV.text, '1 thing needs attention'); assert.equal(warnV.tone, 'warn');
assert.equal(W0.needs(snapWith([{name: 'backups', status: 'warn', detail: 'x'}]))[0].title, 'Backups need attention');
assert.equal(W0.needs(snapWith([{name: 'certs', status: 'fail', detail: 'x'}]))[0].title, 'Certificates are failing');
assert.equal(W0.needs(snapWith([{name: 'disk', status: 'warn', detail: 'x'}]))[0].title, 'Disk space needs attention');
// Skipped checks are fine everywhere: verdict, chip and grid agree.
assert.equal(verdictOf(snapWith([{name: 'gate', status: 'skip', detail: 'UI is not set up'}])).text, 'All fine');
assert.equal(H.checks({checks: [{name: 'gate', status: 'skip'}, {name: 'docker', status: 'ok'}]}).text, '2 of 2');
// checkTone fails closed: only ok and skip are fine; anything unknown, missing or new needs attention.
for (const s of ['ok', 'skip']) assert.equal(W0.checkTone(s), 'ok');
for (const s of ['error', 'fail', 'failed', 'critical']) assert.equal(W0.checkTone(s), 'danger');
for (const s of ['warn', 'warning', 'unknown', undefined, null, '', 'degraded', 'OK']) assert.equal(W0.checkTone(s), 'warn', String(s));
assert.equal(verdictOf(snapWith([{name: 'docker'}])).text, '1 thing needs attention');
assert.equal(verdictOf(snapWith([{name: 'docker', status: 'mystery'}])).tone, 'warn');
assert.equal(H.checks({checks: [{name: 'docker'}, {name: 'caddy', status: 'ok'}]}).text, '1 of 2');
// A failing project and the projects check are one thing, not two, but only when the check names just that project.
assert.equal(W0.needs(snapWith([{name: 'lifecycle', status: 'error', detail: 'failing: wiki'}], {status: {projects: [{project: 'wiki', status: 'failing'}]}})).length, 1);
assert.equal(W0.needs(snapWith([{name: 'lifecycle', status: 'error', detail: 'failing: wiki, shop'}], {status: {projects: [{project: 'wiki', status: 'failing'}]}})).length, 2);
assert.equal(W0.needs(snapWith([{name: 'lifecycle', status: 'error', detail: 'Could not list projects.'}], {status: {projects: [{project: 'wiki', status: 'failing'}]}})).length, 2);
// Pending or stale checks never read "All fine".
const pendingV = verdictOf({...snapWith([]), health: null});
assert.equal(pendingV.text, 'Checking…'); assert.notEqual(pendingV.tone, 'ok');
const staleV = verdictOf(snapWith([{name: 'docker', status: 'ok'}], {stale: [{section: 'health', reason: 'The slow health checks have not finished in 120 s.'}]}));
assert.equal(staleV.text, 'Checks delayed'); assert.notEqual(staleV.tone, 'ok'); assert.match(staleV.tip, /not finished/);
// Stale project rows or jobs feed the needs list, so they cannot vouch for "All fine" either.
for (const section of ['status', 'jobs']) {
  const v = verdictOf(snapWith([{name: 'docker', status: 'ok'}], {stale: [{section, reason: 'Not refreshed for 40 s.'}]}));
  assert.equal(v.text, 'Checks delayed', section); assert.equal(v.tip, 'Not refreshed for 40 s.');
}
// A real problem still outranks a pending pass.
assert.equal(verdictOf({...snapWith([]), health: null, status: {projects: [{project: 'wiki', status: 'failing'}]}}).tone, 'danger');

// Project state just after promote or resume: "Checking…" while the first health reading is due, "Unknown" after.
const at = ms => new Date(Date.now() - ms).toISOString();
const ps = (row, opts) => W0.projectState(row, opts);
assert.equal(ps({project: 'live', status: 'unknown', deployed_at: at(20e3)}).label, 'Checking…');               // promote
assert.equal(ps({project: 'live', status: 'unknown', deployed_at: at(20e3)}).tone, 'info');
assert.equal(ps({project: 'live', status: 'unknown', deployed_at: at(3600e3)}, {changedAt: Date.now() - 5e3}).label, 'Unknown');  // anchors are box times only
// Browser clock behind the box's: a deploy "in the future" by up to 60 s still counts, further does not.
assert.equal(ps({project: 'live', status: 'unknown', deployed_at: at(-30e3)}).label, 'Checking…');
assert.equal(ps({project: 'live', status: 'unknown', deployed_at: at(-90e3)}).label, 'Unknown');
assert.equal(ps({project: 'live', status: 'unknown'}, {jobs: [{project: 'live', action: 'project.resume', state: 'succeeded', finished_at: at(-30e3)}]}).label, 'Checking…');
assert.equal(ps({project: 'live', status: 'unknown'}, {jobs: [{project: 'live', action: 'project.resume', state: 'succeeded', finished_at: at(-90e3)}]}).label, 'Unknown');
// The newest matching job of any outcome decides: a later failed job ends "Checking…", an earlier one does not.
const resumed = {project: 'live', action: 'project.resume', state: 'succeeded', finished_at: at(60e3)};
assert.equal(ps({project: 'live', status: 'unknown'}, {jobs: [resumed, {project: 'live', action: 'project.deploy', state: 'failed', finished_at: at(20e3)}]}).label, 'Unknown');
assert.equal(ps({project: 'live', status: 'unknown', deployed_at: at(20e3)}, {jobs: [{project: 'live', action: 'project.deploy', state: 'failed', finished_at: at(10e3)}]}).label, 'Unknown');
assert.equal(ps({project: 'live', status: 'unknown', deployed_at: at(20e3)}, {jobs: [{project: 'live', action: 'project.deploy', state: 'failed', finished_at: at(120e3)}]}).label, 'Checking…');
assert.equal(ps({project: 'live', status: 'unknown'}, {jobs: [resumed, {project: 'other', action: 'project.deploy', state: 'failed', finished_at: at(5e3)}]}).label, 'Checking…');
assert.equal(ps({project: 'live', status: 'unknown', deployed_at: at(3600e3)},
  {jobs: [{project: 'live', action: 'project.resume', state: 'succeeded', finished_at: at(30e3)}]}).label, 'Checking…');   // resume, page opened later
assert.equal(ps({project: 'live', status: 'unknown', deployed_at: at(3600e3)},
  {jobs: [{project: 'live', action: 'project.backup', state: 'succeeded', finished_at: at(30e3)}]}).label, 'Unknown');      // a backup changes no state
assert.equal(ps({project: 'live', status: 'unknown', deployed_at: at(7 * 60e3)}).label, 'Unknown');   // a reading that never comes still shows
assert.equal(ps({project: 'live', status: 'ok', deployed_at: at(5e3)}).label, 'Running');
assert.equal(W0.checkDetail('x', 'checking the disk'), 'Checking the disk.');

// Box checks
assert.equal(H.checks(null), null);
const c = H.checks({checks: [{name: 'docker', status: 'ok', detail: 'x'}, {name: 'ufw', status: 'warn', detail: 'Rule `ufw allow 22` not in config. Run sudo boxmunge-server fix.'},
  {name: 'caddy', status: 'ok'}]});
assert.equal(c.text, '2 of 3'); assert.equal(c.tone, 'warn');
assert.match(c.tip, /^Firewall: /); assert.doesNotMatch(c.tip, /sudo|`/);
assert.equal(H.checks({checks: [{name: 'disk', status: 'fail', detail: 'Disk 97% full.'}]}).tone, 'danger');
assert.equal(H.checks({checks: [{name: 'disk', status: 'ok'}]}).tip, 'Every box check passes.');

// Traffic
const win = box => ({windows: [{window: '15m', box}, {window: '24h', box}], unavailable: []});
const t = H.traffic(win({requests: 22965, rps: 25.5, status: {'5xx': 230}, p95_ms: 174.9, covered_s: 900}));
assert.equal(t.state, 'ok'); assert.equal(t.requestsText, '23k'); assert.equal(t.shareText, '1.0%'); assert.equal(t.shareTone, '');
assert.equal(t.p95Text, '175 ms');
assert.equal(H.traffic(win({requests: 100, status: {'5xx': 20}, p95_ms: 2500, covered_s: 60})).shareTone, 'danger');
assert.equal(H.traffic(win({requests: 100, status: {'5xx': 20}, p95_ms: 2500, covered_s: 60})).p95Text, '2.5 s');
assert.equal(H.traffic(win({requests: 0, status: {}, p95_ms: null, covered_s: 30})).shareText, '–');
const pend = H.traffic({windows: [{window: '15m', box: {covered_s: 0}}], unavailable: [{source: 'caddy', reason: 'first reading pending'}]});
assert.equal(pend.state, 'pending'); assert.match(pend.text, /First reading/);
const off = H.traffic({windows: [], unavailable: [{source: 'caddy', reason: 'Caddy metrics not enabled'}]});
assert.equal(off.state, 'off'); assert.doesNotMatch(off.text, /sudo|caddy-metrics/i);
assert.equal(H.traffic({windows: [], unavailable: [{source: 'caddy', reason: 'source unreadable'}]}).text, "The web server's counts could not be read.");
const partial = H.traffic({...win({requests: 5, status: {}, p95_ms: 9, covered_s: 900}), unavailable: [{source: 'caddy', reason: 'source unreadable'}]});
assert.equal(partial.state, 'ok'); assert.ok(partial.stale);
assert.equal(H.traffic(null).state, 'loading');
assert.match(H.traffic(null, {status: 403, message: 'needs observe'}).text, /Access/);
assert.equal(H.traffic(null, {status: 500, message: 'Watcher failed. Run sudo boxmunge-server fix.'}).text, 'Watcher failed.');

// Shield
const sh = H.shield({checked_at: '2026-12-19T01:17:09Z', bans: {active: 4, new_24h: 19, alerts_24h: 19, capped: false},
  scenarios_24h: [{scenario: 'crowdsecurity/ssh-bf', label: 'SSH password guessing', alerts: 9}, {scenario: 'a/b', label: 'B', alerts: 5},
    {scenario: 'a/c', label: 'C', alerts: 3}, {scenario: 'a/d', label: 'D', alerts: 1}], passkey_failures: {count_24h: 1}, unavailable: []});
assert.equal(sh.state, 'ok'); assert.equal(sh.banText, '4 bans'); assert.equal(sh.attackText, '19');
assert.equal(sh.kinds.length, 3); assert.equal(sh.kinds[0].label, 'SSH password guessing'); assert.equal(sh.passkeyFails, 1);
assert.equal(H.shield({checked_at: 'x', bans: {active: 1, alerts_24h: 2500, capped: true}, scenarios_24h: [], unavailable: []}).attackText, '2000+');
assert.equal(H.shield({checked_at: null, bans: {active: null}, unavailable: []}).state, 'pending');
const noCs = H.shield({checked_at: 'x', bans: {active: null, alerts_24h: null}, scenarios_24h: null,
  unavailable: [{source: 'bans', reason: 'CrowdSec not installed'}, {source: 'alerts', reason: 'CrowdSec not installed'}]});
assert.equal(noCs.state, 'off'); assert.equal(noCs.text, 'The shield is not installed.');
assert.equal(H.shield({checked_at: 'x', bans: {}, unavailable: [{source: 'bans', reason: 'source unreadable'}]}).text, 'The shield could not be read.');

// Activity lines
const failed = H.jobLine({action: 'project.backup', project: 'wiki', state: 'failed', error: {message: 'Backup command exited 1: pg_dump: connection refused'}, created_at: 'a'});
assert.equal(failed.title, 'Backup of wiki failed'); assert.equal(failed.tone, 'danger'); assert.equal(failed.icon, 'fail');
assert.equal(failed.sub, 'The database refused the connection'); assert.equal(failed.subTip, 'Check the database is running, then retry.');
const ok = H.jobLine({action: 'project.deploy', project: 'shop', state: 'succeeded', result: {release: 'r1'}, finished_at: 'f', created_at: 'c'});
assert.equal(ok.sub, ''); assert.equal(ok.at, 'f'); assert.equal(ok.tone, 'ok');

// Failure classifier: one plain "what" and "next"; raw text only in raw
const W = context.BM.words, fail = (m, a) => ({...W.failure(m, a)});
for (const [msg, what] of [
  ['FATAL: password authentication failed for user "app"', 'The database refused the login'],
  ['curl: (7) Failed to connect: Connection refused', 'A service refused the connection'],
  ['tar: write error: No space left on device', 'The disk is full'],
  ['context deadline exceeded', 'It took too long and was stopped'],
  ['dial tcp: lookup db on 127.0.0.11:53: no such host', 'A name could not be looked up'],
  ['open /data/x: permission denied', 'The box was not allowed to touch a file'],
  ['container exited with code 137 (OOMKilled)', 'It ran out of memory'],
  ['Error response from daemon: pull access denied for foo', 'The image could not be fetched'],
  ['container is unhealthy after 60 s', 'The app failed its health check'],
]) assert.equal(fail(msg).what, what, msg);
const unknown = fail('Backup command exited 1: weird', 'project.backup');
assert.deepEqual([unknown.what, unknown.next, unknown.raw], ['Backup failed', 'Open Details for the full message.', 'Backup command exited 1: weird']);
assert.equal(fail('', 'app.action').what, 'App action failed');
assert.equal(fail(null, 'project.deploy').what, 'Deploy failed');
assert.equal(fail('pg_dump: connection refused').short, 'Database refused');

// Needs rows: cause + next step, relative time
const now = Date.now(), iso = ms => new Date(now - ms).toISOString();
const needs = W.needs({status: {projects: [{project: 'billing', status: 'quarantined', quarantine: {cve_id: 'CVE-1'}}, {project: 'wiki', status: 'failing', last_check: iso(60e3)}]},
  jobs: {jobs: [{action: 'project.backup', project: 'wiki', state: 'failed', finished_at: iso(8 * 3600e3), error: {message: 'pg_dump: connection refused'}}]}, health: {checks: []}});
assert.deepEqual(Array.from(needs, n => n.why), ['Known-exploited flaw · deploy a fixed release', 'Health check fails · see logs', 'Database refused · 8 h ago']);
assert.match(needs[2].tip, /Check the database is running/); assert.doesNotMatch(JSON.stringify(needs), /pg_dump/);

// Access requests: a number, and a link to the sign-in host only
const askedSnap = n => ({...snapWith([]), health: {checks: [], access_requests_waiting: n}});
assert.equal(W.needs(askedSnap(1))[0].title, '1 access request is waiting');
assert.equal(W.needs(askedSnap(3))[0].title, '3 access requests are waiting'); assert.ok(W.needs(askedSnap(3))[0].approvals);
assert.equal(W.needs(askedSnap(null))[0].title, 'Access requests cannot be read');
for (const n of [0, undefined]) assert.equal(W.needs(askedSnap(n)).length, 0);
assert.equal(H.approvalsHref({auth_origin: 'https://auth.example.com'}), 'https://auth.example.com/approvals');
for (const ui of [null, {auth_origin: null}, {auth_origin: 'javascript:1'}, {auth_origin: 'https://a.example/x'}, {fixture: true, auth_origin: 'https://auth.example.com'}])
  assert.equal(H.approvalsHref(ui), null);

// Check details through the state glossary
assert.equal(W.checkDetail('lifecycle', 'quarantined: billing (CVE-2026-32003); paused: blog'), 'billing offline; blog paused.');
assert.doesNotMatch(W.checkDetail('project-containers', 'All 2 checked project(s) have running containers (2 blocked — see `lifecycle`)'), /blocked|lifecycle|`/);
assert.doesNotMatch(H.checks({checks: [{name: 'lifecycle', status: 'warn', detail: 'quarantined: billing (CVE-1); paused: blog'}]}).tip, /quarantined|paused:/);

// VM gate: needs rows read as whole owner sentences, never CLI detail with its commands cut out.
const PRERELEASE = 'this box runs the pre-release 0.13.5-rc.4, so it gets no automatic updates (security fixes included) until it moves to the final: '
  + '`upgrade --target 0.13.5` once 0.13.5 is out (or a later candidate by name); to go back, `sudo /opt/boxmunge/bin/boxmunge-upgrade force-target <release>` as supervisor';
const CROWDSEC = 'CrowdSec not active (last result: exit-code), so nothing detects attacks; `sudo journalctl -u crowdsec` says why';
const ALERTS = 'Pushover is not configured (pushover.user_key, pushover.app_token missing), so nothing on this box can alert you: health failures, '
  + 'CVE quarantines, failed container updates, blocked security releases and failing OS updates go unreported. Set user_key and app_token '
  + 'under `pushover:` in /opt/boxmunge/config/boxmunge.yml, then run `test-alert`';
// Unset alerts and the pre-release are setup gaps (listed under "to set up", below), the shield a need.
const gateSnap = snapWith([{name: 'platform-updates', status: 'warn', detail: PRERELEASE}, {name: 'crowdsec', status: 'warn', detail: CROWDSEC},
  {name: 'alerts', status: 'warn', detail: ALERTS}]);
assert.deepEqual(Array.from(W.needs(gateSnap), n => n.why), ['The shield is not running, so nothing detects attacks.']);
const gate = [...W.needs(gateSnap), ...W.setup(gateSnap)];
assert.deepEqual(Array.from(gate, n => n.why), [
  'The shield is not running, so nothing detects attacks.',
  'This box runs the test version 0.13.5-rc.4, so it gets no automatic updates, security fixes included, until it moves to a final release.',
  "Alerts aren't set up yet: set them up in Settings."]);
for (const n of gate) {
  assert.doesNotMatch(n.why, /pushover|user_key|app_token|supervisor|says why|once 0\.13\.5 is out|`|sudo/i, n.why);
  assert.match(n.why, /^[A-Z].*[.!?]$/, n.why);
}
// Any other check keeps only its whole clauses before the first command, and never says "No detail given".
assert.equal(W.checkDetail('x', PRERELEASE), 'This box runs the pre-release 0.13.5-rc.4, so it gets no automatic updates (security fixes included) until it moves to the final.');
assert.equal(W.checkDetail('x', CROWDSEC), 'CrowdSec not active (last result: exit-code), so nothing detects attacks.');
assert.equal(W.checkDetail('x', ALERTS), 'Pushover is not configured.');
assert.equal(W.checkDetail('x', 'Run sudo boxmunge-server fix.'), '');
assert.equal(W.checkDetail('alerts', 'Pushover configured (`test-alert` confirms delivery)'), 'Alerts are set up.');
assert.equal(W.checkDetail('alerts', 'no alert can be sent until this is corrected: pushover: not a mapping'), "Alerts can't be sent because a setting is wrong: check them in Settings.");
assert.equal(W.checkDetail('x', 'The cert is fine. It renews in 20 days. Nothing to do. Really.'), 'The cert is fine. It renews in 20 days. Nothing to do.');
assert.equal(W.checkDetail('backups', 'wiki: no backup yet'), 'wiki: no backup yet.', 'a leading project name keeps its case');

// Review round (#581): every real detail the reviewer named reads as whole owner sentences, with no
// fragment, config key, unit name or command, and never as nothing.
const REAL = [
  ['crowdsec-online', 'CrowdSec steps pending: console enrolment; the last attempt, 2026-12-18 10:00 UTC, failed (network: timed out). CrowdSec keeps running on the rules already installed. The next install.sh run after 2026-12-19 10:00 UTC tries again: the supervisor user re-runs the installer, or an upgrade does it; asking CrowdSec\'s servers sooner may make their block last longer (CrowdSec\'s own guidance)',
    'Some shield setup steps are still pending. The shield keeps running on the rules it already has, and the steps are retried later.'],
  ['crowdsec-online', 'crowdsec.service failed (exit-code), so nothing detects attacks until it runs. `sudo journalctl -u crowdsec` says why it failed; once fixed, the supervisor user runs `sudo systemctl restart crowdsec`',
    'The shield is not running, so nothing detects attacks until it starts again.'],
  ['crowdsec-online', 'crowdsec.service crashed and is waiting to be started again; after 3 automatic restart(s) systemd waits longer each time, up to 1 hour, and never stops trying, so it runs again by itself once the cause is gone; nothing needs restarting. `sudo journalctl -u crowdsec` says why it failed'],
  ['cdn-trust', "boxmunge.yml's 'cdn' block is not in the Caddyfile yet; run: sudo boxmunge-server _caddy-trust-apply"],
  ['cdn-trust', "hosts behind a CDN (shop: shop.example.com) but boxmunge.yml has no 'cdn' block, so CrowdSec sees the CDN's address, not the visitor's, and a ban on it would shut out every visitor. Set cdn.trusted_proxies and cdn.client_ip_header (OPERATIONS.md), then run: sudo boxmunge-server _caddy-trust-apply"],
  ['cdn-trust', 'CrowdSec is installed but its CDN allowlist is missing; run: sudo boxmunge-server _caddy-trust-apply'],
  ['jobs-runner', 'boxmunge-jobs.path is inactive (result success), not started; no queued job runs until it is active again. Start it as supervisor: sudo systemctl reset-failed boxmunge-jobs.path boxmunge-jobs.service && sudo systemctl start boxmunge-jobs.path, then see why the runner failed: journalctl -u boxmunge-jobs.service',
    'The job runner is stopped, so queued jobs do not run until it starts again.'],
  ['jobs-runner', 'boxmunge-jobs.path is failed (result unit-start-limit-hit), rate-limited: boxmunge-jobs.service failed to start too often, so systemd stopped starting it; no queued job runs until it is active again. Start it as supervisor: sudo systemctl start boxmunge-jobs.path'],
  ['jobs-runner', 'job j-1 (project.backup on wiki) has been queued for 14 min without starting; see why the runner does not start it: journalctl -u boxmunge-jobs.service; job j-2 (project.deploy on shop) has been queued for 12 min without starting; see why the runner does not start it: journalctl -u boxmunge-jobs.service',
    '2 queued jobs have not started.'],
  ['sshd-deploy-env', 'deploy accepts only LANG, LC_*, COLORTERM, NO_COLOR; every deploy session runs the restricted shell'],
  ['sshd-deploy-env', 'deploy accepts FOO, LANG from clients, not exactly COLORTERM, LANG, LC_*, NO_COLOR; PermitUserEnvironment is not no. Remove the sshd setting that widens it (`sudo sshd -T -C user=deploy,host=localhost,addr=127.0.0.1` shows the result) and reload sshd; install.sh refuses such a box, so this changed after install'],
  ['sshd-deploy-env', "`sshd -T` failed (bad option), so deploy's effective settings could not be checked. `sudo sshd -t` names a config error; otherwise re-run the installer as root (`sudo bash boxmunge-install.sh`, from this version's GitHub release); it rewrites the file and checks sshd enforces it"],
  ['sysctl', 'Non-hardened: net.ipv4.tcp_syncookies=0 (expected 1); kernel.kptr_restrict=1 (expected 2)', '2 kernel security settings are not at their hardened values.'],
  ['host-config', "2 setting(s) need correcting: 'backup.retention' in /opt/boxmunge/config/boxmunge.yml must be a whole number; 'logging.max_age' in /opt/boxmunge/config/boxmunge.yml must be a duration. A job that reads one of them refuses to run, as do the commands you run by hand; everything else carries on",
    "2 settings in the box's config need correcting. Jobs that use them refuse to run until then; everything else carries on."],
  ['host-config', 'webhooks[0] in /opt/boxmunge/config/boxmunge.yml is a legacy unsigned webhook. Set webhooks[0].secret using openssl rand -hex 32, then enable signature verification at the receiver (agent-help WEBHOOKS).'],
  ['timers', 'Inactive: boxmunge-backup.timer, boxmunge-auto-update.timer', '2 scheduled tasks are not running, so their jobs do not happen.'],
  ['timers', 'boxmunge-userns-commit.service failed; inspect: sudo journalctl -u boxmunge-userns-commit.service'],
  ['timers', 'boxmunge-backup.timer has no next elapse (boxmunge-backup.service ActiveState=failed); run: systemctl restart boxmunge-backup.timer'],
  ['ufw', 'Missing rules: SSH (2222/tcp), HTTP (80/tcp)', 'Missing rules: SSH (2222/tcp), HTTP (80/tcp).'],
  ['audit-log', '/opt/boxmunge/logs/audit.log is missing, so every audited action is refused; recreate as root: boxmunge-server _audit-seal'],
  ['audit-log', '/opt/boxmunge/logs/audit.log is not append-only; set it again as root: boxmunge-server _audit-seal', 'The audit log is not protected against tampering.'],
  ['audit-log', 'not append-only: this host cannot set the attribute (Operation not supported), so deploy can rewrite the audit log on this host'],
  ['audit-log', 'rotation in progress: the monthly rotation is switching to a new log for a moment; run `health` again'],
  ['sshd-hardening', "/etc/ssh/sshd_config.d/00-boxmunge.conf differs from the copy this release ships: re-run the installer as root (`sudo bash boxmunge-install.sh`, from this version's GitHub release); it rewrites the file and checks sshd enforces it"],
  ['sshd-hardening', "/etc/ssh/sshd_config.d/00-boxmunge.conf is missing: re-run the installer as root (`sudo bash boxmunge-install.sh`, from this version's GitHub release); it rewrites the file and checks sshd enforces it"],
  ["sshd-deploy-env", "`/usr/sbin/sshd -T` did not answer for deploy within 30s, so deploy's effective settings could not be checked. `sudo sshd -t` names a config error",
    "The deploy login's SSH settings could not be checked."],
  ["sshd-deploy-env", "sshd reads deploy's keys from .ssh/authorized_keys, not /etc/boxmunge/ssh/deploy.keys /opt/boxmunge/env-active/project.keys: keys added or revoked in the access file change nothing while this is so",
    "SSH reads the deploy login's keys from another file, so adding or revoking a key changes nothing."],
  ["sshd-hardening", "/etc/ssh/sshd_config.d/00-boxmunge.conf differs from the copy this release ships, but sshd still enforces every setting this release needs. This is expected after a rollback from a later release; to install this release's copy: re-run the installer as root (`sudo bash boxmunge-install.sh`, from this version's GitHub release); it rewrites the file and checks sshd enforces it",
    "The box's SSH security settings differ from what this release ships, but everything it needs is in force."],
  ["sshd-hardening", "/etc/ssh/sshd_config.d/00-boxmunge.conf differs from the copy this release ships, and sshd does not enforce deploy: X11Forwarding no: re-run the installer as root (`sudo bash boxmunge-install.sh`, from this version's GitHub release); it rewrites the file and checks sshd enforces it",
    "The box's SSH security settings were changed, and some that boxmunge needs are not in force."],
  ["sshd-hardening", "/etc/ssh/sshd_config.d/00-boxmunge.conf differs from the copy this release ships, and `sshd -T` failed for deploy (bad option): re-run the installer as root (`sudo bash boxmunge-install.sh`, from this version's GitHub release); it rewrites the file and checks sshd enforces it",
    "The box's SSH security settings were changed, and what is in force could not be checked."],
  ["sshd-hardening", "/etc/ssh/sshd_config.d/00-boxmunge.conf differs from the copy this release ships, and `/usr/sbin/sshd -T` did not answer for deploy within 30s: re-run the installer as root (`sudo bash boxmunge-install.sh`, from this version's GitHub release); it rewrites the file and checks sshd enforces it",
    "The box's SSH security settings were changed, and what is in force could not be checked."],
  ["deploy-keys", "sshd takes deploy's keys from the access store, and they are up to date",
    "The deploy login's keys are up to date."],
  ["deploy-keys", "sshd does not take deploy's keys from the access store: exposeauthinfo is no, not yes. Remove the setting that changes it (`sudo sshd -T` shows the result), or re-run the installer as root",
    "SSH does not use the keys boxmunge manages for the deploy login."],
  ["deploy-keys", "sshd could not be asked where deploy's keys are: bad option. `sudo sshd -t` names a config error",
    "Where SSH reads the deploy login's keys could not be checked."],
  ["deploy-keys", "/etc/boxmunge/ssh/deploy.keys lacks 1 of the keys in force. Render them again with `sudo boxmunge-server access render`",
    "The deploy login's key files do not match the access list."],
  ["deploy-keys", "/etc/boxmunge/ssh/deploy.keys still has 2 that are not in force. Render them again with `sudo boxmunge-server access render`",
    "The deploy login's key files do not match the access list."],
  ["deploy-keys", "/etc/boxmunge/ssh/deploy.keys cannot be used: no such file. Render them again with `sudo boxmunge-server access render`",
    "The deploy login's key files do not match the access list."],
  ["deploy-keys", "deploy's keys could not be compared with the access file: bad version",
    "The deploy login's keys could not be compared with the access list."],
  ["deploy-keys", "/home/deploy/.ssh/authorized_keys is not read since 0.14.1, and has a line that cannot be imported: line 3",
    "The deploy login's old key file has a line that cannot be imported."],
  ["deploy-keys", "/home/deploy/.ssh/authorized_keys is not read since 0.14.1, and has keys that are not enrolled (line 2); import with `sudo boxmunge-server access import-keys`",
    "The deploy login's old key file has keys that do not work until they are imported."],
  ["deploy-keys", "/home/deploy/.ssh/authorized_keys is not read since 0.14.1: a key removed from it still works until it is revoked: k-1 (laptop)",
    "A key removed from the deploy login's old key file still works until it is revoked."],
  ['upgrade-slot', '/opt/boxmunge/env-active points at /tmp/x, not env-a or env-b: the upgrade shim refuses to run until it is repaired'],
  ['upgrade-slot', "/opt/boxmunge/upgrade-state/active-slot holds 'c', not a or b: every upgrade and check-probation refuses it; put it back as supervisor: echo a | sudo tee /opt/boxmunge/upgrade-state/active-slot"],
  ['upgrade-slot', "/opt/boxmunge/upgrade-state/active-slot says 'b' but env-active points at env-a: every upgrade and check-probation refuses to guess which venv is live. env-active is root's and is the live slot; unless an upgrade is running, put it back as supervisor: echo a | sudo tee /opt/boxmunge/upgrade-state/active-slot"],
  ['upgrade-probation', 'the probation of 0.13.4 expired 3 h ago and was not promoted. `sudo /opt/boxmunge/bin/boxmunge-upgrade check-probation` shows why. To accept 0.13.4 now, `sudo rm /opt/boxmunge/upgrade-state/probation.json`, or run `backup <project>` from the deploy shell, which ends a probation the deploy user can read',
    'The trial period of 0.13.4 ended 3 h ago without being confirmed.'],
  ['upgrade-probation', "/opt/boxmunge/upgrade-state/probation.json has no usable expires_at (bad date), so check-probation cannot end the probation of 0.13.4; repair it as root, or `sudo rm /opt/boxmunge/upgrade-state/probation.json` to accept 0.13.4"],
  ['platform-updates', PRERELEASE], ['crowdsec', CROWDSEC], ['alerts', ALERTS],
];
const LEAK = /`|\/|\bsudo\b|\bssh\b|supervisor|journalctl|systemctl|\b[\w-]+\.(?:service|timer|path)\b|\b[a-z]+\.[a-z][\w.]*\b|AcceptEnv|PermitUserEnvironment|ForceCommand|expires_at|says why|env-active/;
for (const [name, detail, want] of REAL) {
  const text = W.checkDetail(name, detail);
  assert.ok(text, `${name}: empty for ${detail}`);
  if (want) assert.equal(text, want, name);
  for (const s of text.split(/(?<=[.!?])\s+/)) {
    assert.doesNotMatch(s, /^[a-z]/, `${name}: lower-case sentence start in "${text}"`);
    assert.ok(!(s.split(/\s+/).length <= 2 && s.endsWith('.')), `${name}: fragment "${s}" in "${text}"`);
  }
  if (name !== 'ufw') assert.doesNotMatch(text.replace(/\b\d+\.\d+\.\d+(?:-rc\.\d+)?\b/g, 'V'), LEAK, `${name}: "${text}"`);
}
// The fallback drops a kept head that is only an instruction, and a fragment becomes "" (callers say NEEDS_LOOK).
assert.equal(W.checkDetail('x', 'the frobnicator is stale; run: sudo boxmunge-server frob'), 'The frobnicator is stale.');
assert.equal(W.checkDetail('x', 'stale. run: sudo boxmunge-server frob'), '');
assert.equal(W.needs(snapWith([{name: 'x', status: 'warn', detail: 'Run `sudo boxmunge-server fix`.'}]))[0].why, W.NEEDS_LOOK);

// "To set up": setup gaps never count as needs; the verdict stays "All fine" and names how many.
const fullVerdict = snap => H.verdict(W.needs(snap), H.checksState(snap), W.setup(snap).length);
const UNSET = {name: 'alerts', status: 'warn', detail: ALERTS}, PRE = {name: 'platform-updates', status: 'warn', detail: PRERELEASE};
const onlySetup = snapWith([{name: 'docker', status: 'ok'}, UNSET, PRE]);
assert.equal(W.needs(onlySetup).length, 0);
assert.equal(fullVerdict(onlySetup).text, 'All fine · 2 to set up'); assert.equal(fullVerdict(onlySetup).tone, 'ok');
const gaps = W.setup(onlySetup);
assert.deepEqual(Array.from(gaps, g => [g.check, g.section]), [['alerts', 'alerts'], ['platform-updates', null]]);
assert.equal(gaps[0].why, "Alerts aren't set up yet: set them up in Settings.");
assert.match(gaps[1].why, /^This box runs the test version 0\.13\.5-rc\.4, so it gets no automatic updates/);
assert.equal(W.setup(snapWith([{name: 'offsite-backup', status: 'warn', detail: 'No off-site backup is set up: backups stay on this box only.'}]))[0].section, 'backups');
// Any other off-site warning (e.g. a failing sync) is a need, never setup.
assert.equal(W.setup(snapWith([{name: 'offsite-backup', status: 'warn', detail: 'off-site sync failing since 2026-12-19'}])).length, 0);
for (const g of gaps) { assert.match(g.why, /^[A-Z].*\.$/); assert.doesNotMatch(g.why, /`|sudo|pushover\.|user_key/); }
// Setup plus a real need: the need decides the verdict, the gaps are still listed apart.
const mixed = snapWith([UNSET, {name: 'disk', status: 'error', detail: 'Disk 97% full.'}]);
assert.equal(fullVerdict(mixed).text, '1 thing needs you'); assert.equal(W.needs(mixed).length, 1); assert.equal(W.setup(mixed).length, 1);
// A wrong alert setting, another platform-updates warning, or a failing setup check is a need, never setup.
for (const c of [{name: 'alerts', status: 'warn', detail: 'no alert can be sent until this is corrected: pushover: not a mapping'},
  {name: 'platform-updates', status: 'warn', detail: 'auto-update is off'}, {name: 'alerts', status: 'error', detail: ALERTS},
  {name: 'offsite-backup', status: 'fail', detail: 'no off-site backup'}]) {
  const s = snapWith([c]);
  assert.equal(W.setup(s).length, 0, c.detail); assert.equal(W.needs(s).length, 1, c.detail); assert.notEqual(fullVerdict(s).text.slice(0, 8), 'All fine');
}
// The checks chip agrees with "All fine": setup gaps count as passing, and the tip names them.
const chip = H.checks(onlySetup.health);
assert.equal(chip.text, '3 of 3'); assert.equal(chip.tone, 'ok');
assert.equal(chip.tip, 'Every box check passes. To set up: Alerts, Automatic updates.');
const chipMixed = H.checks(mixed.health);
assert.equal(chipMixed.text, '1 of 2'); assert.equal(chipMixed.tone, 'danger'); assert.match(chipMixed.tip, /^Disk space: .* To set up: Alerts\.$/);
const chipWrong = H.checks({checks: [{name: 'alerts', status: 'warn', detail: 'no alert can be sent until this is corrected: x'}]});
assert.equal(chipWrong.text, '0 of 1'); assert.equal(chipWrong.tone, 'warn');
// Stale or pending checks never read as fine, setup gaps or not.
assert.equal(fullVerdict({...onlySetup, stale: [{section: 'health', reason: 'Not refreshed.'}]}).text, 'Checks delayed');
assert.equal(H.verdict([], {state: 'pending'}, 2).text, 'Checking…');
// The checks chip's tooltip uses the same "needs a look" words when a detail has nothing plain left.
assert.match(H.checks({checks: [{name: 'x', status: 'warn', detail: 'Run `sudo boxmunge-server fix`.'}]}).tip, /^X: Needs a look: the health report has the details\.$/);

// Stopped projects: dash and flat line unless containers still run
assert.equal(H.usage('paused', 0).show, false); assert.equal(H.usage('quarantined', null).show, false);
assert.equal(H.usage('ok', 0).show, false); assert.equal(H.usage('ok', 2).show, true); assert.equal(H.usage('ok', 2).tip, '');
const pausedRunning = H.usage('paused', 1);
assert.equal(pausedRunning.show, true); assert.equal(pausedRunning.tip, 'Paused, but 1 container is still running.');
// Staging up: its own line; with production down the row says so, never "No containers are running".
const onlyStaging = H.usage('ok', 0, 1);
assert.equal(onlyStaging.show, false); assert.equal(onlyStaging.staging, true); assert.equal(onlyStaging.tip, 'Staging is running; production is not.');
assert.equal(H.usage('ok', 2, 1).tip, 'Staging is running too.'); assert.equal(H.usage('ok', 2).staging, false);

// Shared rate unit
assert.deepEqual({...H.rateUnit(198905)}, {d: 1000, u: 'KB/s'});
assert.deepEqual({...H.rateUnit(3.5e6)}, {d: 1e6, u: 'MB/s'});
// Firewall line
const src = (p24, pm, iv, cov = 86400) => ({packets_24h: p24, per_min: pm, interval_s: iv, covered_s: cov});
const fwl = H.firewall({firewall: {ufw: src(1200, 2.5, 300), crowdsec: src(34, 0.2, 300), unavailable: []}});
assert.equal(fwl.state, 'ok'); assert.equal(fwl.text, 'Firewall drops: 1.2k in 24 h \u00b7 2.7/min now');
assert.match(fwl.tip, /UFW 1,?200 in 24 h/); assert.match(fwl.tip, /default deny/); assert.match(fwl.tip, /banned addresses/); assert.match(fwl.tip, /INPUT and FORWARD policy/); assert.doesNotMatch(fwl.tip, /not counted/);
assert.match(H.firewall({firewall: {ufw: src(5, 1, 600), crowdsec: src(0, 0, 600), unavailable: []}}).text, /in the last 10 min$/);
const fwAt = (iv, pm) => H.firewall({firewall: {ufw: src(52, pm, iv), crowdsec: src(0, 0, iv), unavailable: []}}).text;
assert.equal(fwAt(4, 10), 'Firewall drops: 52 in 24 h');
assert.equal(fwAt(59, 10), 'Firewall drops: 52 in 24 h');
assert.equal(fwAt(60, 2), 'Firewall drops: 52 in 24 h \u00b7 2.0/min in the last 1 min');
assert.equal(fwAt(301, 1.8), 'Firewall drops: 52 in 24 h \u00b7 1.8/min now');
assert.match(H.firewall({firewall: {ufw: src(5, 1, 300, 3000), crowdsec: src(0, 0, 300), unavailable: []}}).tip, /less than a day/);
const half = H.firewall({firewall: {ufw: src(7, 0.1, 300), crowdsec: src(null, null, null, 0), unavailable: [{source: 'crowdsec', reason: 'CrowdSec firewall tables not loaded'}]}});
assert.equal(half.state, 'ok'); assert.match(half.tip, /CrowdSec: CrowdSec's firewall rules are not loaded\./);
const none = H.firewall({firewall: {ufw: src(null, null, null, 0), crowdsec: src(null, null, null, 0), unavailable: [{source: 'ufw', reason: 'UFW not active'}, {source: 'crowdsec', reason: 'firewall record stale'}]}});
assert.equal(none.state, 'off'); assert.equal(none.text, 'Firewall drops: \u2013'); assert.match(none.tip, /UFW: UFW is not active\. CrowdSec: The counts have not been refreshed/);
assert.equal(H.firewall({}), null);

console.log('Starter home: verdict, checks, traffic, shield and activity summaries hold, including unavailable answers');
// A young box's first backup and scan are pending: set-up items with owner sentences, not needs.
{
  const snap = snapWith([{name: 'backup-freshness', status: 'warn', detail: 'waiting for the first backup tonight: shop'},
    {name: 'cve-scan', status: 'warn', detail: 'waiting for the first scan tonight: shop'}]);
  assert.deepEqual(W.setup(snap).map(g => [g.title, g.why]), [['Backup freshness', 'Waiting for the first backup tonight.'], ['CVE scan', 'Waiting for the first CVE scan tonight.']]);
  assert.equal(W.needs(snap).length, 0);
  assert.match(W.checkDetail('cve-scan', 'unprotected by CVE quarantine until scanned -- shop: never scanned (the nightly scan records it)'), /^A project has not been scanned yet/);
}
