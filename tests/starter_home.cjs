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
assert.equal(W0.needs(snapWith([{name: 'backups', status: 'warn', detail: 'x'}]))[0].title, 'Backups needs attention');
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
const gate = W.needs(snapWith([{name: 'platform-updates', status: 'warn', detail: PRERELEASE}, {name: 'crowdsec', status: 'warn', detail: CROWDSEC},
  {name: 'alerts', status: 'warn', detail: ALERTS}]));
assert.deepEqual(Array.from(gate, n => n.why), [
  'This box runs the test version 0.13.5-rc.4, so it gets no automatic updates, security fixes included, until it moves to a final release.',
  'The shield is not running, so nothing detects attacks.',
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
assert.equal(W.checkDetail('alerts', 'Pushover configured (`test-alert` confirms delivery)'), 'Pushover configured.');
assert.equal(W.checkDetail('alerts', 'no alert can be sent until this is corrected: pushover: not a mapping'), "Alerts can't be sent because a setting is wrong: check them in Settings.");
assert.equal(W.checkDetail('x', 'The cert is fine. It renews in 20 days. Nothing to do.'), 'The cert is fine. It renews in 20 days.');

// Stopped projects: dash and flat line unless containers still run
assert.equal(H.usage('paused', 0).show, false); assert.equal(H.usage('quarantined', null).show, false);
assert.equal(H.usage('ok', 0).show, false); assert.equal(H.usage('ok', 2).show, true); assert.equal(H.usage('ok', 2).tip, '');
const pausedRunning = H.usage('paused', 1);
assert.equal(pausedRunning.show, true); assert.equal(pausedRunning.tip, 'Paused, but 1 container is still running.');

// Shared rate unit
assert.deepEqual({...H.rateUnit(198905)}, {d: 1000, u: 'KB/s'});
assert.deepEqual({...H.rateUnit(3.5e6)}, {d: 1e6, u: 'MB/s'});
// Firewall line
const src = (p24, pm, iv, cov = 86400) => ({packets_24h: p24, per_min: pm, interval_s: iv, covered_s: cov});
const fwl = H.firewall({firewall: {ufw: src(1200, 2.5, 300), crowdsec: src(34, 0.2, 300), unavailable: []}});
assert.equal(fwl.state, 'ok'); assert.equal(fwl.text, 'Firewall drops: 1.2k in 24 h \u00b7 2.7/min now');
assert.match(fwl.tip, /UFW 1,?200 in 24 h/); assert.match(fwl.tip, /default deny/); assert.match(fwl.tip, /banned addresses/); assert.match(fwl.tip, /INPUT and FORWARD policy/); assert.doesNotMatch(fwl.tip, /not counted/);
assert.match(H.firewall({firewall: {ufw: src(5, 1, 600), crowdsec: src(0, 0, 600), unavailable: []}}).text, /in the last 10 min$/);
assert.match(H.firewall({firewall: {ufw: src(5, 1, 300, 3000), crowdsec: src(0, 0, 300), unavailable: []}}).tip, /less than a day/);
const half = H.firewall({firewall: {ufw: src(7, 0.1, 300), crowdsec: src(null, null, null, 0), unavailable: [{source: 'crowdsec', reason: 'CrowdSec firewall tables not loaded'}]}});
assert.equal(half.state, 'ok'); assert.match(half.tip, /CrowdSec: CrowdSec's firewall rules are not loaded\./);
const none = H.firewall({firewall: {ufw: src(null, null, null, 0), crowdsec: src(null, null, null, 0), unavailable: [{source: 'ufw', reason: 'UFW not active'}, {source: 'crowdsec', reason: 'firewall record stale'}]}});
assert.equal(none.state, 'off'); assert.equal(none.text, 'Firewall drops: \u2013'); assert.match(none.tip, /UFW: UFW is not active\. CrowdSec: The counts have not been refreshed/);
assert.equal(H.firewall({}), null);

console.log('Starter home: verdict, checks, traffic, shield and activity summaries hold, including unavailable answers');
