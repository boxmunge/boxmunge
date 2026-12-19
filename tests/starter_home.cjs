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
assert.deepEqual({...H.verdict([])}, {text: 'All fine', tone: 'ok', icon: 'ok'});
assert.equal(H.verdict([{tone: 'warn'}]).text, '1 thing needs you');
const two = H.verdict([{tone: 'warn'}, {tone: 'danger'}]);
assert.equal(two.text, '2 things need you'); assert.equal(two.tone, 'danger');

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
assert.match(failed.sub, /connection refused/);
const ok = H.jobLine({action: 'project.deploy', project: 'shop', state: 'succeeded', result: {release: 'r1'}, finished_at: 'f', created_at: 'c'});
assert.equal(ok.sub, ''); assert.equal(ok.at, 'f'); assert.equal(ok.tone, 'ok');

// Shared rate unit
assert.deepEqual({...H.rateUnit(198905)}, {d: 1000, u: 'KB/s'});
assert.deepEqual({...H.rateUnit(3.5e6)}, {d: 1e6, u: 'MB/s'});
console.log('Starter home: verdict, checks, traffic, shield and activity summaries hold, including unavailable answers');
