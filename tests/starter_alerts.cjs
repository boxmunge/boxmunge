/* SPDX-License-Identifier: Apache-2.0 */
// Settings → Alerts (alerts.js): channel states, params and markup, run under node:vm without a DOM.
'use strict';
const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
const noop = () => {};
const sandbox = {console, Intl, Date, URLSearchParams, setTimeout, clearTimeout, performance,
  location: {hash: '', search: ''}, addEventListener: noop,
  document: {addEventListener: noop, documentElement: {dataset: {}}},
  localStorage: {getItem: () => null, setItem: noop}};
sandbox.window = sandbox;
vm.createContext(sandbox);
for (const f of ['core.js', 'store.js', 'strings.js', 'alerts.js'])
  vm.runInContext(fs.readFileSync('plugins/dashboard-starter/' + f, 'utf8'), sandbox, {filename: f});
const A = sandbox.BM.alerts, L = A.logic;
const plain = v => JSON.parse(JSON.stringify(v));
const now = Date.parse('2026-12-19T12:00:00Z');

// channel state in a few words; reasons and fixes go to the tooltip
assert.equal(L.channelLine({last: null}, now).text, 'No alert yet');
assert.equal(L.channelLine({last: null}, now).tone, 'stale');
let s = L.channelLine({last: {at: '2026-12-19T09:00:00Z', ok: true, reason: null, retry_after: null}}, now);
assert.equal(s.text, 'Delivered 3 h ago'); assert.equal(s.tone, 'ok');
s = L.channelLine({last: {at: '2026-12-19T11:00:00Z', ok: false, reason: 'https://discord.com: HTTP 401', retry_after: null}}, now);
assert.match(s.text, /^Failed /); assert.equal(s.tone, 'danger'); assert.equal(s.tip, 'https://discord.com: HTTP 401');
s = L.channelLine({last: {at: '2026-12-19T11:59:00Z', ok: false, reason: 'HTTP 429', retry_after: '2026-12-19T12:30:00Z'}}, now);
assert.match(s.text, /^Paused until /); assert.equal(s.tone, 'warn');
s = L.channelLine({last: null, last_problem: 'status unreadable: remove /x/tg.json'}, now);
assert.equal(s.text, 'Check needed'); assert.equal(s.tip, 'status unreadable: remove /x/tg.json');
assert.equal(L.summary({channels: []}).text, 'Off');
assert.equal(L.summary({channels: [{}]}), null);

// where a channel sends: never a secret beyond the masked last four the server gives
assert.equal(L.where({type: 'ntfy', target: 'https://ntfy.sh'}), 'ntfy.sh');
assert.equal(L.where({type: 'telegram', target: '-100123'}), '-100123');
assert.equal(L.where({type: 'pushover', target: null, secrets: {user_key: '****wxyz'}}), '****wxyz');

// params: trimmed, only the type's fields, optional empties left out, toggles true or absent
assert.deepEqual(plain(L.channelParams('ntfy', {name: ' phone ', topic: ' t0pic ', server: '', token: '', allow_private: false})),
  {name: 'phone', type: 'ntfy', topic: 't0pic'});
assert.deepEqual(plain(L.channelParams('webhook', {name: 'hook', webhook_url: 'https://h.example/x', hmac_secret: '', allow_private: true, topic: 'stray'})),
  {name: 'hook', type: 'webhook', webhook_url: 'https://h.example/x', allow_private: true});
assert.deepEqual(plain(L.channelParams('telegram', {name: 'tg', bot_token: '1:a', chat_id: ' -100 '})),
  {name: 'tg', type: 'telegram', bot_token: '1:a', chat_id: '-100'});
assert.throws(() => L.channelParams('telegram', {name: 'tg', bot_token: '1:a', chat_id: ''}), /Chat ID/);
assert.throws(() => L.channelParams('discord', {name: 'Bad Name', webhook_url: 'x'}), /Name/);
assert.throws(() => L.channelParams('slack', {name: 'pushover', webhook_url: 'x'}), /pushover/);
assert.throws(() => L.channelParams('pushover', {name: 'x'}), /type/);

// the list: one row per channel with icon actions; Pushover keeps its own form and clear
const settings = {alerts: {configured: true}, broken: [{name: 'bad', problem: 'webhook_url must use https'}], channels: [
  {name: 'pushover', type: 'pushover', target: null, allow_private: false, last: null, last_problem: null, secrets: {user_key: '****wxyz', app_token: '****nyUi'}},
  {name: 'phone', type: 'ntfy', target: 'https://ntfy.sh', allow_private: false, last: null, last_problem: null, secrets: {topic: '****9x2k'}},
  {name: '<x>', type: 'discord', target: 'https://discord.com', allow_private: false, last: null, last_problem: 'status unreadable', secrets: {webhook_url: 'https://discord.com ****AbCd'}}]};
const html = A.listMarkup(settings, now);
assert.match(html, /data-test-chan="phone"/); assert.match(html, /data-edit-chan="phone"/); assert.match(html, /data-clear-chan="phone"/);
assert.match(html, /data-edit="alerts"/); assert.match(html, /data-clear="alerts"/);
assert.match(html, /data-add-chan/); assert.match(html, /data-test-alerts/);
assert.match(html, /Not used/); assert.doesNotMatch(html, /data-clear-chan="bad"/);
assert.doesNotMatch(html, /<x>/, 'names are escaped');
assert.doesNotMatch(html, /9x2k|AbCd/, 'masked secrets are not shown in the list');
assert.match(html, /aria-label="Remove phone"/);
assert.match(A.listMarkup({channels: [], broken: []}, now), />Off</);
assert.doesNotMatch(A.listMarkup({channels: [settings.channels[1]], broken: []}, now), /data-test-alerts/, 'Test all needs two channels');

// the form: secrets always empty, a change keeps the name and the non-secret values
let form = A.formMarkup('ntfy', null, true);
assert.match(form, /data-chan-type="telegram"/); assert.doesNotMatch(form, /data-chan-type="pushover"/);
assert.match(form, /name="topic" value=""[^>]*type="password"/);
assert.match(form, /name="name" value="ntfy"/);
assert.match(A.formMarkup('ntfy', null, false), /data-chan-type="pushover"/);
// a change keeps the server whole (port and path), not the list's short target
form = A.formMarkup('ntfy', {...settings.channels[1], target: 'https://ntfy.example.com', server: 'https://ntfy.example.com:8443/ntfy', allow_private: true}, true);
assert.doesNotMatch(form, /data-chan-type/); assert.match(form, /name="name" value="phone"[^>]*readonly/);
assert.match(form, /name="server" value="https:\/\/ntfy.example.com:8443\/ntfy"/); assert.match(form, /name="allow_private" checked/);
assert.doesNotMatch(form, /9x2k/);
assert.match(A.formMarkup('telegram', {name: 'tg', type: 'telegram', target: 'ignored', chat_id: '-100123'}, true), /name="chat_id" value="-100123"/);
console.log('starter_alerts: ok');
