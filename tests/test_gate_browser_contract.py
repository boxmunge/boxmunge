# SPDX-License-Identifier: Apache-2.0
"""Gate approval windows keep their identity and a deliberate reading delay."""
import subprocess


def test_window_binding_and_reading_delay():
    script = r'''
const vm = require('node:vm'), fs = require('node:fs'), assert = require('node:assert/strict');
const source = fs.readFileSync('gate/static/gate.js', 'utf8');
const saved = new Map();
async function page(identifier) {
  const elements = new Map(), timers = [], calls = [];
  const get = id => { if (!elements.has(id)) elements.set(id, {addEventListener(){}}); return elements.get(id); };
  const context = {document: {getElementById: get}, location: {pathname:'/approve/'+identifier},
    sessionStorage:{getItem:key=>saved.get(key), setItem:(key,value)=>saved.set(key,value)},
    fetch:async path => { calls.push(path); return {ok:true,json:async()=>path==='/api/context' ? {csrf:'x',hosts:[]} : {id:identifier,plan:'Action plan',publicKey:{}}}; },
    setTimeout:(fn,ms)=>{timers.push({fn,ms});}, URLSearchParams, Uint8Array, console};
  vm.runInNewContext(source, context);
  await new Promise(setImmediate);
  return {get,timers,calls};
}
(async()=>{
  const first = await page('first');
  assert.equal(first.get('continue').disabled,true);
  assert.equal(first.get('plan').textContent,'Action plan');
  assert.equal(first.timers[0].ms,1500);
  first.timers[0].fn(); await new Promise(setImmediate);
  assert.equal(first.get('continue').disabled,false);
  const different = await page('second');
  assert.equal(different.get('continue').disabled,true);
  assert.match(different.get('message').textContent,/different action/);
  assert.equal(different.calls.includes('/api/approval.options'),false);
  const same = await page('first');
  assert.equal(same.get('continue').disabled,true);
  assert.equal(same.timers[0].ms,1500);
  assert.equal(source.includes('window.opener'),false);
})().catch(error=>{console.error(error);process.exitCode=1});
'''
    result = subprocess.run(["node", "-e", script], text=True, capture_output=True, timeout=10)
    assert result.returncode == 0, result.stdout + result.stderr


def test_approval_without_return_closes_a_popup_or_links_back():
    script = r'''
const vm = require('node:vm'), fs = require('node:fs'), assert = require('node:assert/strict');
const source = fs.readFileSync('gate/static/gate.js', 'utf8');
function page(closes) {
  const elements = new Map(), timers = [];
  const get = id => { if (!elements.has(id)) elements.set(id, {addEventListener(){}, replaceChildren(...parts) { this.parts = parts; }}); return elements.get(id); };
  const win = {closed: false, close() { if (closes) this.closed = true; }};
  const context = {document: {getElementById: get, createElement: () => ({})}, location: {pathname: '/approve/x'},
    sessionStorage: {getItem() {}, setItem() {}}, fetch: async () => ({ok: true, json: async () => ({})}),
    setTimeout: fn => timers.push(fn), URLSearchParams, Uint8Array, console, window: win};
  vm.runInNewContext(source, context);
  return {context, get, timers, win};
}
// Opened by script: the window closes and nothing else is shown.
let p = page(true); p.context.approvedWithoutReturn('https://ui.example.com/'); p.timers.at(-1)();
assert.equal(p.win.closed, true); assert.equal(p.get('message').parts, undefined);
// Same tab: close() does nothing, so the page links back to the dashboard.
p = page(false); p.context.approvedWithoutReturn('https://ui.example.com/'); p.timers.at(-1)();
assert.equal(p.get('message').parts[0], 'Approved. ');
assert.equal(p.get('message').parts[1].href, 'https://ui.example.com/');
assert.equal(p.get('message').parts[2], ' to see the result.');
// An unusable dashboard address gets words, not a link.
p = page(false); p.context.approvedWithoutReturn('javascript:alert(1)'); p.timers.at(-1)();
assert.equal(p.get('message').textContent, 'Approved. Go back to your dashboard to see the result.');
'''
    result = subprocess.run(["node", "-e", script], text=True, capture_output=True, timeout=10)
    assert result.returncode == 0, result.stdout + result.stderr


_LOGIN_HARNESS = r'''
const vm = require('node:vm'), fs = require('node:fs'), assert = require('node:assert/strict');
const source = fs.readFileSync('gate/static/gate.js', 'utf8');
const b64 = 'A'.repeat(43);
function page(completions, reject) {
  const elements = new Map(), timers = [], calls = [], prompts = [], navigated = [];
  const get = id => { if (!elements.has(id)) elements.set(id, {listeners: {}, addEventListener(n, f) { this.listeners[n] = f; }}); return elements.get(id); };
  const context = {document: {getElementById: get}, location: {pathname: '/login', search: '?host=ui.example.com&nonce_hash=' + '0'.repeat(64), replace: u => navigated.push(u)},
    sessionStorage: {getItem() {}, setItem() {}},
    navigator: {credentials: {get: async o => { prompts.push(o); if (reject) throw new Error('NotAllowedError: internal detail'); return {rawId: new Uint8Array(1).buffer,
      response: {clientDataJSON: new Uint8Array(1).buffer, authenticatorData: new Uint8Array(1).buffer, signature: new Uint8Array(1).buffer}}; }}},
    fetch: async (path) => { calls.push(path);
      if (path === '/api/context') return {ok: true, json: async () => ({csrf: 'x', hosts: ['ui.example.com']})};
      if (path === '/api/login.start') return {ok: true, json: async () => ({id: 'tok' + calls.length, publicKey: {challenge: b64, allowCredentials: [{type: 'public-key', id: b64}]}})};
      const next = completions.shift(); return {ok: next.ok, json: async () => next.body}; },
    setTimeout: (fn, ms) => timers.push({fn, ms}), URLSearchParams, Uint8Array, atob, btoa, console};
  vm.runInNewContext(source, context);
  return {get, timers, calls, prompts, navigated};
}
async function settle() { for (let i = 0; i < 5; i++) await new Promise(setImmediate); }
async function open(completions, reject) {
  const p = page(completions, reject); await settle(); p.timers[0].fn(); await settle(); return p;
}
'''


def run_node(body):
    result = subprocess.run(["node", "-e", _LOGIN_HARNESS + "(async()=>{" + body + "})().catch(e=>{console.error(e);process.exitCode=1})"],
                            text=True, capture_output=True, timeout=10)
    assert result.returncode == 0, result.stdout + result.stderr


def test_login_challenge_is_fetched_on_click_not_at_page_load():
    run_node(r'''
const p = await open([{ok: true, body: {code: 'c1'}}]);
assert.equal(p.calls.includes('/api/login.start'), false);
await p.get('continue').listeners.click(); await settle();
assert.deepEqual(p.calls.filter(c => c.includes('login')), ['/api/login.start', '/api/login.complete']);
assert.match(p.navigated[0], /code=c1/);
''')


def test_login_expired_challenge_restarts_once_then_stops():
    run_node(r'''
const expired = {ok: false, body: {error: 'Login challenge expired; start again.', code: 'challenge_expired'}};
let p = await open([expired, {ok: true, body: {code: 'c2'}}]);
await p.get('continue').listeners.click(); await settle();
assert.equal(p.calls.filter(c => c === '/api/login.start').length, 2);
assert.equal(p.prompts.length, 2);
assert.match(p.navigated[0], /code=c2/);
p = await open([expired, expired]);
await p.get('continue').listeners.click(); await settle();
assert.equal(p.calls.filter(c => c === '/api/login.start').length, 2);
assert.equal(p.navigated.length, 0);
assert.equal(p.get('continue').disabled, false);
''')


def test_login_other_failures_show_a_short_plain_message_without_retrying():
    run_node(r'''
let p = await open([{ok: false, body: {error: 'Passkey signature is invalid; start a new ceremony.'}}]);
await p.get('continue').listeners.click(); await settle();
assert.equal(p.calls.filter(c => c === '/api/login.start').length, 1);
assert.equal(p.get('message').textContent, 'Passkey signature is invalid; start a new ceremony.');
assert.equal(p.get('continue').disabled, false);
p = await open([], true);
await p.get('continue').listeners.click(); await settle();
assert.equal(p.get('message').textContent, 'Sign-in did not complete. Try again.');
assert.equal(p.get('continue').disabled, false);
''')


def test_sign_in_page_gives_no_operational_hints():
    html = open("gate/static/index.html").read()
    assert "ui passkeys" not in html and "SSH" not in html
