# SPDX-License-Identifier: Apache-2.0
"""The Approvals page in a browser's stead: what goes in as text, and what each button sends."""
import subprocess

_HARNESS = r'''
const vm = require('node:vm'), fs = require('node:fs'), assert = require('node:assert/strict');
const source = fs.readFileSync('gate/static/gate.js', 'utf8'), b64 = 'A'.repeat(43);
const element = tag => ({tag, children: [], listeners: {}, className: '', textContent: '',
  append(...parts) { this.children.push(...parts); }, replaceChildren(...parts) { this.children = parts; },
  addEventListener(name, fn) { this.listeners[name] = fn; }});
const all = (node, tag) => node.children.flatMap(c => [...(c.tag === tag ? [c] : []), ...all(c, tag)]);
async function settle() { for (let i = 0; i < 20; i++) await new Promise(setImmediate); }
const EVIL = '<img src=x onerror=alert(1)> Approved';
const request = {id: 'rq_1', hash: 'h1', revision: 'r1', refusal: null, lines: [
  {name: 'Who asks', text: 'ci agent', quoted: false}, {name: 'Reason', text: EVIL, quoted: true}]};
async function open(replies) {
  const elements = new Map(), timers = [], sent = [];
  const get = id => { if (!elements.has(id)) elements.set(id, element(id)); return elements.get(id); };
  const options = id => ({id, publicKey: {challenge: b64, allowCredentials: [{type: 'public-key', id: b64}]}});
  const answers = {'/api/context': {csrf: 'x', hosts: []}, '/api/access.open.start': options('c1'),
    '/api/access.approve.options': options('c2'), ...replies};
  const one = new Uint8Array(1).buffer;
  const context = {document: {getElementById: get, createElement: element}, location: {pathname: '/approvals', search: ''},
    sessionStorage: {getItem() { throw new Error('storage'); }, setItem() { throw new Error('storage'); }},
    crypto: require('node:crypto').webcrypto, URLSearchParams, Uint8Array, atob, btoa, console,
    navigator: {credentials: {get: async () => ({rawId: one, response: {clientDataJSON: one, authenticatorData: one, signature: one}})}},
    fetch: async (path, init) => { sent.push([path, init.body && JSON.parse(init.body)]);
      const body = answers[path]; return {ok: !body.error, json: async () => body}; },
    setTimeout: (fn, ms) => timers.push({fn, ms})};
  vm.runInNewContext(source, context); await settle();
  assert.equal(sent.length, 1);                       // nothing is asked of the box before the owner acts
  timers.shift().fn(); await settle();
  await get('continue').listeners.click(); await settle();
  return {get, timers, sent, buttons: () => all(get('requests'), 'button')};
}
'''


def run_node(body):
    script = _HARNESS + "(async()=>{" + body + "})().catch(e=>{console.error(e);process.exitCode=1})"
    result = subprocess.run(["node", "-e", script], text=True, capture_output=True, timeout=10)
    assert result.returncode == 0, result.stdout + result.stderr


def test_a_request_is_shown_as_text_and_its_authors_words_are_marked():
    run_node(r'''
const p = await open({'/api/access.open.complete': {view: 'v1', requests: [request]}});
const words = all(p.get('requests'), 'dd');
assert.deepEqual(words.map(d => [d.textContent, d.className]), [['ci agent', ''], [EVIL, 'bm-quoted']]);
assert.equal(all(p.get('requests'), 'img').length, 0);
assert.equal(source.includes('innerHTML') || source.includes('insertAdjacentHTML'), false);
''')


def test_buttons_wait_and_approve_sends_exactly_what_was_shown():
    run_node(r'''
const p = await open({'/api/access.open.complete': {view: 'v1', requests: [request]},
  '/api/access.approve.complete': {state: 'used', problem: null, requests: []}});
const [approve, deny] = p.buttons();
assert.deepEqual([approve.disabled, deny.disabled, p.timers.at(-1).ms], [true, true, 1500]);
p.timers.at(-1).fn();
assert.deepEqual([approve.disabled, deny.disabled], [false, false]);
approve.listeners.click();
assert.deepEqual([approve.disabled, deny.disabled], [true, true]);
await settle();
const [options, complete] = p.sent.slice(-2);
assert.deepEqual(options, ['/api/access.approve.options', {view: 'v1', id: 'rq_1', hash: 'h1', revision: 'r1'}]);
assert.equal(complete[1].id, 'c2'); assert.equal(complete[1].view, 'v1');
assert.match(p.get('message').textContent, /^Approved/);
assert.match(p.get('intro').textContent, /Nobody is waiting/);
''')


def test_a_refused_step_is_not_reported_as_done():
    run_node(r'''
const p = await open({'/api/access.open.complete': {view: 'v1', requests: [request]},
  '/api/access.approve.options': {error: 'The request changed since it was shown.'}});
p.timers.at(-1).fn(); p.buttons()[0].listeners.click(); await settle();
assert.match(p.get('message').textContent, /changed since it was shown. Reload/);
assert.equal(p.buttons()[0].disabled, true);
''')


def test_a_request_that_cannot_be_approved_has_only_deny():
    run_node(r'''
const p = await open({'/api/access.open.complete': {view: 'v1', requests: [{...request, refusal: 'no such project'}]},
  '/api/access.deny': {requests: []}});
assert.deepEqual(p.buttons().map(b => b.textContent), ['Deny']);
p.timers.at(-1).fn(); p.buttons()[0].listeners.click(); await settle();
assert.deepEqual(p.sent.at(-1), ['/api/access.deny', {view: 'v1', id: 'rq_1', hash: 'h1', revision: 'r1'}]);
''')
