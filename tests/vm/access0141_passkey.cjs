// SPDX-License-Identifier: Apache-2.0
/* One passkey ceremony on the VM's gate, in headless Chrome over CDP pipes.
 *
 *   node access0141_passkey.cjs STATE_DIR ORIGINS_JSON STEP...
 *
 * STATE_DIR holds the virtual authenticator's credentials (0600) and the
 * browser profile. ORIGINS_JSON maps host names to 127.0.0.1:port. Steps:
 *   enroll=URL            create a passkey at an enrolment link
 *   visit=URL             sign in when asked, print the page's text
 *   approvals=URL         open the Approvals page, print its requests
 *   approve=ID deny=ID    press that button of the request with this id
 *   approve-first         press the first enabled approve button
 *   pause=PATH            print READY and wait until PATH exists
 *   reload-text           print the text now on the page
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const {spawn} = require('node:child_process');

const [stateDir, origins, ...steps] = process.argv.slice(2);
const chromeBin = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
fs.mkdirSync(stateDir, {recursive: true, mode: 0o700});
const saved = path.join(stateDir, 'credentials.json');
const rules = Object.entries(JSON.parse(origins)).map(([h, to]) => `MAP ${h} ${to}`).join(', ');
const chrome = spawn(chromeBin, ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
  '--disable-background-networking', '--disable-component-update', '--disable-sync', '--disable-breakpad',
  '--disable-crash-reporter', '--no-proxy-server', '--ignore-certificate-errors', '--remote-debugging-pipe',
  `--user-data-dir=${path.join(stateDir, 'profile')}`, `--disk-cache-dir=${path.join(stateDir, 'cache')}`,
  `--host-resolver-rules=${rules}`], {stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe']});
const nap = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const waiting = new Map();
let sequence = 0, buffer = '', session, authenticator;
chrome.stdio[4].on('data', (chunk) => {
  buffer += chunk;
  for (let end; (end = buffer.indexOf('\0')) >= 0;) {
    const message = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    const reply = waiting.get(message.id);
    if (!reply) continue;
    waiting.delete(message.id);
    message.error ? reply.reject(new Error(message.error.message)) : reply.resolve(message.result);
  }
});
chrome.on('exit', () => { for (const reply of waiting.values()) reply.reject(new Error('Chrome exited')); });
function command(method, params = {}, inSession = true) {
  return new Promise((resolve, reject) => {
    const id = ++sequence;
    waiting.set(id, {resolve, reject});
    setTimeout(() => { if (waiting.delete(id)) reject(new Error(`no answer to ${method}`)); }, 30000).unref();
    chrome.stdio[3].write(JSON.stringify({id, method, params, ...(inSession ? {sessionId: session} : {})}) + '\0');
  });
}
async function evaluate(expression) {
  const {result, exceptionDetails} = await command('Runtime.evaluate',
    {expression, awaitPromise: true, returnByValue: true, userGesture: true});
  if (exceptionDetails) throw new Error(exceptionDetails.exception?.description || exceptionDetails.text);
  return result.value;
}
async function until(expression, what, limit = 40000) {
  for (const deadline = Date.now() + limit; Date.now() < deadline; await nap(250)) {
    const value = await evaluate(expression).catch(() => undefined);
    if (value) return value;
  }
  throw new Error(`${what} did not happen; the page says: ${await text().catch(() => 'nothing')}`);
}
const text = () => evaluate('location.host + location.pathname + "\\n" + document.body.innerText');
const go = async (url) => { await command('Page.navigate', {url}); await nap(700); };
const READY = '(() => { const b = document.querySelector("#continue"); return b && !b.disabled && !b.hidden; })()';
const SAID = 'document.querySelector("#message")?.textContent';
const press = (selector) => evaluate(`document.querySelector(${JSON.stringify(selector)}).click()`);
async function store() {
  const {credentials} = await command('WebAuthn.getCredentials', {authenticatorId: authenticator});
  fs.writeFileSync(saved, JSON.stringify(credentials), {mode: 0o600});
}
async function decide(label, id) {
  const find = `[...document.querySelectorAll("#requests article")].filter((a) => ${id
    ? `a.querySelector("h2").textContent.includes(${JSON.stringify(id)})` : 'true'})`
    + `.flatMap((a) => [...a.querySelectorAll("button")]).find((b) => b.textContent.startsWith(${JSON.stringify(label)}))`;
  await until(`(() => { const b = ${find}; return b && !b.disabled; })()`, `an enabled "${label}" button for ${id || 'a request'}`);
  await evaluate(`${find}.click()`);
  await until(SAID, 'an answer');
  console.log(await text()); await store();
}
async function step(raw) {
  const cut = raw.indexOf('=');
  const [name, value] = cut < 0 ? [raw, ''] : [raw.slice(0, cut), raw.slice(cut + 1)];
  if (name === 'enroll') {
    await go(value); await until(READY, 'the enrolment button'); await press('#continue');
    await until(SAID, 'an answer'); console.log(await text()); await store();
  } else if (name === 'visit') {
    await go(value);
    if (await until(`${READY} ? "gate" : !document.querySelector("#continue") && document.body.innerText && "page"`,
      'a page') === 'gate') {
      await press('#continue');
      await until(`location.host === ${JSON.stringify(new URL(value).host)} && document.body.innerText || ${SAID}`, 'a sign-in');
      if (!await evaluate(`location.href === ${JSON.stringify(value)}`)) await go(value);  // sign-in lands on the front page
    }
    console.log(await text()); await store();
  } else if (name === 'approvals') {
    await go(value); await until(READY, 'the open button'); await press('#continue');
    await until(`document.querySelector("#continue").hidden || ${SAID}`, 'the list'); console.log(await text()); await store();
  } else if (name === 'approve') await decide('Approve', value);
  else if (name === 'approve-first') await decide('Approve', '');
  else if (name === 'deny') await decide('Deny', value);
  else if (name === 'reload-text') console.log(await text());
  else if (name === 'pause') {
    console.log('READY');
    while (!fs.existsSync(value)) await nap(200);
  } else throw new Error(`unknown step ${name}`);
}
async function main() {
  const {targetId} = await command('Target.createTarget', {url: 'about:blank'}, false);
  ({sessionId: session} = await command('Target.attachToTarget', {targetId, flatten: true}, false));
  for (const domain of ['Page', 'Runtime', 'WebAuthn']) await command(`${domain}.enable`);
  ({authenticatorId: authenticator} = await command('WebAuthn.addVirtualAuthenticator', {options: {
    protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
    isUserVerified: true, automaticPresenceSimulation: true}}));
  const known = fs.existsSync(saved) ? JSON.parse(fs.readFileSync(saved, 'utf8')) : [];
  for (const credential of known) await command('WebAuthn.addCredential', {authenticatorId: authenticator, credential});
  for (const raw of steps) await step(raw);
}
main().catch((error) => { console.error(`FAILED: ${error.message}`); process.exitCode = 1; }).finally(async () => {
  await command('Browser.close', {}, false).catch(() => {});
  chrome.kill('SIGTERM');
  setTimeout(() => chrome.kill('SIGKILL'), 3000).unref();
});
