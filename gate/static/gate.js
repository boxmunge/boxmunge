/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
const $ = (id) => document.getElementById(id);
function decode(value) {
  const text = value.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(text + "=".repeat((4 - text.length % 4) % 4)), (c) => c.charCodeAt(0));
}
function encode(value) {
  return btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
let csrf, options, purpose, identifier, host, token, nonceHash, view;
async function call(operation, params) {
  const response = await fetch("/api/" + operation, {method: "POST", credentials: "same-origin",
    headers: {"Content-Type": "application/json", "X-CSRF-Token": csrf}, body: JSON.stringify(params)});
  const result = await response.json();
  if (!response.ok) throw Object.assign(new Error(result.error || "The gate refused this step. Reload and try again."), {code: result.code, fromGate: true});
  return result;
}
async function prepare() {
  const context = await (await fetch("/api/context", {cache: "no-store"})).json();
  csrf = context.csrf;
  const parts = location.pathname.split("/");
  purpose = parts[1]; identifier = parts[2];
  if (purpose === "login") {
    host = new URLSearchParams(location.search).get("host");
    if (!context.hosts.includes(host)) throw new Error("Choose the login link from an installed dashboard.");
    $("title").textContent = "Sign in to " + host;
    nonceHash = new URLSearchParams(location.search).get("nonce_hash");
    if (!/^[0-9a-f]{64}$/.test(nonceHash || "")) throw new Error("Open the dashboard to start a browser-bound login.");
    // The challenge is fetched when the owner acts: a page left open must not hold a stale one.
  } else if (purpose === "enroll") {
    token = new URLSearchParams(location.hash.slice(1)).get("token");
    history.replaceState(null, "", location.pathname);
    $("title").textContent = "Enroll a passkey";
    $("intro").textContent = "Continue only if you just ran ui enroll over SSH.";
    options = await call("enroll.options", {id: identifier, token});
  } else if (purpose === "approve") {
    const first = sessionStorage.getItem("boxmunge-approval");
    if (first && first !== identifier) throw new Error("This window was redirected to a different action. Close it and start again from your dashboard.");
    sessionStorage.setItem("boxmunge-approval", identifier);
    $("title").textContent = "Confirm this action";
    $("intro").textContent = "Read the action and its target. Continue only if you want this exact change.";
    options = await call("approval.options", {id: identifier});
    $("plan").textContent = options.plan; $("plan").hidden = false;
  } else if (purpose === "approvals") {
    nonceHash = Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, "0")).join("");
    $("title").textContent = "Approvals";
    $("intro").textContent = "See who asks for access to this box, and decide. Open the list with a passkey that may approve.";
    $("continue").textContent = "Open the list";
  } else throw new Error("Unknown passkey page. Open your dashboard's login link.");
}
/* A popup the dashboard opened closes itself; window.close() does nothing in a tab the
   operator opened, so that page links back to the dashboard instead. */
function approvedWithoutReturn(dashboard) {
  window.close();
  setTimeout(() => {
    if (window.closed) return;
    if (!/^https:\/\/[^/]+\/$/.test(dashboard || "")) {
      $("message").textContent = "Approved. Go back to your dashboard to see the result."; return;
    }
    const link = document.createElement("a");
    link.href = dashboard; link.textContent = "Go back to your dashboard";
    $("message").replaceChildren("Approved. ", link, " to see the result.");
  }, 300);
}
$("continue").disabled = true;
prepare().then(() => new Promise((resolve) => setTimeout(resolve, 1500))).then(() => { $("continue").disabled = false; }).catch((error) => { $("message").textContent = error.message; });
async function passkey(options, creating) {
  const publicKey = {...options.publicKey, challenge: decode(options.publicKey.challenge)};
  if (publicKey.allowCredentials) publicKey.allowCredentials = publicKey.allowCredentials.map((c) => ({...c, id: decode(c.id)}));
  if (publicKey.user) publicKey.user = {...publicKey.user, id: decode(publicKey.user.id)};
  const credential = await navigator.credentials[creating ? "create" : "get"]({publicKey});
  const r = credential.response;
  if (creating && !r.getAuthenticatorData) throw new Error("This browser cannot return passkey registration data. Update it and run ui enroll again.");
  const response = {rawId: encode(credential.rawId), clientDataJSON: encode(r.clientDataJSON),
    authenticatorData: encode(creating ? r.getAuthenticatorData() : r.authenticatorData)};
  if (!creating) response.signature = encode(r.signature);
  return response;
}
async function ceremony() {
  const creating = purpose === "enroll";
  if (purpose === "login") options = await call("login.start", {host, nonce_hash: nonceHash});
  if (purpose === "approvals") {
    options = await call("access.open.start", {nonce_hash: nonceHash});
    return call("access.open.complete", {id: options.id, nonce_hash: nonceHash, response: await passkey(options, false)});
  }
  const response = await passkey(options, creating);
  return call((purpose === "approve" ? "approval" : purpose) + ".complete",
    {id: options.id, response, ...(creating ? {token} : purpose === "login" ? {host, nonce_hash: nonceHash} : {})});
}
/* The Approvals page. Every value from a request goes in as text, and text its author
   chose sits in its own marked box. The view key stays in this page's memory. */
function element(tag, text, className) {
  const made = document.createElement(tag);
  if (text) made.textContent = text;
  if (className) made.className = className;
  return made;
}
function showRequests(requests) {
  const list = $("requests"), buttons = [];
  $("continue").hidden = true; list.hidden = false;
  $("intro").textContent = requests.length ? "Read who asks and what changes. Text in a box was written by the one who asks." : "Nobody is waiting for access.";
  list.replaceChildren(...requests.map((request) => {
    const item = element("article", "", "bm-request"), facts = element("dl");
    for (const line of request.lines) facts.append(element("dt", line.name), element("dd", line.text, line.quoted ? "bm-quoted" : ""));
    item.append(element("h2", "Request " + request.id), facts);
    if (request.refusal) item.append(element("p", "This cannot be approved: " + request.refusal));
    const shown = {view, id: request.id, hash: request.hash, revision: request.revision};
    const add = (label, className, step, done) => {
      const button = element("button", label, className);
      button.type = "button"; button.disabled = true; buttons.push(button); item.append(button);
      button.addEventListener("click", () => decide(buttons, () => step(shown), done));
    };
    if (!request.refusal) add("Approve with passkey", "bm-btn", async (bound) => {
      const started = await call("access.approve.options", bound);
      return call("access.approve.complete", {view, id: started.id, response: await passkey(started, false)});
    }, "Approved. The change is made.");
    add("Deny", "bm-btn bm-quiet", (bound) => call("access.deny", bound), "Denied. Nothing changed.");
    return item;
  }));
  setTimeout(() => { for (const button of buttons) button.disabled = false; }, 1500);
}
async function decide(buttons, step, done) {
  for (const button of buttons) button.disabled = true;
  $("message").textContent = "";
  try {
    const result = await step();
    showRequests(result.requests);
    $("message").textContent = result.problem ? done + " " + result.problem : done;
  } catch (error) { $("message").textContent = error.message + " Reload this page to see the requests as they are now."; }
}
$("continue").addEventListener("click", async () => {
  $("continue").disabled = true;
  $("message").textContent = "";
  try {
    let result;
    try { result = await ceremony(); } catch (error) {
      // A challenge that ran out while the passkey prompt sat open: ask for a fresh one, once.
      if (purpose !== "login" || error.code !== "challenge_expired") throw error;
      result = await ceremony();
    }
    if (purpose === "login") {
      location.replace("https://" + host + "/__boxmunge/session?" + new URLSearchParams({code: result.code}));
    } else if (purpose === "approvals") {
      view = result.view; showRequests(result.requests);
    } else if (purpose === "approve") {
      $("message").textContent = "Approved.";
      if (result.return_to) location.replace(result.return_to);
      else approvedWithoutReturn(result.dashboard);
    } else $("message").textContent = "Passkey enrolled. You can close this page and open your dashboard.";
  } catch (error) {
    if (purpose === "login") {
      // Short and plain; the owner can simply try again on this page.
      $("message").textContent = error.fromGate ? error.message : "Sign-in did not complete. Try again.";
      $("continue").disabled = false;
    } else $("message").textContent = error.message + " Reload this page to start a new attempt.";
  }
});
