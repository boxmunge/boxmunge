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
let csrf, options, purpose, identifier, host, token, nonceHash;
async function call(operation, params) {
  const response = await fetch("/api/" + operation, {method: "POST", credentials: "same-origin",
    headers: {"Content-Type": "application/json", "X-CSRF-Token": csrf}, body: JSON.stringify(params)});
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || "The gate refused this step. Reload and try again.");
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
    options = await call("login.start", {host, nonce_hash: nonceHash});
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
  } else throw new Error("Unknown passkey page. Open your dashboard's login link.");
  identifier = options.id;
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
$("continue").addEventListener("click", async () => {
  $("continue").disabled = true;
  try {
    const publicKey = {...options.publicKey, challenge: decode(options.publicKey.challenge)};
    if (publicKey.allowCredentials) publicKey.allowCredentials = publicKey.allowCredentials.map((c) => ({...c, id: decode(c.id)}));
    if (publicKey.user) publicKey.user = {...publicKey.user, id: decode(publicKey.user.id)};
    const creating = purpose === "enroll";
    const credential = await navigator.credentials[creating ? "create" : "get"]({publicKey});
    const r = credential.response;
    if (creating && !r.getAuthenticatorData) throw new Error("This browser cannot return passkey registration data. Update it and run ui enroll again.");
    const response = {rawId: encode(credential.rawId), clientDataJSON: encode(r.clientDataJSON),
      authenticatorData: encode(creating ? r.getAuthenticatorData() : r.authenticatorData)};
    if (!creating) response.signature = encode(r.signature);
    const result = await call((purpose === "approve" ? "approval" : purpose) + ".complete",
      {id: identifier, response, ...(creating ? {token} : purpose === "login" ? {host, nonce_hash: nonceHash} : {})});
    if (purpose === "login") {
      location.replace("https://" + host + "/__boxmunge/session?" + new URLSearchParams({code: result.code}));
    } else if (purpose === "approve") {
      $("message").textContent = "Approved.";
      if (result.return_to) location.replace(result.return_to);
      else approvedWithoutReturn(result.dashboard);
    } else $("message").textContent = "Passkey enrolled. You can close this page and open your dashboard.";
  } catch (error) {
    $("message").textContent = error.message + " Reload this page to start a new attempt.";
  }
});
