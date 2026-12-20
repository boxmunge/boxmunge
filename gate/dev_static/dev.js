/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
const $ = (id) => document.getElementById(id);
let token, identifier;
async function json(path, options = {}) {
  const response = await fetch(path, {cache: "no-store", credentials: "same-origin", ...options});
  const value = await response.json();
  if (!response.ok) throw new Error(value.error || "The test gate refused this step.");
  return value;
}
async function start() {
  const context = await json("/api/context");
  if (context.test_mode !== true || context.signed_in !== true) throw new Error("Test operator is unavailable.");
  token = context.csrf;
  $("dashboard").href = context.dashboard;
  if (location.pathname.startsWith("/approve/")) {
    identifier = location.pathname.slice("/approve/".length);
    if (!/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(identifier)) throw new Error("Invalid test approval.");
    const value = await json("/api/approval?" + new URLSearchParams({id: identifier}));
    $("title").textContent = "Approve in TEST MODE";
    $("intro").textContent = "This uses the fixture test operator. It may call your explicitly configured local app.";
    $("plan").textContent = value.plan;
    $("plan").hidden = false;
    $("approve").hidden = false;
    $("approve").disabled = false;
  }
}
$("approve").addEventListener("click", async () => {
  $("approve").disabled = true;
  try {
    const result = await json("/api/approve", {method: "POST", headers: {"Content-Type": "application/json", "X-CSRF-Token": token},
      body: JSON.stringify({approval_id: identifier})});
    $("message").textContent = "Approved (test). The result arrives on your dashboard's existing event stream.";
    if (result.return_to) location.replace(result.return_to);
    else {
      window.close();   // a popup the dashboard opened; in a tab this does nothing, so link back
      setTimeout(() => {
        if (window.closed) return;
        const link = document.createElement("a");
        link.href = result.dashboard; link.textContent = "Go back to your dashboard";
        $("message").replaceChildren("Approved (test). ", link, " to see the result.");
      }, 300);
    }
  } catch (error) { $("message").textContent = error.message; }
});
start().catch((error) => { $("message").textContent = error.message; });
