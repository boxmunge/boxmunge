/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
(() => {
  const $ = id => document.getElementById(id);
  async function identity() {
    try {
      const response = await fetch("/api/session", {cache: "no-store"});
      const body = await response.json();
      if (!response.ok || !body.ok) throw new Error(body.error?.message || "Session unavailable. Sign in again.");
      const session = body.data;
      $("session-identity").textContent = session.test_mode ? "TEST MODE · Test operator" : session.host ? `${session.host} · ${String(session.id || "").slice(0, 8)}` : session.role || "Current session";
    } catch (error) {
      $("session-identity").textContent = error.message;
      $("sign-in").hidden = false;
    }
  }
  $("sign-out").addEventListener("click", async () => {
    $("sign-out").disabled = true;
    try {
      const response = await fetch("/__boxmunge/csrf", {cache: "no-store", credentials: "same-origin"});
      if (!response.ok) throw new Error(`Cannot prepare sign-out (HTTP ${response.status}). Sign in again.`);
      const {csrf} = await response.json();
      if (typeof csrf !== "string" || !csrf) throw new Error("Sign-out did not receive a CSRF token. Reload and try again.");
      const logout = await fetch("/__boxmunge/logout", {method: "POST", credentials: "same-origin", redirect: "manual", headers: {"X-CSRF-Token": csrf}});
      if (!logout.ok) throw new Error(`Sign-out failed (HTTP ${logout.status}). Reload and try again.`);
      location.assign("/" + location.search + location.hash);
    } catch (error) { $("action-status").textContent = error.message; }
    finally { $("sign-out").disabled = false; }
  });
  window.addEventListener("boxmunge-session-expired", () => {
    $("session-identity").textContent = "Session expired. Sign in again."; $("sign-in").hidden = false;
    $("sign-in").href = "/" + location.search + location.hash;
  });
  identity();
})();
