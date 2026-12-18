/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
(() => {
  const $ = id => document.getElementById(id);
  let generation = 0;
  async function identity() {
    const current = ++generation;
    try {
      const response = await fetch("/api/session", {cache: "no-store"});
      const body = await BM.body(response);
      if (!response.ok || !body.ok) throw new Error(body.error?.message || "Session unavailable. Sign in again.");
      if (current !== generation) return;
      const session = body.data;
      $("session-identity").textContent = session.preview ? "Observe-only preview" : session.test_mode ? "TEST MODE · Test operator" : session.host ? `${session.host} · ${String(session.id || "").slice(0, 8)}` : session.role || "Current session";
      $("session-identity").title = ""; $("sign-in").hidden = true;
      if ($("action-status").textContent?.startsWith("Session:")) $("action-status").textContent = "";
      $("sign-out").hidden = !!session.preview;
    } catch (error) {
      if (current !== generation || error.expired) return; // the boxmunge-session-expired listener below shows the state
      // Keep the header compact; the full reason stays one hover or focus away and in the status line.
      $("session-identity").textContent = "No gate session";
      $("session-identity").title = error.message;
      $("action-status").textContent = `Session: ${error.message}`;
      $("sign-out").hidden = true; $("sign-in").hidden = false;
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
      $("session-identity").textContent = "Signed out";
      location.assign("/" + location.search + location.hash);
    } catch (error) { $("action-status").textContent = `Sign-out did not complete: ${error.message}`; }
    finally { $("sign-out").disabled = false; }
  });
  window.addEventListener("focus", identity);
  document.addEventListener?.("visibilitychange", () => { if (!document.hidden) identity(); });
  window.addEventListener("boxmunge-session-expired", () => {
    ++generation;
    $("session-identity").textContent = "Session expired"; $("sign-in").hidden = false; $("sign-out").hidden = true;
    $("sign-in").href = "/" + location.search + location.hash;
  });
  identity();
})();
