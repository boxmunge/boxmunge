/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
(() => {
  const $ = id => document.getElementById(id);
  const root = $("dashboard");
  let stored = {theme: "graphite", mode: "dark"};
  const preference = key => { try { return localStorage.getItem("bm." + key); } catch { return null; } };
  function save(key, value) { try { localStorage.setItem("bm." + key, value); } catch { /* browser storage is optional */ } }
  function apply(value = stored) {
    root.dataset.theme = value.theme;
    const browser = $("browser-mode").value;
    root.dataset.mode = browser === "box" ? value.mode : browser;
    if ($("glass").value === "off") root.dataset.glass = "off";
    else delete root.dataset.glass;
  }
  async function json(path, options = {}) {
    const response = await fetch(path, {cache: "no-store", ...options});
    const body = await response.json();
    if (!response.ok || body.ok === false) throw new Error(body.error?.message || "Cannot read appearance. Refresh or inspect ui setup over SSH.");
    return body.data || body;
  }
  $("browser-mode").value = ["dark", "light"].includes(preference("mode")) ? preference("mode") : "box";
  $("glass").value = preference("glass") === "off" ? "off" : "auto";
  $("welcome").hidden = preference("welcome") === "dismissed";
  $("appearance-open").addEventListener("click", () => { $("welcome").hidden = false; $("theme").focus(); });
  $("welcome-dismiss").addEventListener("click", () => { $("welcome").hidden = true; save("welcome", "dismissed"); });
  $("browser-mode").addEventListener("change", () => { save("mode", $("browser-mode").value); apply(); });
  $("glass").addEventListener("change", () => { save("glass", $("glass").value); apply(); });
  $("theme").addEventListener("change", () => apply({theme: $("theme").value, mode: $("box-mode").value}));
  $("box-mode").addEventListener("change", () => apply({theme: $("theme").value, mode: $("box-mode").value}));
  $("appearance-form").addEventListener("submit", async event => {
    event.preventDefault();
    const button = event.submitter || $("appearance-form").querySelector("button");
    button.disabled = true; button.dataset.state = "inflight";
    try {
      stored = await json("/api/appearance", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({theme: $("theme").value, mode: $("box-mode").value})});
      apply(); button.dataset.state = "done";
      $("appearance-status").textContent = "Box appearance saved.";
    } catch (error) { button.dataset.state = "failed"; $("appearance-status").textContent = error.message; }
    finally { button.disabled = false; }
  });
  apply();
  Promise.all([json("/themes.json"), json("/api/appearance")]).then(([catalog, value]) => {
    for (const id of catalog.themes) {
      const option = document.createElement("option"); option.value = id; option.textContent = id[0].toUpperCase() + id.slice(1); $("theme").append(option);
    }
    stored = value; $("theme").value = stored.theme; $("box-mode").value = stored.mode; apply();
  }).catch(error => { $("appearance-status").textContent = error.message; });
})();
