/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
(() => {
  const root = document.querySelector(".bm");
  const mode = document.getElementById("browser-mode");
  const glass = document.getElementById("glass-off");
  if (!root || !mode || !glass) return;
  const boxMode = root.dataset.mode || "dark";
  function saved(key) { try { return localStorage.getItem(key); } catch { return null; } }
  function save(key, value) { try { localStorage.setItem(key, value); } catch { /* Browser storage may be disabled. */ } }
  mode.value = ["light", "dark"].includes(saved("boxmunge-mode")) ? saved("boxmunge-mode") : "box";
  glass.checked = saved("boxmunge-glass") === "off";
  function apply() {
    root.dataset.mode = mode.value === "box" ? boxMode : mode.value;
    if (glass.checked) root.dataset.glass = "off";
    else delete root.dataset.glass;
  }
  mode.addEventListener("change", () => { save("boxmunge-mode", mode.value); apply(); });
  glass.addEventListener("change", () => { save("boxmunge-glass", glass.checked ? "off" : "auto"); apply(); });
  apply();
})();
