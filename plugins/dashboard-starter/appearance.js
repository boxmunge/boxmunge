/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
(() => {
  const $ = id => document.getElementById(id);
  const root = $("dashboard"), strings = BM.appearanceStrings;
  let stored = {theme: "graphite", mode: "dark"}, active = stored;
  let themes = new Map(), links = [], generation = 0, catalogFailed = false;
  const preference = key => { try { return localStorage.getItem("bm." + key); } catch { return null; } };
  function save(key, value) { try { localStorage.setItem("bm." + key, value); } catch { /* browser storage is optional */ } }
  function applyMode() {
    const browser = $("browser-mode").value;
    root.dataset.mode = browser === "box" ? active.mode : browser;
    if ($("glass").value === "off") root.dataset.glass = "off";
    else delete root.dataset.glass;
  }
  function stylesheet(href, pending) {
    return new Promise((resolve, reject) => {
      const link = document.createElement("link");
      link.rel = "stylesheet"; link.href = href; link.media = "not all";
      const timer = setTimeout(() => reject(new Error(strings.failed)), 10000);
      link.onload = () => { clearTimeout(timer); resolve(link); };
      link.onerror = () => { clearTimeout(timer); reject(new Error(strings.failed)); };
      pending.push(link); document.head.append(link);
    });
  }
  async function select(value = stored) {
    active = value; applyMode();
    const turn = ++generation;
    links.forEach(link => link.remove()); links = [];
    root.dataset.theme = "graphite";
    $("theme-fallback").hidden = !catalogFailed;
    if (catalogFailed) $("theme-fallback").textContent = strings.catalogFailed;
    const record = themes.get(value.theme);
    if (record?.builtin) { root.dataset.theme = value.theme; return; }
    // The initial render uses the bundled default before the catalog arrives.
    if (!themes.size && value.theme === "graphite") return;
    const pending = [];
    links = pending;
    try {
      if (!record || record.error || !/^[a-z][a-z0-9-]{1,31}$/.test(value.theme)) throw new Error(strings.failed);
      await Promise.all(["tokens.css", "fonts.css", "theme.css"].map(name =>
        stylesheet("/api/themes/" + value.theme + "/" + name, pending)));
      if (turn !== generation) { pending.forEach(link => link.remove()); return; }
      pending.forEach(link => { link.media = "all"; });
      root.dataset.theme = value.theme;
    } catch {
      pending.forEach(link => link.remove());
      if (turn !== generation) return;
      root.dataset.theme = "graphite";
      $("theme-fallback").textContent = catalogFailed ? strings.catalogFailed : strings.fallback(value.theme);
      $("theme-fallback").hidden = false;
    }
  }
  async function json(path, options = {}) {
    const response = await fetch(path, {cache: "no-store", ...options});
    const body = await BM.body(response);
    if (!response.ok || body.ok === false) throw new Error(body.error?.message || strings.failed);
    return body.data || body;
  }
  $("browser-mode").value = ["dark", "light"].includes(preference("mode")) ? preference("mode") : "box";
  $("glass").value = preference("glass") === "off" ? "off" : "auto";
  $("welcome").hidden = preference("welcome") === "dismissed";
  $("appearance-open").addEventListener("click", () => { $("welcome").hidden = false; $("theme").focus(); });
  $("welcome-dismiss").addEventListener("click", () => { $("welcome").hidden = true; save("welcome", "dismissed"); $("appearance-open").focus(); });
  $("browser-mode").addEventListener("change", () => { save("mode", $("browser-mode").value); applyMode(); });
  $("glass").addEventListener("change", () => { save("glass", $("glass").value); applyMode(); });
  $("theme").addEventListener("change", () => select({theme: $("theme").value, mode: $("box-mode").value}));
  $("box-mode").addEventListener("change", () => { active = {...active, mode: $("box-mode").value}; applyMode(); });
  $("appearance-form").addEventListener("submit", async event => {
    event.preventDefault();
    const button = event.submitter || $("appearance-form").querySelector("button");
    button.disabled = true; button.dataset.state = "inflight";
    try {
      stored = await json("/api/appearance", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({theme: $("theme").value, mode: $("box-mode").value})});
      await select(); button.dataset.state = "done";
      $("appearance-status").textContent = strings.saved;
    } catch (error) { button.dataset.state = "failed"; $("appearance-status").textContent = error.message; }
    finally { button.disabled = false; }
  });
  select();
  async function catalog() {
    try { return await json("/api/themes"); }
    catch (error) {
      catalogFailed = true;
      $("theme-fallback").textContent = strings.catalogFailed;
      $("theme-fallback").hidden = false;
      $("appearance-status").textContent = error.message;
      const bundled = await json("/themes.json");
      return {themes: bundled.themes.map(id => ({id, name: id[0].toUpperCase() + id.slice(1), builtin: true}))};
    }
  }
  Promise.all([catalog(), json("/api/appearance")]).then(async ([catalog, value]) => {
    themes = new Map(catalog.themes.map(record => [record.id, record]));
    for (const record of catalog.themes) {
      const option = document.createElement("option");
      option.value = record.id; option.textContent = record.name || record.id;
      if (record.builtin) {
        const preview = document.createElement("button"); preview.type = "button"; preview.className = "bm-theme-preview";
        preview.dataset.theme = record.id; preview.dataset.mode = "dark"; preview.textContent = record.name || record.id;
        preview.addEventListener("click", () => { $("theme").value = record.id; select({theme: record.id, mode: $("box-mode").value}); });
        $("theme-previews").append(preview);
      }
      option.disabled = Boolean(record.error); $("theme").append(option);
    }
    stored = value; $("theme").value = stored.theme; $("box-mode").value = stored.mode; await select();
  }).catch(error => { $("appearance-status").textContent = error.message; });
})();
