/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
(() => {
  const $ = id => document.getElementById(id);
  const root = $("dashboard"), strings = BM.appearanceStrings;
  let stored = {theme: "graphite", mode: "dark"}, active = stored;
  let ready = false, saving = false, loading = false;
  const saveButton = $("appearance-form").querySelector("button[type=submit]");
  let themes = new Map(), links = [], generation = 0, catalogFailed = false, catalogError = "";
  const preference = key => { try { return localStorage.getItem("bm." + key); } catch { return null; } };
  function save(key, value) { try { localStorage.setItem("bm." + key, value); } catch { /* browser storage is optional */ } }
  const choice = () => ({theme: $("theme").value, mode: $("box-mode").value});
  const changed = () => ready && (choice().theme !== stored.theme || choice().mode !== stored.mode);
  function sync(message) {
    $("theme").disabled = $("box-mode").disabled = !ready;
    if (!ready) { saveButton.disabled = true; delete saveButton.dataset.variant; return; }
    const dirty = changed();
    saveButton.disabled = !dirty || saving;
    if (dirty && !saving) saveButton.dataset.variant = "primary";
    else delete saveButton.dataset.variant;
    $("appearance-status").textContent = message || (dirty ? strings.preview : strings.unchanged);
  }
  for (const [id, text] of Object.entries(strings.labels)) {
    const control = $(id); control.setAttribute("aria-label", text);
    const label = control.closest("label");
    if (label?.firstChild?.nodeType === 3) label.firstChild.textContent = text;
  }
  sync();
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
    $("theme-fallback").textContent = catalogFailed ? catalogError : "";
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
      $("theme-fallback").textContent = catalogFailed ? catalogError : strings.fallback(value.theme);
      $("theme-fallback").hidden = false;
    }
  }
  async function json(path, options = {}) {
    const response = await fetch(path, {cache: "no-store", ...options});
    const body = await BM.body(response);
    if (!response.ok || body.ok === false) throw Object.assign(new Error(body.error?.message || strings.failed), {status: response.status});
    return body.data || body;
  }
  $("browser-mode").value = ["dark", "light"].includes(preference("mode")) ? preference("mode") : "box";
  $("glass").value = preference("glass") === "off" ? "off" : "auto";
  $("welcome").hidden = preference("welcome") === "dismissed";
  $("appearance-open").addEventListener("click", () => { $("welcome").hidden = false; $("theme").focus(); });
  $("welcome-dismiss").addEventListener("click", () => { $("welcome").hidden = true; save("welcome", "dismissed"); $("appearance-open").focus(); });
  $("browser-mode").addEventListener("change", () => { save("mode", $("browser-mode").value); applyMode(); });
  $("glass").addEventListener("change", () => { save("glass", $("glass").value); applyMode(); });
  $("theme").addEventListener("change", () => { select(choice()); sync(); });
  $("box-mode").addEventListener("change", () => { active = {...active, mode: $("box-mode").value}; applyMode(); sync(); });
  $("appearance-form").addEventListener("submit", async event => {
    event.preventDefault();
    if (!changed() || saving) return;
    const selection = choice();
    saving = true; sync(strings.preview); saveButton.dataset.state = "inflight";
    try {
      stored = await json("/api/appearance", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(selection)});
      // Changes made while saving stay in preview and can be saved next.
      await select(choice()); saveButton.dataset.state = "done";
      sync(changed() ? strings.preview : strings.saved);
    } catch { saveButton.dataset.state = "failed"; sync(strings.saveFailed); }
    finally { saving = false; sync($("appearance-status").textContent); }
  });
  select();
  async function catalog() {
    try { const result = await BM.retryRead(() => json("/api/themes")); catalogFailed = false; catalogError = ""; return result; }
    catch (error) {
      catalogFailed = true;
      catalogError = BM.isReadBacklog(error) ? strings.catalogFailed : `${strings.catalogFailed} ${BM.readError(error)}`;
      $("theme-fallback").textContent = catalogError;
      $("theme-fallback").hidden = false;
      const bundled = await json("/themes.json");
      return {themes: bundled.themes.map(id => ({id, name: id[0].toUpperCase() + id.slice(1), builtin: true}))};
    }
  }
  async function load() {
    if (loading) return;
    loading = true;
    const status = $("appearance-status"), restore = status.contains?.(document.activeElement);
    status.textContent = strings.loading;
    try {
      const results = await Promise.allSettled([catalog(), BM.retryRead(() => json("/api/appearance"))]);
      const failures = results.filter(result => result.status === "rejected");
      const failed = failures.find(result => !BM.isReadBacklog(result.reason)) || failures[0];
      for (const other of failures) if (other !== failed && !other.reason.expired && !BM.isReadBacklog(other.reason)) console.error(other.reason);
      if (failed) throw failed.reason;
      const [available, value] = results.map(result => result.value);
      themes = new Map(available.themes.map(record => [record.id, record]));
      $("theme").textContent = ""; $("theme-previews").textContent = "";
      for (const record of available.themes) {
        const option = document.createElement("option");
        option.value = record.id; option.textContent = record.name || record.id;
        if (record.builtin) {
          const preview = document.createElement("button"); preview.type = "button"; preview.className = "bm-theme-preview";
          preview.dataset.theme = record.id; preview.dataset.mode = "dark"; preview.textContent = record.name || record.id;
          preview.addEventListener("click", () => { $("theme").value = record.id; select(choice()); sync(); });
          $("theme-previews").append(preview);
        }
        option.disabled = Boolean(record.error); $("theme").append(option);
      }
      stored = value; $("theme").value = stored.theme; $("box-mode").value = stored.mode; ready = true; await select(); sync();
      if (restore) $("theme").focus();
    } catch (error) {
      const transient = BM.isReadBacklog(error);
      status.textContent = transient ? strings.loadFailed : BM.readError(error);
      if (transient) {
        const retry = document.createElement("button"); retry.type = "button"; retry.className = "bm-btn"; retry.textContent = strings.retry;
        retry.addEventListener("click", load); status.append(retry);
        if (restore) retry.focus();
      } else if (restore) { status.tabIndex = -1; status.focus(); }
    } finally { loading = false; }
  }
  load();
})();
