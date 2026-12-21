/* SPDX-License-Identifier: Apache-2.0 */
/* Settings modal and appearance: box theme and mode (for everyone), this browser's overrides,
   projects shown, off-site backups, alerts, screens, layout, access and account. Rare tasks:
   nothing here fetches until the modal opens, except the appearance read at boot. */
"use strict";
(() => {
  const {esc, ic, tip, when} = BM.ui;
  const BUILTIN = [["graphite", "Graphite"], ["fathom", "Fathom"], ["sodium", "Sodium"], ["phosphor", "Phosphor"]];
  const THEME_ID = /^[a-z][a-z0-9-]{1,31}$/;
  const READS = new Set(["project.get", "project.logs", "project.health"]);

  /* ---------- browser preferences (this browser only) ---------- */
  const stored = key => { try { return localStorage.getItem("bm." + key); } catch { return null; } };
  function store(key, value) { try { localStorage.setItem("bm." + key, value); } catch { /* browser storage is optional */ } }
  const prefs = () => ({mode: ["dark", "light"].includes(stored("mode")) ? stored("mode") : "box",
    glass: stored("glass") !== "off", system: stored("system") === "on"});

  /* ---------- pure logic (tests/starter_settings_shell.cjs) ---------- */
  /** dark|light for the box mode, this browser's override and the device preference. */
  function resolveMode(boxMode, browserMode, prefersDark) {
    const m = browserMode === "dark" || browserMode === "light" ? browserMode : boxMode;
    return m === "light" ? "light" : m === "auto" ? (prefersDark ? "dark" : "light") : "dark";
  }
  /** The theme list: the server's, else the four built-ins. */
  function themeList(catalog) {
    const rows = Array.isArray(catalog?.themes) ? catalog.themes : null;
    if (!rows) return BUILTIN.map(([id, name]) => ({id, name, builtin: true}));
    return rows.filter(t => THEME_ID.test(t.id || "")).map(t => ({id: t.id, name: t.name || BM.fmt.humanise(t.id), builtin: !!t.builtin, error: !!t.error}));
  }
  const BACKENDS = {b2: "B2", s3: "S3"};
  /** One line for off-site backups: {text, tone, tip}. Masked values only; secrets never reach here. */
  function offsiteLine(o, now = Date.now()) {
    if (!o?.configured) return {text: "Off", tone: "warn", tip: "Backups stay on this box only. A lost disk loses them."};
    const where = o.inline ? "Custom remote" : [o.provider || BACKENDS[o.backend] || BM.fmt.humanise(o.backend), o.bucket].filter(Boolean).join(" · ");
    if (o.failing_since) return {text: `${where} · failing since ${BM.fmt.abs(o.failing_since)}`, tone: "danger", tip: "Uploads to this remote fail. Check the keys and the bucket."};
    const last = o.last_success ? `last ${BM.fmt.ago(o.last_success, now)}` : "no upload yet";
    const keep = o.lifecycle_external ? "The bucket handles retention." : o.max_age ? `Keeps ${o.max_age}.` : "";
    return {text: `${where} · ${last}`, tone: o.last_success ? "ok" : "stale", tip: [o.path ? `Path ${o.path}.` : "", keep].filter(Boolean).join(" ")};
  }
  /* Project consent levels (the plugin API guide, "Project consent"), lowest first, and what each adds. */
  const LEVELS = [["observe", "View app data", "See the app's own data and counts."],
    ["operate", "Run app actions", "Also run the app's declared actions. No deploys."],
    ["manage", "Deploy, back up, pause", "Also deploy, roll back, back up, pause and restore."]];
  const WORDS = {manage: ["Can view and act", "ok", "Sees everything and can act. Changes ask for your passkey."],
    operate: ["Can view and run app actions", "ok", "Cannot deploy, back up or pause this project."],
    observe: ["Can view", "stale", "Sees status and app data. Cannot act."],
    status: ["Can view status", "stale", "Sees status and charts, not app data. Cannot act."],
    none: ["No access", "warn", "This dashboard cannot see this project."]};
  /** What this dashboard may do on a project, in words, and the consent levels it could still be given. */
  function access(actions, tierOf, can, project) {
    const level = actions.some(a => a.name.startsWith("project.") && !READS.has(a.name) && can(a.name, project)) ? "manage"
      : can("app.action", project) ? "operate" : tierOf("app.catalog", project) ? "observe" : tierOf("project.get", project) ? "status" : "none";
    const rank = {none: -1, status: -1, observe: 0, operate: 1, manage: 2}[level];
    const [words, tone, hint] = WORDS[level];
    return {level, words, tone, tip: hint, offer: level === "none" ? "Allow viewing" : level === "status" ? "Allow app data" : rank < 2 ? "Allow actions" : null,
      levels: LEVELS.slice(rank + 1).map(([id, label, help]) => ({id, label, help}))};
  }
  /** The registered plugin name from the catalog principal ("plugin:<name>"), or null. */
  const pluginName = principal => /^plugin:([a-z0-9][a-z0-9_-]{0,62})$/.exec(String(principal || ""))?.[1] || null;
  const grantLine = (plugin, level) => `plugins: {allow: {${plugin}: ${level}}}`;
  /** "Switches off at …" from the dashboard-claim check, or null when it is not counting down. */
  function claimLine(health) {
    const c = (health?.checks || []).find(x => x.name === "dashboard-claim");
    if (!c || c.status !== "warn") return null;
    const m = /switches off at (\d{4}-\d\d-\d\d \d\d:\d\d) UTC/.exec(c.detail || "");
    const at = m ? Date.parse(m[1].replace(" ", "T") + ":00Z") : NaN;
    return Number.isFinite(at) ? `Switches off at ${BM.fmt.abs(at)} unless you sign in` : "Switching off soon unless you sign in";
  }
  /** Off-site form values to the action's params: trimmed, empty optional fields left out. */
  function offsiteParams(v) {
    const p = {backend: v.backend, bucket: v.bucket, path: v.path, key_id: v.key_id, key: v.key};
    if (v.lifecycle_external) p.lifecycle_external = true; else p.max_age = v.max_age;
    if (v.backend === "s3" && !String(v.region || "").trim()) throw new Error("Fill in Region.");
    if (v.backend === "s3") for (const k of ["region", "provider", "endpoint"]) if (v[k]) p[k] = v[k];
    for (const k of Object.keys(p)) if (typeof p[k] === "string") { p[k] = p[k].trim(); if (!p[k]) throw new Error(`Fill in ${LABELS[k] || k}.`); }
    return p;
  }
  // S3 providers by their rclone names (offsite_remote.check_provider; the box defaults to AWS).
  // B2 users pick the B2 backend. A box set to another name (from the CLI) keeps it.
  const S3_PROVIDERS = [["AWS", "Amazon S3"], ["Cloudflare", "Cloudflare R2"], ["Wasabi", "Wasabi"], ["Other", "Other S3-compatible"]];
  /** The Provider select's options, `current` (or AWS) selected. */
  function providerOptions(current) {
    const chosen = current || "AWS";
    const list = S3_PROVIDERS.some(([id]) => id === chosen) ? S3_PROVIDERS : [...S3_PROVIDERS, [chosen, chosen]];
    return list.map(([id, label]) => `<option value="${esc(id)}"${id === chosen ? " selected" : ""}>${esc(label)}</option>`).join("");
  }
  const LABELS = {bucket: "Bucket", path: "Path", key_id: "Key ID", key: "Secret key", max_age: "Keep for", region: "Region",
    provider: "Provider", endpoint: "Endpoint", user_key: "User key", app_token: "App token"};

  /* ---------- appearance ---------- */
  const mq = typeof matchMedia === "function" ? matchMedia("(prefers-color-scheme: dark)") : null;
  let box = {theme: "graphite", mode: "dark"}, saved = box, themes = themeList(null), links = [], turn = 0;
  function sheet(href, pending) {
    return new Promise((resolve, reject) => {
      const link = Object.assign(document.createElement("link"), {rel: "stylesheet", href, media: "not all"});
      const timer = setTimeout(() => reject(new Error("timeout")), 10000);
      link.onload = () => { clearTimeout(timer); resolve(); };
      link.onerror = () => { clearTimeout(timer); reject(new Error("load")); };
      pending.push(link); document.head.append(link);
    });
  }
  async function setTheme(id) {
    const html = document.documentElement, mine = ++turn, record = themes.find(t => t.id === id);
    if (record?.builtin || (!record && BUILTIN.some(([b]) => b === id))) { links.forEach(l => l.remove()); links = []; html.dataset.theme = id; return; }
    const pending = [];
    try {
      if (!record || record.error) throw new Error("unknown");
      await Promise.all(["tokens.css", "fonts.css", "theme.css"].map(n => sheet(`/api/themes/${id}/${n}`, pending)));
      if (mine !== turn) { pending.forEach(l => l.remove()); return; }
      links.forEach(l => l.remove()); links = pending; pending.forEach(l => { l.media = "all"; });
      html.dataset.theme = id;
    } catch {
      pending.forEach(l => l.remove());
      if (mine !== turn) return;
      html.dataset.theme = "graphite";
      BM.ui.toast(`The ${record?.name || id} theme could not load. Showing Graphite.`, "warn", "warn");
    }
  }
  function applyMode() {
    const html = document.documentElement, p = prefs();
    html.dataset.mode = resolveMode(box.mode, p.mode, !!mq?.matches);
    if (p.glass) delete html.dataset.glass; else html.dataset.glass = "off";
    BM.emit("theme");
  }
  async function applyAppearance() {
    const [look, list] = await Promise.allSettled([BM.http.get("/api/appearance"), BM.http.get("/api/themes")]);
    if (list.status === "fulfilled") themes = themeList(list.value);
    if (look.status === "fulfilled" && look.value?.theme) box = saved = {theme: look.value.theme, mode: look.value.mode || "dark"};
    applyMode();
    await setTheme(box.theme);
    BM.emit("theme");
    if (look.status === "rejected") throw look.reason;
  }
  mq?.addEventListener?.("change", applyMode);
  async function revertLook() { box = saved; applyMode(); await setTheme(box.theme); BM.emit("theme"); }
  async function saveAppearance() {
    if (box.theme === saved.theme && box.mode === saved.mode) return;
    if (!canSave()) { await revertLook(); return; }          // the modal said "Preview only"
    const next = {...box};
    try { await BM.http.post("/api/appearance", next); saved = next; BM.ui.toast("Appearance saved"); }
    catch (e) {
      BM.ui.toast(e.refused ? "Only the box's main dashboard can change the look for everyone." : `Appearance not saved. ${BM.words.say(e.message, "")}`, "warn", "warn");
      await revertLook();   // show what everyone sees
    }
  }

  /* ---------- box settings (settings.get on open; writes need a passkey) ---------- */
  let boxSettings = null, boxError = null, boxLoading = null, editing = null;
  let chan = {type: "ntfy", edit: null};   // the alert channel form: its type, and the channel it changes (null: a new one)
  function loadBox() {
    if (boxError?.refused) return Promise.resolve();
    boxLoading ||= BM.http.post("/api/settings", {})
      .then(d => { boxSettings = d; boxError = null; }, e => { boxError = e; })
      .finally(() => { boxLoading = null; paint("box"); });
    return boxLoading;
  }
  BM.on("grants-changed", () => { boxError = null; });
  /** A refused settings read means this is not the box's main (UI-role) dashboard: it cannot save box-wide settings. */
  const canSave = () => !boxError?.refused;
  async function write(action, endpoint, params, label, button) {
    if (typeof BM.actions?.run !== "function") throw new Error("Actions are not loaded. Reload the page.");
    // run() never rejects; a refusal or cancel shows as its result line next to the button.
    // Saving off-site storage checks it from the box first (up to about 10 s): say so while it runs.
    const runText = action === "settings.set_offsite" ? "Checking your backup storage…"
      : action === "settings.set_alerts" || action === "settings.set_alert_channel" ? "Sending a test alert…" : undefined;
    const outcome = await BM.actions.run({action, inline: endpoint, params, label, passkey: true, runText}, button);
    if (outcome.ok) { editing = null; await loadBox(); }
    return outcome.ok;
  }

  /* ---------- markup ---------- */
  const seg = (name, opts, cur) => `<div class="seg" role="radiogroup" aria-label="${esc(name)}">` + opts.map(([v, label, icon, hint]) =>
    `<button class="btn${icon && !label ? " ibtn" : ""}" type="button" role="radio" aria-checked="${v === cur}" data-set="${esc(name)}" data-val="${esc(v)}" aria-label="${esc(label || hint)}"${tip(hint)}>${icon ? ic(icon) : ""}${esc(label)}</button>`).join("") + "</div>";
  const line = (label, body, hint) => `<div class="line"><span class="lbl"${tip(hint)}>${esc(label)}</span>${body}</div>`;
  const row = (id, label, body) => `<div class="srow" id="s-${id}"><div class="l">${esc(label)}</div><div class="stack">${body}</div></div>`;
  const status = s => `<span class="st c-${s.tone}"${tip(s.tip)}>${esc(s.text)}</span>`;
  const pkBtn = (label, attrs, icon, cls = "") => `<button class="btn sm pk ${cls}" ${/type=/.test(attrs) ? "" : 'type="button" '}${attrs}${tip("Asks for your passkey.")}>${icon ? ic(icon, "sm") : ""}${esc(label)}</button>`;

  function lookMarkup() {
    const m = document.documentElement.dataset.mode || "dark", p = prefs();
    const swatches = themes.map(t => `<button class="sw" type="button" aria-pressed="${box.theme === t.id}" data-theme-pick="${esc(t.id)}"${t.error ? " disabled" : ""}${tip(t.error ? "This theme has a problem and cannot load." : "")}>
      <span class="bm swi" data-theme="${esc(t.id)}" data-mode="${m}"><span class="pv"><i></i><i></i><svg viewBox="0 0 100 20" preserveAspectRatio="none" aria-hidden="true"><path d="M0 16 L12 13 L24 15 L36 8 L48 11 L60 6 L72 9 L84 4 L100 7"/></svg></span><span class="nm">${esc(t.name)}</span></span></button>`).join("");
    return `<div class="swatches">${swatches}</div>` +
      line("Mode", seg("mode", [["light", "", "sun", "Light"], ["dark", "", "moon", "Dark"], ["auto", "", "auto", "Match device"]], box.mode) + `<span class="t3 note"${tip(canSave() ? "" : "Only the box's main dashboard saves the look for everyone. This preview ends when Settings closes.")}>${canSave() ? "Applies to everyone" : "Preview only"}</span>`, "Theme and mode are saved for everyone who opens this dashboard.") +
      line("This browser", seg("browser", [["box", "Box default", "", "Use the mode set for everyone"], ["light", "", "sun", "Always light here"], ["dark", "", "moon", "Always dark here"]], p.mode), "Overrides the mode in this browser only.") +
      line("Transparency", `<input type="checkbox" class="toggle" data-pref="glass" aria-label="Transparency"${p.glass ? " checked" : ""}>`, "Frosted panels. Off is faster on older phones. This browser only.");
  }
  function projectsMarkup() {
    return line("System projects", `<input type="checkbox" class="toggle" data-pref="system" aria-label="Show system and plugin projects"${prefs().system ? " checked" : ""}>`, "Show boxmunge's own services and plugins in the project list. This browser only.");
  }
  function backupsMarkup() {
    if (editing === "offsite") return offsiteForm();
    if (!boxSettings) return boxError ? unavailable() : `<span class="skel" aria-hidden="true"></span>`;
    const o = boxSettings.offsite;
    return `<div class="line">${status(offsiteLine(o))}<span class="grow"></span>${pkBtn(o?.configured ? "Change" : "Set up", "data-edit=\"offsite\"", "edit")}` +
      (o?.configured ? pkBtn("Remove", "data-clear=\"offsite\"", "", "ghost") : "") + "</div>";
  }
  function alertsMarkup() {
    if (editing === "alerts") return alertsForm();
    if (editing === "channel") return BM.alerts.formMarkup(chan.type, chan.edit, !!boxSettings?.alerts?.configured);
    if (!boxSettings) return boxError ? unavailable() : `<span class="skel" aria-hidden="true"></span>`;
    return BM.alerts.listMarkup(boxSettings);
  }
  function unavailable() {
    const refused = boxError?.refused;
    if (refused) return "";   // the rows hide: only the box's main dashboard manages these
    return `<div class="line"><span class="st c-warn">${esc(BM.words.say(boxError?.message, "Could not read these settings."))}</span>` +
      `<span class="grow"></span><button class="btn sm ghost" type="button" data-reload-box>${ic("refresh", "sm")}Retry</button></div>`;
  }
  const field = (name, label, value = "", attrs = "") => `<label class="field"><span>${esc(label)}</span><input class="input" name="${name}" value="${esc(value)}" autocomplete="off" spellcheck="false" ${attrs}></label>`;
  // Secrets are write-only: the form never shows, keeps or re-fills one.
  const secret = (name, label) => field(name, label, "", 'type="password" autocomplete="new-password" required');
  function offsiteForm() {
    const o = boxSettings?.offsite || {}, backend = form.backend || (o.backend === "s3" ? "s3" : "b2"), external = form.external ?? !!o.lifecycle_external;
    const provider = form.provider || (o.backend === "s3" ? o.provider : "") || "AWS";
    return `<form class="sform" data-form="offsite">
      <div class="line">${seg("backend", [["b2", "B2", "", "Backblaze B2"], ["s3", "S3", "", "Amazon S3 or an S3-compatible store"]], backend)}</div>
      <div class="grid2">${field("bucket", "Bucket", o.bucket || "", "required")}${field("path", "Path", o.path || o.default_path || "", "required")}
      ${field("key_id", "Key ID", "", "required")}${secret("key", "Secret key")}
      ${backend === "s3" ? `<label class="field"><span>Provider</span><select class="input" name="provider" required>${providerOptions(provider)}</select></label>` + field("region", "Region", o.region || "", "required") + field("endpoint", "Endpoint", o.endpoint || "", "placeholder=\"Optional\"") : ""}
      ${external ? "" : field("max_age", "Keep for", o.max_age || "35d", "required pattern=\"[0-9]+[dw]\"")}</div>
      <label class="line chk"><input type="checkbox" class="toggle" name="lifecycle_external"${external ? " checked" : ""}><span${tip("The bucket's own lifecycle rule deletes old snapshots, not boxmunge.")}>Bucket handles retention</span></label>
      <div class="line end"><button class="btn sm ghost" type="button" data-cancel>Cancel</button>${pkBtn("Save", "type=\"submit\"", "", "primary")}</div></form>`;
  }
  function alertsForm() {
    return `<form class="sform" data-form="alerts"><div class="grid2">${field("user_key", "User key", "", "required minlength=\"30\" maxlength=\"30\"")}${secret("app_token", "App token")}</div>
      <div class="line end"><span class="t3 grow">A test alert is sent first.</span><button class="btn sm ghost" type="button" data-cancel>Cancel</button>${pkBtn("Save", "type=\"submit\"", "", "primary")}</div></form>`;
  }
  let form = {};
  function claimMarkup() { const c = claimLine(BM.store.snap.health); return c ? `<div class="line"><span class="st c-warn">${esc(c)}</span></div>` : ""; }
  function screensMarkup() {
    // The screens list renders its count and New in one header; without it, say what the row is for.
    return typeof BM.screens?.mount === "function" ? `<div id="s-screens-mount"></div>` : `<span class="t2">Show status on a TV or tablet.</span>`;
  }
  function layoutMarkup() {
    return `<div class="line"><a class="btn sm" href="${esc(BM.router.href(BM.router.route.project, "customise"))}"${tip("Rearrange and resize panels. Desktop only.")}>${ic("edit", "sm")}Customise</a>` +
      (typeof BM.customise?.reset === "function" ? `<button class="btn sm ghost" type="button" data-reset-layout${tip("Back to the default layout")}>Reset</button>` : "") + "</div>";
  }
  const open = new Set();   // projects whose Allow lines are showing
  function grantReveal(project, a, plugin) {
    if (!plugin) return `<div class="fix"><span class="st c-warn">This dashboard's plugin name is unknown. Reload the page.</span></div>`;
    return `<div class="fix"><p class="t2">Add one line to <b>${esc(project)}</b>'s <span class="mono"${tip("The project manifest in its repository or bundle: manifest.yml unless you registered another path. Merge into an existing plugins block.")}>manifest.yml</span>, then deploy ${esc(project)}.</p>` +
      a.levels.map(l => `<div class="lvl"><span class="lvl-h"><b>${esc(l.label)}</b><span class="t3">${esc(l.help)}</span></span>` +
        `<div class="cmd"><code>${esc(grantLine(plugin, l.id))}</code><button class="btn ghost ibtn sm" type="button" data-copy="${esc(grantLine(plugin, l.id))}" aria-label="Copy"${tip("Copy")}>${ic("copy", "sm")}</button></div></div>`).join("") +
      `<p class="t3">After the deploy, use Refresh access below.</p></div>`;
  }
  function accessMarkup() {
    const cat = BM.store.catalog;
    if (!cat) return `<span class="skel" aria-hidden="true"></span>`;
    const rows = BM.store.projects(prefs().system), plugin = pluginName(cat.principal);
    if (!rows.length) return `<span class="t3">No projects yet.</span>`;
    return rows.map(r => {
      const a = access(cat.actions || [], BM.store.tier, BM.store.can, r.project), shown = !!a.offer && open.has(r.project);
      const offer = a.offer ? `<button class="btn sm ghost" type="button" data-allow="${esc(r.project)}" aria-expanded="${shown}">${esc(a.offer)}${ic(shown ? "chev" : "chevr", "sm")}</button>` : "<span></span>";
      return `<div class="grant" data-grant="${esc(r.project)}"><span class="nm">${esc(r.project)}</span><span class="st c-${a.tone}"${tip(a.tip)}>${esc(a.words)}</span>${offer}</div>` +
        (shown ? grantReveal(r.project, a, plugin) : "");
    }).join("");
  }
  function accountMarkup() {
    const s = BM.store.session;
    const who = !s ? "Not signed in" : s.preview ? "Preview" : s.test_mode ? "Test mode" : s.host || "Signed in";
    const since = s?.created ? `<span class="t3 sub">Signed in ${when(s.created)}</span>` : s?.role ? `<span class="t3 sub">${esc(s.role)}</span>` : "";
    return `<div class="line"><span class="avatar">${ic("key")}</span><span class="who"><span>${esc(who)}</span>${since}</span><span class="grow"></span>` +
      `<button class="btn ghost ibtn" type="button" data-refresh-access aria-label="Refresh access"${tip("Refresh access after a grant change")}>${ic("refresh")}</button>` +
      (s && !s.preview ? `<button class="btn danger" type="button" data-signout${tip("Ends this session in this browser")}>${ic("signout")}Sign out</button>` : "") + "</div>";
  }

  /* ---------- the modal ---------- */
  let modal = null, shown = false;
  const PARTS = {look: lookMarkup, projects: projectsMarkup, backups: backupsMarkup, alerts: alertsMarkup, claim: claimMarkup, layout: layoutMarkup, access: accessMarkup, account: accountMarkup};
  const GROUPS = {box: ["backups", "alerts", "look"], all: Object.keys(PARTS)};   // look: "Preview only" follows the settings read
  function paint(which = "all") {
    if (!shown) return;
    for (const id of GROUPS[which] || [which]) {
      const host = modal.querySelector(`#s-${id} .stack`); if (!host) continue;
      const edits = id === "backups" ? editing === "offsite" : id === "alerts" && (editing === "alerts" || editing === "channel");
      if (edits && host.querySelector("form")) continue;
      BM.ui.patch(host, PARTS[id]());
    }
    modal.querySelector("#s-claim").hidden = !claimLine(BM.store.snap.health);
    modal.querySelector("#s-backups").hidden = modal.querySelector("#s-alerts").hidden = !!boxError?.refused;
  }
  function render() {
    const name = BM.shell?.boxName?.() || "";
    modal.innerHTML = `<div class="mh"><h2 id="settings-h">Settings${name ? `<small class="host">${esc(name)}</small>` : ""}</h2><button class="btn ghost ibtn" type="button" data-close aria-label="Close"${tip("Close")}>${ic("x")}</button></div>
      <div class="mb">${row("look", "Appearance", "")}${row("projects", "Projects", "")}${row("backups", "Off-site", "")}${row("alerts", "Alerts", "")}${row("claim", "Dashboard", "")}${row("screens", "Screens", screensMarkup())}${row("layout", "Layout", "")}${row("access", "Access", "")}</div>
      <div class="mf" id="s-account"><div class="stack"></div></div>`;
    paint();
    const mount = modal.querySelector("#s-screens-mount");
    if (typeof BM.screens?.mount === "function") BM.screens.mount(mount);
  }
  /** which: settings|screens; arg "access" with a project opens at that project's Access row, its Allow lines showing. */
  let pendingFocus = null;
  const SECTION_ARGS = new Set(["alerts", "backups"]);
  function openModal(which = "settings", arg = null, project = null) {
    const focusRow = arg === "access" && project;
    if (focusRow) open.add(project);
    if (!shown) {
      shown = true; modal.hidden = false; render(); loadBox(); BM.store.loadSession();
      modal.querySelector("[data-close]").focus({preventScroll: true, focusVisible: false});
    } else if (focusRow) paint("access");
    if (which === "screens") modal.querySelector("#s-screens").scrollIntoView({block: "start"});
    // #/settings/alerts and #/settings/backups (the home "to set up" list) open at that row.
    if (which === "settings" && SECTION_ARGS.has(arg)) modal.querySelector(`#s-${arg}`).scrollIntoView({block: "start"});
    if (focusRow) { pendingFocus = project; focusGrant(); }
  }
  /** Scroll to and flash the project's Access row; waits for the catalog when it has not arrived yet. */
  function focusGrant() {
    const el = pendingFocus && modal.querySelector(`[data-grant="${CSS.escape(pendingFocus)}"]`);
    if (!el) return;
    pendingFocus = null;
    el.scrollIntoView({block: "center"});
    el.classList.remove("hl"); void el.offsetWidth; el.classList.add("hl");
  }
  function close() {
    if (!shown) return;
    shown = false; modal.hidden = true; editing = null; form = {}; chan = {type: "ntfy", edit: null}; open.clear(); pendingFocus = null;
    modal.innerHTML = ""; modal._bmHtml = null;
    saveAppearance();
  }

  /* ---------- interaction ---------- */
  function formValues(f) {
    const v = Object.fromEntries(new FormData(f));
    v.lifecycle_external = f.elements.lifecycle_external?.checked || false;
    v.backend = form.backend || f.querySelector("[data-set=backend][aria-checked=true]")?.dataset.val || "b2";
    return v;
  }
  async function signOut(button) {
    button.disabled = true; button.classList.add("busy");
    try {
      const r = await fetch("/__boxmunge/csrf", {cache: "no-store", credentials: "same-origin"});
      if (!r.ok) throw new Error(`Cannot prepare sign-out (HTTP ${r.status}).`);
      const {csrf} = await r.json();
      if (typeof csrf !== "string" || !csrf) throw new Error("Sign-out did not get a security token.");
      const out = await fetch("/__boxmunge/logout", {method: "POST", credentials: "same-origin", redirect: "manual", headers: {"X-CSRF-Token": csrf}});
      if (!out.ok) throw new Error(`Sign-out failed (HTTP ${out.status}).`);
      location.assign("/" + location.search);
    } catch (e) { BM.ui.toast(`${e.message} Reload and try again.`, "warn", "warn"); button.disabled = false; button.classList.remove("busy"); }
  }
  async function onClick(e) {
    const t = e.target.closest("button, a"); if (!t || !modal.contains(t)) return;
    const d = t.dataset;
    if ("close" in d) { BM.router.closeOverlay(); return; }
    if (d.themePick) { box = {...box, theme: d.themePick}; await setTheme(box.theme); BM.emit("theme"); paint("look"); return; }
    if (d.set === "mode") { box = {...box, mode: d.val}; applyMode(); paint("look"); return; }
    if (d.set === "browser") { store("mode", d.val); applyMode(); paint("look"); return; }
    if (d.set === "backend") { form.backend = d.val; captureAndRepaint(); return; }
    if (d.allow) { open.has(d.allow) ? open.delete(d.allow) : open.add(d.allow); paint("access"); return; }
    if (d.copy) { BM.ui.copy(d.copy); return; }
    if (d.edit) { editing = d.edit; form = {}; paint("box"); modal.querySelector(`[data-form=${d.edit}] input:not([type=checkbox])`)?.focus(); return; }
    if ("cancel" in d) { editing = null; form = {}; paint("box"); return; }
    if ("reloadBox" in d) { boxError = null; loadBox(); return; }
    if (d.clear) {
      const offsite = d.clear === "offsite";
      try { if (await write(offsite ? "settings.clear_offsite" : "settings.clear_alerts", offsite ? "/api/settings/clear-offsite" : "/api/settings/clear-alerts", {}, offsite ? "Stop off-site backups" : "Turn off alerts", t)) BM.ui.toast(offsite ? "Off-site backups off" : "Alerts off"); }
      catch (err) { BM.ui.toast(BM.words.say(err.message), "warn", "warn"); }
      return;
    }
    if ("testAlerts" in d || d.testChan) { await testAlert(t, d.testChan || null); return; }
    if ("addChan" in d) { editing = "channel"; chan = {type: "ntfy", edit: null}; openChannelForm(); return; }
    if (d.chanType) {
      if (d.chanType === "pushover") { editing = "alerts"; paint("alerts"); return; }
      chan = {...chan, type: d.chanType}; captureAndRepaint(); return;
    }
    if (d.editChan) {
      const c = (boxSettings?.channels || []).find(x => x.name === d.editChan); if (!c) return;
      editing = "channel"; chan = {type: c.type, edit: c}; openChannelForm(); return;
    }
    if (d.clearChan) {
      try { if (await write("settings.clear_alert_channel", "/api/settings/clear-alert-channel", {name: d.clearChan}, `Remove ${d.clearChan}`, t)) BM.ui.toast(`${d.clearChan} removed`); }
      catch (err) { BM.ui.toast(BM.words.say(err.message), "warn", "warn"); }
      return;
    }
    if ("resetLayout" in d) { BM.customise.reset(); return; }
    if ("refreshAccess" in d) { BM.emit("grants-changed"); BM.store.loadSession(); BM.ui.toast("Checking access", "refresh"); return; }
    if ("signout" in d) signOut(t);
  }
  function openChannelForm() { paint("alerts"); modal.querySelector("[data-form=channel] input:not([readonly]):not([type=checkbox])")?.focus(); }
  /** A test alert to one channel (name) or to all; the result shows as a toast and in each channel's state. */
  async function testAlert(button, name) {
    button.classList.add("busy"); button.disabled = true; BM.ui.toast("Sending a test alert…", "refresh");
    try {
      if (name) { await BM.http.post("/api/settings/test-alert-channel", {name}); BM.ui.toast(`Test alert sent to ${name}`); }
      else {
        const r = await BM.http.post("/api/settings/test-alerts", {}), rows = r?.channels || [];
        const missed = rows.filter(c => !c.delivered).map(c => c.name);
        if (missed.length) BM.ui.toast(`Test alert missed ${missed.join(", ")}`, "warn", "warn"); else BM.ui.toast("Test alert sent to every channel");
      }
    } catch (err) { BM.ui.toast(BM.words.say(err.message), "warn", "warn"); }
    finally { button.classList.remove("busy"); button.disabled = false; loadBox(); }
  }
  /** Re-render the open form (S3 adds fields) without losing what was typed; secrets are typed again. */
  function captureAndRepaint() {
    const f = modal.querySelector("form[data-form]"); if (!f) return;
    const typed = Object.fromEntries(new FormData(f));
    const host = f.parentElement; BM.ui.patch(host, PARTS[editing === "offsite" ? "backups" : "alerts"]());
    for (const [k, v] of Object.entries(typed)) {
      const input = host.querySelector(`input[name="${k}"]:not([type=password]):not([type=checkbox]):not([readonly])`);
      // A name still at the old type's default follows the new type.
      if (input) input.value = k === "name" && v in BM.alerts.TYPES ? chan.type : v;
    }
  }
  function onChange(e) {
    const t = e.target;
    if (t.dataset.pref === "glass") { store("glass", t.checked ? "on" : "off"); applyMode(); }
    else if (t.dataset.pref === "system") { store("system", t.checked ? "on" : "off"); paint("access"); BM.emit("prefs", prefs()); }
    else if (t.name === "lifecycle_external") { form.external = t.checked; captureAndRepaint(); }
    else if (t.name === "provider") form.provider = t.value;   // kept across repaints, as backend is
  }
  async function onSubmit(e) {
    const f = e.target.closest("form[data-form]"); if (!f) return;
    e.preventDefault();
    const button = f.querySelector("[type=submit]"), v = formValues(f), offsite = f.dataset.form === "offsite";
    if (f.dataset.form === "channel") {
      v.allow_private = f.elements.allow_private?.checked || false;
      try {
        const params = BM.alerts.logic.channelParams(f.dataset.type, v);
        if (await write("settings.set_alert_channel", "/api/settings/set-alert-channel", params, `Save ${params.name}`, button)) {
          chan = {type: "ntfy", edit: null}; BM.ui.toast(`${params.name} saved`);
        }
      } catch (err) { BM.ui.toast(BM.words.say(err.message), "warn", "warn"); }
      return;
    }
    try {
      const params = offsite ? offsiteParams(v) : {user_key: v.user_key.trim(), app_token: v.app_token.trim()};
      if (await write(offsite ? "settings.set_offsite" : "settings.set_alerts", offsite ? "/api/settings/set-offsite" : "/api/settings/set-alerts", params, offsite ? "Save off-site backup" : "Save alert keys", button)) {
        form = {}; BM.ui.toast(offsite ? "Off-site backup saved" : "Alerts saved");
      }
    } catch (err) { BM.ui.toast(BM.words.say(err.message), "warn", "warn"); }
  }

  function init() {
    modal = BM.ui.$("#settings");
    modal.addEventListener("click", onClick);
    modal.addEventListener("change", onChange);
    modal.addEventListener("submit", onSubmit);
    BM.on("catalog", () => { paint("access"); if (shown) focusGrant(); });
    BM.on("session", () => paint("account"));
    BM.on("snapshot", () => { paint("claim"); paint("access"); if (shown) focusGrant(); });
    BM.on("theme", () => { if (shown) paint("look"); });
  }

  BM.settings = {init, open: openModal, close, applyAppearance, prefs,
    logic: {resolveMode, themeList, offsiteLine, access, pluginName, grantLine, claimLine, offsiteParams, providerOptions}};
})();
