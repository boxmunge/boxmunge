/* SPDX-License-Identifier: Apache-2.0 */
/* Status screens (TV walls) inside Settings: list, New, Extend, End. Settings calls BM.screens.mount(el).
   Every change runs through BM.actions with a passkey; the list is read on mount and after each change,
   never on a timer. The pairing link from New shows once, inside the new screen's row, with Open here and
   Copy link; it is never stored. Open here pairs this browser too: the gate keeps the owner session apart. */
"use strict";
(() => {
  const S = BM.screenStrings, {esc, ic, tip, patch, when, toast} = BM.ui;
  const INLINE = {"walls.create": "/api/status-screens/create", "walls.extend": "/api/status-screens/extend", "walls.end": "/api/status-screens/end"};
  const CODE = /^\?code=[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$/;
  let host = null, walls = null, support = null, failure = null, pairing = null /* {id, url} */, pairTimer = 0, listing = null, turn = 0;
  const bound = new WeakSet();
  const say = (text, fallback) => BM.words.say(text, fallback);

  function mount(el) {
    host = el;
    if (!bound.has(el)) { bound.add(el); el.addEventListener("click", onClick); }
    render(); load();
  }
  function load() {
    if (listing) return listing;
    const mine = turn;
    listing = BM.http.post("/api/status-screens", {}).then(value => {
      if (mine !== turn) return;
      if (!Array.isArray(value?.walls) || !["on", "denied", "unset"].includes(value.support)) throw new Error(S.invalidList);
      walls = value.walls; support = value.support; failure = null;
    }).catch(error => { if (mine === turn) failure = error.status === 403 ? S.unavailable : say(error.message, S.listFailed); })
      .finally(() => { listing = null; render(); });
    return listing;
  }
  async function reload() { if (listing) await listing; return load(); }

  /* ---------- markup ---------- */
  const layoutTitle = id => BM.cache.peek("/api/layouts")?.layouts?.find(record => record.id === id)?.document?.title || BM.fmt.humanise(id);
  function pairMarkup(label) {
    return `<div class="scr-pair" role="status">
      <div class="scr-pair-h">${ic("check", "sm")}<b>${label ? S.pairReady(esc(label)) : S.pairTitle}</b>
        <button class="btn ghost ibtn sm" data-act="dismiss" aria-label="${S.dismiss}"${tip(S.dismiss)}>${ic("x", "sm")}</button></div>
      <code class="mono scr-code">${esc(pairing.url)}</code>
      <div class="scr-pair-acts"><button class="btn sm" data-act="copy" aria-label="${S.copy}">${ic("copy", "sm")}${S.copy}</button>
        <a class="btn sm" data-act="open" href="${esc(pairing.url)}" target="_blank" rel="noopener noreferrer"${tip(S.openTip, S.open)}>${S.open}</a></div>
      <p class="t2">${S.pairNote}</p></div>`;
  }
  function row(screen) {
    const name = esc(screen.label), seen = screen.last_seen ?? screen.seen ?? screen.last_used;
    const paired = pairing && pairing.id === screen.id ? pairMarkup(screen.label) : "";
    return `<div class="scr-entry"><div class="scr-row" data-id="${esc(screen.id)}" data-label="${name}">
      <div class="scr-main"><b class="scr-l">${name}</b>
        <span class="scr-sub"><span>${esc(layoutTitle(screen.layout))}</span><span>${esc(screen.project || S.wholeBox)}</span>
        <span>${S.ends} ${when(screen.expires)}</span><span>${seen ? `${S.seen} ${when(seen)}` : S.neverSeen}</span></span></div>
      <div class="scr-acts">
        <button class="btn ghost ibtn sm pk" data-act="extend" aria-label="${S.extend} ${name}"${tip(S.extendTip, S.extend)}>${ic("upgrade")}</button>
        <button class="btn ghost ibtn sm pk scr-end" data-act="end" aria-label="${S.end} ${name}"${tip(S.endTip, S.end)}>${ic("x")}</button>
      </div></div>${paired}</div>`;
  }
  function markup() {
    const off = support === "denied", unavailable = failure === S.unavailable;
    const head = unavailable ? "" : `<div class="scr-h"><span class="t2">${walls ? S.count(walls.length) : ""}</span>
      <button class="btn sm pk" data-act="new" aria-label="${S.newTitle}"${off || !walls ? " disabled" : ""}${tip(S.newTip, S.newTitle)}>${ic("plus", "sm")}${S.new}</button></div>`;
    // The link sits in its screen's row; it stands alone only while that row is not listed.
    const pair = pairing && !walls?.some(screen => screen.id === pairing.id) ? pairMarkup("") : "";
    const error = unavailable ? `<p class="empty">${esc(failure)}</p>` : failure ? `<p class="scr-err c-danger">${ic("warn", "sm")}<span>${esc(failure)}</span></p>` : "";
    const list = walls === null ? (failure ? "" : `<p class="empty">${S.loading}</p>`) : off ? `<p class="empty">${S.off}</p>`
      : walls.length ? `<div class="rows scr-list">${walls.map(row).join("")}</div>` : `<p class="empty">${S.empty}</p>`;
    return `<div class="scr">${head}${pair}${error}${list}</div>`;
  }
  function render() { if (host) patch(host, markup()); }

  /* ---------- changes ---------- */
  function run(action, params, label, button) {
    const mine = turn;
    // Called with no await before it, so the passkey window opens inside the click.
    return BM.actions.run({action, params, label, passkey: true, inline: INLINE[action]}, button).then(async outcome => {
      if (mine !== turn) return outcome;
      if (outcome.ok) await reload();
      return outcome;
    });
  }
  function createParams(values, usable) {
    const label = String(values.label || "").trim();
    if (!label || Array.from(label).length > 40 || /[\p{C}]/u.test(label)) throw new Error(S.labelError);
    const layout = usable.find(record => record.id === values.layout);
    if (!layout) throw new Error(S.layoutError);
    if (!S.daysOptions.includes(values.days)) throw new Error(S.daysError);
    const params = {label, layout: layout.id, days: values.days};
    if (layout.document.scope === "project") {
      if (!BM.store.projects().some(row => row.project === values.project)) throw new Error(S.projectError);
      params.project = values.project;
    }
    return params;
  }
  const dayOptions = () => S.daysOptions.map(days => ({value: days, label: S.daysLabel(days)}));
  async function create(button) {
    let usable;
    try { usable = (await BM.cache.read("/api/layouts", {maxAge: 60000})).layouts.filter(record => record.document && !record.error); }
    catch (error) { toast(say(error.message, S.noLayouts), "warn", "warn"); return; }
    if (!usable.length) { toast(S.noLayouts, "warn", "warn"); return; }
    const projects = BM.store.projects().map(row => row.project);
    const fields = [
      {name: "label", label: S.label, type: "string", required: true, maxLength: 40, help: S.labelTip},
      {name: "layout", label: S.layout, type: "enum", value: usable[0].id, options: usable.map(record => ({value: record.id, label: record.document.title}))}];
    if (projects.length && usable.some(record => record.document.scope === "project"))
      fields.push({name: "project", label: S.project, type: "enum", required: false, value: projects[0], help: S.projectTip, options: projects.map(name => ({value: name, label: name}))});
    fields.push({name: "days", label: S.days, type: "enum", value: 30, options: dayOptions()});
    const values = await BM.sheets.ask({title: S.newTitle, confirmLabel: S.create, passkey: true, fields});
    if (!values) return;
    let params;
    try { params = createParams(values, usable); } catch (error) { toast(error.message, "warn", "warn"); return; }
    const outcome = await run("walls.create", params, S.newTitle, button);
    if (outcome.ok) showPairing(outcome.data);
  }
  async function extend(id, label, button) {
    const days = await BM.sheets.ask({title: S.extendTitle(label), help: S.extendHelp,confirmLabel: S.extend, passkey: true, choices: dayOptions()});
    if (days === null || days === undefined) return;
    run("walls.extend", {id, days}, S.extendTitle(label), button);
  }
  function showPairing(result) {
    let url;
    try { url = new URL(result?.url); } catch { url = null; }
    if (!url || url.origin !== location.origin || url.pathname !== "/__boxmunge/wall" || url.hash || url.username || url.password || !CODE.test(url.search)) {
      failure = S.pairInvalid; render(); return;
    }
    pairing = {id: typeof result.id === "string" ? result.id : null, url: url.href}; clearTimeout(pairTimer);
    pairTimer = setTimeout(clearPairing, 600000);   // the link itself expires after 10 minutes
    render();
  }
  function clearPairing() { clearTimeout(pairTimer); pairing = null; render(); }
  function onClick(event) {
    const button = event.target.closest("[data-act]");
    if (!button || button.disabled) return;
    const act = button.dataset.act, row = button.closest("[data-id]");
    const id = row?.dataset.id, label = row?.dataset.label;
    if (act === "new") create(button);
    else if (act === "extend") extend(id, label, button);
    else if (act === "end") run("walls.end", {id}, `${S.end} ${label}`, button);
    else if (act === "copy" && pairing) BM.ui.copy(pairing.url);
    else if (act === "open") setTimeout(clearPairing, 0);   // the link works once; the new tab has used it
    else if (act === "dismiss") clearPairing();
  }
  BM.on("session-expired", () => { turn++; listing = null; walls = support = null; failure = null; clearPairing(); });

  BM.screens = {mount};
})();
