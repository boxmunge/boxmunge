/* SPDX-License-Identifier: Apache-2.0 */
/* Settings → Alerts: the box's alert channels (Pushover, ntfy, Telegram, Discord, Slack, a webhook).
   Markup and pure logic only; settings.js owns the modal, its state and the passkey writes.
   Secrets are write-only: the server sends them masked (last four characters) and no form re-fills one. */
"use strict";
(() => {
  const {esc, ic, tip} = BM.ui;
  const NAME = /^[a-z0-9][a-z0-9-]{0,31}$/;
  /* Each type's form: [field, label, kind, required, hint]. kind: text | secret | toggle. */
  const TYPES = {
    pushover: {label: "Pushover", fields: []},
    ntfy: {label: "ntfy", fields: [
      ["topic", "Topic", "secret", true, "On ntfy.sh the topic is the password: pick one nobody can guess."],
      ["server", "Server", "text", false, "Leave empty for ntfy.sh."],
      ["token", "Token", "secret", false, "An access token, if your server needs one."],
      ["allow_private", "Private network", "toggle", false, "Allow a server on your own network (http or a private address)."]]},
    telegram: {label: "Telegram", fields: [
      ["bot_token", "Bot token", "secret", true, "From @BotFather."],
      ["chat_id", "Chat ID", "text", true, "A number (groups start with -) or @channelname."]]},
    discord: {label: "Discord", fields: [["webhook_url", "Webhook URL", "secret", true, "Channel settings → Integrations → Webhooks."]]},
    slack: {label: "Slack", fields: [["webhook_url", "Webhook URL", "secret", true, "An incoming webhook URL from your Slack app."]]},
    webhook: {label: "Webhook", fields: [
      ["webhook_url", "URL", "secret", true, "boxmunge POSTs JSON here: box, title, message, priority, component, time."],
      ["hmac_secret", "Signing secret", "secret", false, "64 hex characters (openssl rand -hex 32). Signs each POST."],
      ["allow_private", "Private network", "toggle", false, "Allow a receiver on your own network (http or a private address)."]]},
  };
  const ADDABLE = ["ntfy", "telegram", "discord", "slack", "webhook"];
  const typeLabel = type => TYPES[type]?.label || BM.fmt.humanise(type || "");

  /* ---------- pure logic (tests/starter_alerts.cjs) ---------- */
  /** One channel's state in a few words: {text, tone, tip}. Reasons and problems go in the tooltip. */
  function channelLine(ch, now = Date.now()) {
    if (ch?.last_problem) return {text: "Check needed", tone: "warn", tip: ch.last_problem};
    const last = ch?.last;
    if (!last) return {text: "No alert yet", tone: "stale", tip: "Test confirms it works."};
    const retry = last.retry_after && Date.parse(last.retry_after);
    if (Number.isFinite(retry) && retry > now) return {text: `Paused until ${BM.fmt.abs(last.retry_after)}`, tone: "warn", tip: last.reason || "The service asked boxmunge to wait."};
    if (last.ok) return {text: `Delivered ${BM.fmt.ago(last.at, now)}`, tone: "ok", tip: `Last alert delivered ${BM.fmt.abs(last.at)}.`};
    return {text: `Failed ${BM.fmt.ago(last.at, now)}`, tone: "danger", tip: last.reason || "The last alert was not delivered."};
  }
  /** The whole row's summary, for when nothing is set up. */
  function summary(settings) {
    const chans = settings?.channels || [];
    if (!chans.length) return {text: "Off", tone: "warn", tip: "Nobody is told when something breaks."};
    return null;
  }
  /** What a channel sends to, without a secret: a host, a chat, or for Pushover the user key's last four. */
  function where(ch) {
    if (ch.type === "pushover") return ch.secrets?.user_key || "";
    return String(ch.target || "").replace(/^https:\/\//, "");
  }
  /** Form values to set_alert_channel params: trimmed, empty optional fields left out. Throws on a missing field. */
  function channelParams(type, values) {
    const spec = TYPES[type];
    if (!spec || type === "pushover") throw new Error("Choose a channel type.");
    const name = String(values.name || "").trim();
    if (!NAME.test(name)) throw new Error("Name: lowercase letters, digits or -, up to 32.");
    if (name === "pushover") throw new Error("pushover is the Pushover channel's name. Choose another.");
    const params = {name, type};
    for (const [key, label, kind, required] of spec.fields) {
      if (kind === "toggle") { if (values[key] === true || values[key] === "on") params[key] = true; continue; }
      const v = String(values[key] ?? "").trim();
      if (v) params[key] = v; else if (required) throw new Error(`Fill in ${label}.`);
    }
    return params;
  }

  /* ---------- markup ---------- */
  const status = s => `<span class="st c-${s.tone}"${tip(s.tip)}>${esc(s.text)}</span>`;
  const ibtn = (icon, label, attrs, hint, pk = false) =>
    `<button class="btn sm ghost ibtn${pk ? " pk" : ""}" type="button" ${attrs} aria-label="${esc(label)}"${tip(pk ? `${hint} Asks for your passkey.` : hint)}>${ic(icon, "sm")}</button>`;
  function channelRow(ch, now) {
    const pushover = ch.type === "pushover", n = esc(ch.name);
    return `<div class="chan" data-chan="${n}"><span class="ct">${esc(typeLabel(ch.type))}</span>` +
      `<span class="nm"${tip(where(ch))}>${pushover ? "" : n}${pushover ? `<span class="t3">${esc(where(ch))}</span>` : ""}</span>` +
      `${status(channelLine(ch, now))}<span class="acts">` +
      ibtn("bolt", `Test ${ch.name}`, `data-test-chan="${n}"`, "Send a test alert here.") +
      ibtn("edit", `Change ${ch.name}`, pushover ? 'data-edit="alerts"' : `data-edit-chan="${n}"`, "Change.", true) +
      ibtn("x", `Remove ${ch.name}`, pushover ? 'data-clear="alerts"' : `data-clear-chan="${n}"`, "Remove.", true) +
      "</span></div>";
  }
  function brokenRow(b) {
    return `<div class="chan"><span class="ct">?</span><span class="nm">${esc(b.name)}</span>` +
      `<span class="st c-warn"${tip(`${b.problem}. Fix it in boxmunge.yml.`)}>Not used</span><span class="acts"></span></div>`;
  }
  /** The Alerts row: every channel with its state, then Add and Test all. */
  function listMarkup(settings, now = Date.now()) {
    const chans = settings?.channels || [], broken = settings?.broken || [], off = summary(settings);
    const add = `<button class="btn sm pk" type="button" data-add-chan${tip("Add a place to send alerts. Asks for your passkey.")}>${ic("plus", "sm")}Add</button>`;
    const all = chans.length > 1 ? `<button class="btn sm ghost" type="button" data-test-alerts${tip("Send a test alert to every channel.")}>${ic("bolt", "sm")}Test all</button>` : "";
    return (off && !broken.length ? `<div class="line">${status(off)}</div>` : "") +
      (chans.length || broken.length ? `<div class="chans">${chans.map(c => channelRow(c, now)).join("")}${broken.map(brokenRow).join("")}</div>` : "") +
      `<div class="line"><span class="grow"></span>${all}${add}</div>`;
  }
  const input = (name, label, value, attrs, hint) => `<label class="field"><span${tip(hint)}>${esc(label)}</span><input class="input" name="${name}" value="${esc(value)}" autocomplete="off" spellcheck="false" ${attrs}></label>`;
  /** The add or change form. edit: the channel being changed, or null to add one of `type`. */
  function formMarkup(type, edit, pushoverSet) {
    const choices = edit ? [] : (pushoverSet ? ADDABLE : ["pushover", ...ADDABLE]);
    const seg = choices.length ? `<div class="seg" role="radiogroup" aria-label="Channel type">` + choices.map(t =>
      `<button class="btn" type="button" role="radio" aria-checked="${t === type}" data-chan-type="${t}">${esc(typeLabel(t))}</button>`).join("") + "</div>" : "";
    const fields = TYPES[type].fields.map(([key, label, kind, required, hint]) => {
      if (kind === "toggle") return `<label class="line chk"><input type="checkbox" class="toggle" name="${key}"${edit?.allow_private ? " checked" : ""}><span${tip(hint)}>${esc(label)}</span></label>`;
      if (kind === "secret") return input(key, label, "", `type="password" autocomplete="new-password"${required ? " required" : ' placeholder="Optional"'}`, hint + (edit ? " Type it again: saved secrets are never shown." : ""));
      // A change keeps the non-secret values whole (an ntfy server's port and path too).
      const value = edit && (key === "server" || key === "chat_id") ? edit[key] || "" : "";
      return input(key, label, value, required ? "required" : 'placeholder="Optional"', hint);
    });
    const toggles = fields.filter(f => f.startsWith('<label class="line chk"')), boxes = fields.filter(f => !toggles.includes(f));
    const name = input("name", "Name", edit?.name || (type === "pushover" ? "" : type), edit ? "readonly required" : 'required pattern="[a-z0-9][a-z0-9-]{0,31}"', "How alerts and health name this channel.");
    return `<form class="sform" data-form="channel" data-type="${esc(type)}"${edit ? ` data-edit="${esc(edit.name)}"` : ""}>${seg ? `<div class="line">${seg}</div>` : ""}
      <div class="grid2">${name}${boxes.join("")}</div>${toggles.join("")}
      <div class="line end"><span class="t3 grow">A test alert is sent first.</span><button class="btn sm ghost" type="button" data-cancel>Cancel</button>` +
      `<button class="btn sm pk primary" type="submit"${tip("Asks for your passkey.")}>Save</button></div></form>`;
  }

  BM.alerts = {listMarkup, formMarkup, TYPES, ADDABLE, logic: {channelLine, summary, where, channelParams, typeLabel}};
})();
