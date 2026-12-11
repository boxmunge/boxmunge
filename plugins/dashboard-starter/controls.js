/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  let pending = null;
  let chosen = null;
  let busy = false;
  const config = BM.get("/api/ui").then(async (r) => {
    const body = await r.json();
    if (!body.ok) throw new Error(body.error?.message || "Controls are unavailable.");
    const ui = body.data;
    if (!ui.fixture && !/^https:\/\/[a-z0-9.-]+$/.test(ui.auth_origin)) throw new Error("The API returned an invalid gate origin. Ask the operator to check ui setup.");
    $("environment").textContent = ui.fixture ? "TEST MODE · Test operator. Local app actions may change dev data; no real passkey is used." : "Signed in through the platform gate. App controls use your current session or a fresh passkey.";
    return ui;
  });
  config.catch(() => { $("environment").textContent = "Observe preview. Start apid with --dev-controls and the preview with --controls for the synthetic app demo."; });

  function node(tag, text) {
    const value = document.createElement(tag);
    if (text !== undefined) { value.textContent = text; value.dataset.protected = ""; }
    if (tag === "button") value.className = "bm-btn";
    if (tag === "textarea") { value.className = "bm-input"; value.dataset.protected = ""; }
    if (tag === "pre") value.className = "bm-code";
    return value;
  }
  async function request(path, body) {
    const response = await fetch(path, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body), cache: "no-store"});
    const result = await response.json();
    if (!response.ok || !result.ok) throw new Error(result.error?.message || "Action failed. Inspect the job and app state before trying again.");
    return result.data;
  }
  function message(text) { $("action-status").textContent = text; }
  async function execute(call, approvalId) {
    const path = call.action === "app.action" ? "/api/app-action" : "/api/platform-action";
    const params = call.action === "app.action" ? {...call.params} : {params: call.params, action: call.action};
    const job = await request(path, {...params, ...(approvalId ? {approval_id: approvalId} : {})});
    message(`Job ${job.id} · ${job.state}. Follow its event log below.`);
    window.dispatchEvent(new CustomEvent("boxmunge-job", {detail: job.id}));
  }
  function clearPending() {
    if (pending) clearTimeout(pending.timeout);
    pending = null;
  }
  window.addEventListener("boxmunge-approval", async (event) => {
    const state = event.detail;
    if (!pending || state.approval_id !== pending.id || state.status === "pending") return;
    const call = pending.call, id = pending.id;
    clearPending();
    if (state.status !== "approved") {
      message("Approval is " + state.status + ". Inspect project state, then start again.");
      return;
    }
    try { await execute(call, id); } catch (error) { message(error.message); }
  });
  async function start(call) {
    if (pending || chosen || busy) { message("Finish or close the open approval window before starting another action."); return; }
    busy = true;
    try {
      await config;
      if (call.risk !== "low") {
        chosen = call;
        $("confirm-plan").textContent = `${call.description}\nProject: ${call.params.project}\nAction: ${call.action}\nArguments: ${JSON.stringify(call.params)}\n\nThe next screen is owned by the platform. Check its pinned plan before using your passkey.`;
        $("confirm-action").showModal();
      } else await execute(call);
    } catch (error) { message(error.message); }
    finally { busy = false; }
  }
  $("confirm-cancel").addEventListener("click", () => { chosen = null; $("confirm-action").close(); });
  $("confirm-action").addEventListener("cancel", () => { chosen = null; });
  $("confirm-continue").addEventListener("click", async () => {
    if (!chosen || pending) return;
    const call = chosen; chosen = null;
    const popup = window.open("about:blank", "_blank", "popup,width=560,height=700");
    $("confirm-action").close();
    if (!popup) { message("The approval window was blocked. Allow popups for this dashboard, then click the action again."); return; }
    try {
      const ui = await config;
      const approval = await request("/api/approval", {action: call.action, params: call.params, return_to: location.pathname + location.search + location.hash});
      if (!/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(approval.approval_id)) throw new Error("Invalid approval id from the API.");
      const url = new URL(approval.approve_url, location.origin);
      const testGate = ui.fixture && ui.test_gate === true;
      const origin = ui.fixture && !testGate ? location.origin : ui.auth_origin;
      const expectedPath = (ui.fixture && !testGate ? "/fixture-approve/" : "/approve/") + approval.approval_id;
      if (url.origin !== origin || url.pathname !== expectedPath || url.search || url.hash || url.username || url.password) throw new Error("Approval URL did not match the platform gate. Nothing was sent.");
      pending = {call, id: approval.approval_id};
      pending.timeout = setTimeout(() => { clearPending(); message("Approval expired. Inspect project state, then request a new action."); }, 120000);
      popup.location.replace(url.href);
      message(ui.fixture ? "Confirm the synthetic approval in the fixture window." : "Check the platform plan in the approval window and use your passkey.");
    } catch (error) { popup.close(); clearPending(); message(error.message); }
  });

  function projectTier(entry, project) {
    return entry?.project_tiers?.[project] ?? entry?.all_tier ?? entry?.effective_tier;
  }
  function example(schema) {
    const value = {};
    for (const key of schema.required || []) {
      const field = schema.properties[key];
      value[key] = field.enum?.[0] ?? field.const ?? (field.type === "integer" ? field.minimum ?? 1 : field.type === "boolean" ? false : field.type === "object" ? {} : field.type === "array" ? [] : "");
    }
    return value;
  }

  const platform = new Set(["project.pause", "project.resume", "project.backup", "project.unstage", "project.rescan", "project.deploy", "project.stage", "project.promote", "project.rollback", "project.restore"]);
  async function platformButtons(project, block, grants, read) {
    const ui = await config;
    if (ui.fixture) return; // fixture workers only change synthetic app counters
    const result = await grants;
    if (!result.ok) throw new Error(result.error?.message || "Platform actions are unavailable.");
    const section = node("div"); section.append(node("h4", "Platform actions"));
    for (const action of result.data.actions.filter((a) => platform.has(a.name) && projectTier(a, project) === "operate")) {
      const button = node("button", action.name.slice("project.".length)); button.type = "button";
      button.dataset.risk = action.risk === "low" ? "session" : "passkey";
      const risk = node("span", button.dataset.risk); risk.className = "bm-btn__risk"; risk.dataset.risk = button.dataset.risk; button.append(risk);
      button.title = action.summary;
      if (action.name === "project.backup") {
        const reason = await BM.backupReason(project, read);
        if (reason) { button.disabled = true; button.title = reason; section.append(node("p", reason)); }
      }
      button.addEventListener("click", () => start({action: action.name, params: {project}, risk: action.risk, description: action.summary}));
      section.append(button);
    }
    block.append(section);
  }

  window.appPanels = async (project, parent, isCurrent, read = BM.api) => {
    const reads = [];
    const block = node("section");
    block.append(node("h3", "App data and actions"), node("p", "Reading the project's declared admin endpoints…"));
    parent.append(block);
    const platformBlock = node("section"); parent.prepend(platformBlock);
    try {
      await config;
      const grants = BM.get("/api/catalog").then((r) => r.json()); // one grant read per render
      await platformButtons(project, platformBlock, grants, read).catch((error) => { platformBlock.append(node("p", error.message)); });
      const response = await BM.get(`/api/app-catalog?project=${encodeURIComponent(project)}`);
      const result = await response.json();
      if (!result.ok) throw new Error(result.error?.message || "App admin endpoints are unavailable.");
      if (!isCurrent()) return;
      const permission = await grants;
      if (!permission.ok) throw new Error(permission.error?.message || "Plugin grant is unavailable.");
      const canOperate = projectTier(permission.data.actions.find((a) => a.name === "app.action"), project) === "operate";
      block.replaceChildren(node("h3", "App data and actions"));
      for (const item of result.data.data) {
        const panel = node("div"); panel.append(node("h4", item.name));
        const output = node("pre", "Loading…"); panel.append(output); block.append(panel);
        const more = node("button", "Load more"); more.type = "button"; more.hidden = true; panel.append(more);
        let cursor, argumentsInput;
        if (item.params_schema) {
          const label = node("label", "Read parameters");
          argumentsInput = node("textarea"); argumentsInput.value = JSON.stringify(example(JSON.parse(item.params_schema)), null, 2);
          argumentsInput.setAttribute("aria-label", `Parameters for ${item.name}`); label.append(argumentsInput); panel.prepend(label);
          const read = node("button", "Read data"); read.type = "button";
          read.addEventListener("click", () => { cursor = undefined; more.hidden = true; load(); }); panel.append(read);
        }
        const load = async () => {
          more.disabled = true;
          try {
            const params = {project, name: item.name};
            if (cursor !== undefined) params.cursor = cursor;
            if (argumentsInput) params.arguments = JSON.stringify(JSON.parse(argumentsInput.value));
            const response = await BM.get(`/api/app-data?${new URLSearchParams(params)}`);
            const body = await response.json();
            if (!body.ok) throw new Error(body.error?.message || "App data is unavailable.");
            if (!isCurrent()) return;
            const text = JSON.stringify(JSON.parse(body.data.json), null, 2);
            output.textContent = cursor === undefined ? text : `${output.textContent}\n${text}`;
            cursor = body.data.next_cursor;
            more.hidden = cursor === undefined;
          } catch (error) { panel.append(node("p", error.message)); }
          finally { more.disabled = false; }
        };
        more.addEventListener("click", load); reads.push(load());
      }
      for (const action of result.data.actions) {
        const form = node("div");
        const label = node("label", `${action.description} · ${action.risk === "low" ? "login session" : "fresh passkey"}`);
        const input = node("textarea"); input.rows = 3; input.setAttribute("aria-label", `JSON arguments for ${action.name}`);
        const schema = JSON.parse(action.params_schema);
        input.value = JSON.stringify(example(schema), null, 2); label.append(input);
        const button = node("button", action.description); button.type = "button";
        button.dataset.risk = action.risk === "low" ? "session" : "passkey";
        const risk = node("span", button.dataset.risk); risk.className = "bm-btn__risk"; risk.dataset.risk = button.dataset.risk; button.append(risk);
        button.disabled = !canOperate;
        if (!canOperate) button.title = "This plugin has observe access to this project.";
        button.addEventListener("click", () => {
          try {
            const args = JSON.parse(input.value);
            if (!args || Array.isArray(args) || typeof args !== "object") throw new Error("Arguments must be a JSON object.");
            start({action: "app.action", params: {project, name: action.name, arguments: JSON.stringify(args)}, risk: action.risk, description: action.description});
          } catch (error) { message(error.message); }
        });
        form.append(label, button); block.append(form);
      }
      if (!result.data.data.length && !result.data.actions.length) block.append(node("p", "This project declares no app data or actions."));
      await Promise.all(reads);
    } catch (error) { if (isCurrent()) block.replaceChildren(node("h3", "App data and actions"), node("p", error.message)); }
  };
  window.bmStartAction = start;
  window.addEventListener("pagehide", clearPending);
})();
