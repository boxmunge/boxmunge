/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  let pending = null;
  let chosen = null;
  let busy = false;
  let config = null, activeCall = null;
  const jobCalls = new Map();
  function configuration() {
    if (config) return config;
    config = BM.get("/api/ui").then(async (r) => {
    const body = await BM.body(r);
    if (!body.ok) throw new Error(body.error?.message || "Controls are unavailable.");
    const ui = body.data;
    if (!ui.fixture && !/^https:\/\/[a-z0-9.-]+$/.test(ui.auth_origin)) throw new Error("The API returned an invalid gate origin. Ask the operator to check ui setup.");
    $("environment").textContent = ui.fixture ? "TEST MODE · Test operator. Local app actions may change dev data; no real passkey is used." : "Signed in through the platform gate. App controls use your current session or a fresh passkey.";
    return ui;
  });
    config = config.catch(error => { config = null; $("environment").textContent = error.message; throw error; });
    return config;
  }
  configuration().catch(() => {});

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
    const result = await BM.body(response);
    if (!response.ok || !result.ok) throw new Error(result.error?.message || "Action failed. Inspect the job and app state before trying again.");
    return result.data;
  }
  const screenEndpoints = new Map([
    ["walls.create", "/api/status-screens/create"],
    ["walls.extend", "/api/status-screens/extend"],
    ["walls.end", "/api/status-screens/end"],
  ]);
  window.bmExecuteStatusScreen = async (action, params, approvalId) => {
    const path = screenEndpoints.get(action);
    if (!path) throw new Error("Choose Create, Extend or End for a status screen.");
    if (typeof approvalId !== "string" || !/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(approvalId)) throw new Error("A status screen change needs a fresh approval id.");
    return request(path, {params, approval_id: approvalId});
  };
  function message(text, call = activeCall, state) {
    $("action-status").textContent = text;
    if (call) { call.statusText = text; if (state) call.statusState = state; }
    if (call?.feedback) call.feedback.textContent = text;
    if (call?.button && state) { call.button.dataset.state = state; call.button.disabled = state === "inflight"; }
    call?.onState?.(text, state);
  }
  function feedback(call) {
    if (!call.button) return;
    if (!call.onState) { call.feedback = node("p"); call.feedback.setAttribute("role", "status"); call.button.parentNode?.append(call.feedback); }
    message(`Preparing ${call.description}${call.params.project ? " for " + call.params.project : ""}…`, call, "inflight");
  }
  function bindAction(button, action, project, endpoint) {
    const call = [chosen, pending?.call, ...jobCalls.values()].find(call => call && call.action === action && call.params.project === project && (!endpoint || call.params.name === endpoint));
    if (!call) return;
    call.button = button; call.feedback = node("p", call.statusText || "Action pending.");
    call.feedback.setAttribute("role", "status"); button.parentNode?.append(call.feedback);
    button.dataset.state = call.statusState || "inflight";
    button.disabled = button.dataset.state === "inflight";
  }
  async function execute(call, approvalId) {
    if (call.inline) {
      await call.inline(approvalId);
      message(call.success || "Done.", call, "done");
      return;
    }
    const path = call.action === "app.action" ? "/api/app-action" : "/api/platform-action";
    const params = call.action === "app.action" ? {...call.params} : {params: call.params, action: call.action};
    const job = await request(path, {...params, ...(approvalId ? {approval_id: approvalId} : {})});
    jobCalls.set(job.id, call);
    message(`Job ${job.id} accepted · ${job.state}. Follow its event log below.`, call, "inflight");
    window.dispatchEvent(new CustomEvent("boxmunge-job", {detail: job.id}));
  }
  function clearPending() {
    if (pending) clearTimeout(pending.timeout);
    $("approval-abandon").hidden = true;
    pending = null;
  }
  window.addEventListener("boxmunge-job-result", event => {
    const job = event.detail, call = jobCalls.get(job.id);
    if (!call) return;
    message(`Job ${job.id} · ${job.state}${job.error ? " · " + JSON.stringify(job.error) : ""}`, call, job.state === "succeeded" ? "done" : "failed");
    jobCalls.delete(job.id);
  });
  $("approval-abandon").addEventListener("click", () => {
    if (!pending) return;
    const call = pending.call; pending.popup.close(); clearPending(); busy = false;
    message("Cancelled. No action was submitted. Close the approval window: a passkey used there now will not run this action, and the unused approval expires within two minutes.", call, "denied");
  });
  // The approval's server-side state is the only source of truth. The popup
  // handle is not: the gate sends COOP same-origin, so once the popup reaches
  // the gate the opener sees popup.closed === true while it is still open.
  const APPROVAL_LIFETIME_MS = 120000, RECHECK_MS = 5000;
  const approvalEnded = {
    expired: "Approval expired before it was used. No action was submitted. Request the action again.",
    failed: "That approval was already used or failed. No action was submitted from this page. Inspect project state before retrying.",
    unavailable: "The platform no longer lists this approval (expired or removed). No action was submitted. Request the action again.",
  };
  async function settle(state) {
    if (!pending || state.approval_id !== pending.id || state.status === "pending") return;
    const call = pending.call, id = pending.id;
    clearPending();
    if (state.status !== "approved") {
      busy = false; message(approvalEnded[state.status] || `Approval is ${state.status}. No action was submitted. Inspect project state, then start again.`, call, "denied");
      return;
    }
    busy = true;
    try { await execute(call, id); } catch (error) { message(error.message, call, "failed"); } finally { busy = false; }
  }
  window.addEventListener("boxmunge-approval", event => settle(event.detail));
  // Approval changes arrive over the live stream. Past the approval's own
  // lifetime, read its state from the platform rather than assuming expiry.
  function checkLater(id, delay) {
    if (pending?.id !== id) return;
    pending.timeout = setTimeout(async () => {
      try {
        const state = (await BM.api("/api/approvals")).approvals.find(item => item.approval_id === id);
        if (state?.status === "pending") checkLater(id, RECHECK_MS);
        else await settle(state || {approval_id: id, status: "unavailable"});
      } catch (error) {
        if (pending?.id !== id) return;
        message(`Cannot read the approval state (${error.message}). Retrying; use Cancel approval to stop waiting.`, pending.call);
        checkLater(id, RECHECK_MS);
      }
    }, delay);
  }
  async function start(call) {
    if (pending || chosen || busy) { message("Finish or cancel the pending approval before starting another action."); return false; }
    busy = true; activeCall = call; feedback(call);
    try {
      await configuration();
      if (call.risk !== "low") {
        chosen = call;
        const details = call.inline ? call.description : `${call.description}\nProject: ${call.params.project}\nAction: ${call.action}\nArguments: ${JSON.stringify(call.params)}`;
        $("confirm-plan").textContent = `${details}\n\nThe next screen is owned by the platform. Check its pinned plan before using your passkey.`;
        $("confirm-action").showModal();
      } else await execute(call);
    } catch (error) { message(error.message, call, "failed"); return false; }
    finally { busy = false; }
    return true;
  }
  $("confirm-cancel").addEventListener("click", () => { message("Action cancelled.", chosen, "denied"); chosen = null; $("confirm-action").close(); });
  $("confirm-action").addEventListener("cancel", () => { message("Action cancelled.", chosen, "denied"); chosen = null; });
  $("confirm-continue").addEventListener("click", async () => {
    if (!chosen || pending) return;
    const call = chosen; chosen = null; busy = true;
    const popup = window.open("about:blank", "_blank", "popup,width=560,height=700");
    $("confirm-action").close();
    if (!popup) { busy = false; message("The approval window was blocked. Allow popups for this dashboard, then click the action again.", call, "failed"); return; }
    try {
      const ui = await configuration();
      const approval = await request("/api/approval", {action: call.action, params: call.params, return_to: location.pathname + location.search + location.hash});
      if (!/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(approval.approval_id)) throw new Error("Invalid approval id from the API.");
      const url = new URL(approval.approve_url, location.origin);
      const testGate = ui.fixture && ui.test_gate === true;
      const origin = ui.fixture && !testGate ? location.origin : ui.auth_origin;
      const expectedPath = (ui.fixture && !testGate ? "/fixture-approve/" : "/approve/") + approval.approval_id;
      if (url.origin !== origin || url.pathname !== expectedPath || url.search || url.hash || url.username || url.password) throw new Error("Approval URL did not match the platform gate. Nothing was sent.");
      pending = {call, id: approval.approval_id, popup};
      $("approval-abandon").hidden = false;
      checkLater(approval.approval_id, APPROVAL_LIFETIME_MS);
      popup.location.replace(url.href);
      message((ui.fixture ? "Confirm the synthetic approval in the fixture window." : "Check the platform plan in the approval window and use your passkey.") + " This page waits for the platform's answer; use Cancel approval to stop waiting.");
    } catch (error) { popup.close(); clearPending(); busy = false; message(error.message, call, "failed"); }
  });

  function example(schema) {
    const value = {};
    for (const key of schema.required || []) {
      const field = schema.properties[key];
      value[key] = field.enum?.[0] ?? field.const ?? (field.type === "integer" ? field.minimum ?? 1 : field.type === "boolean" ? false : field.type === "object" ? {} : field.type === "array" ? [] : "");
    }
    return value;
  }

  const platform = new Set(["project.pause", "project.resume", "project.backup", "project.unstage", "project.rescan", "project.deploy", "project.stage", "project.promote", "project.rollback", "project.restore"]);
  function accessNote(project, block, reason) {
    const need = BM.grant(project, "manage"), note = document.createElement("div"); note.className = "bm-access";
    note.append(node("p", `Platform actions (pause, backup, deploy, rollback, restore) ${need.title.toLowerCase()}.${reason ? " " + reason : ""}`), node("pre", need.command));
    block.append(note);
  }
  async function platformButtons(project, block, grants, read) {
    const ui = await configuration();
    if (ui.fixture) return; // fixture workers only change synthetic app counters
    const result = await grants;
    if (!result.ok) throw new Error(result.error?.message || "Platform actions are unavailable.");
    const listed = result.data.actions.filter(action => platform.has(action.name));
    const actions = listed.filter(action => BM.actionAllowed(action, project));
    if (!actions.length) {
      // Not-permitted controls stay explained, never silently absent.
      accessNote(project, block); return;
    }
    const section = node("div"); section.className = "bm-actions"; section.append(node("h4", "Platform actions"));
    const detail = await read("/api/project?" + new URLSearchParams({project}));
    for (const action of actions) {
      const form = node("div"), fields = new Map();
      let reason = null;
      if (detail.lifecycle && action.name === "project.resume" && detail.lifecycle !== "paused") reason = "Resume is available when the project is paused.";
      if (detail.lifecycle === "paused" && action.name === "project.pause") reason = "This project is already paused.";
      if (["project.promote", "project.unstage"].includes(action.name) && detail.staging?.active === false) reason = "No staged release is available.";
      const schema = typeof action.params === "string" ? JSON.parse(action.params) : action.params || {properties: {}};
      for (const [key, field] of Object.entries(schema.properties || {})) {
        if (key === "project") continue;
        const label = node("label", field.description || key); label.className = "bm-field";
        let input;
        if (key === "snapshot") {
          input = node("select"); input.className = "bm-select";
          const backups = await read("/api/backups?" + new URLSearchParams({project}));
          for (const snapshot of backups.snapshots || []) {
            const option = node("option", `${snapshot.name} · ${snapshot.taken_at || "Time unknown"} · ${snapshot.status}`); option.value = snapshot.name;
            option.disabled = !["signed", "adopted"].includes(snapshot.status); input.append(option);
          }
          if (!(backups.snapshots || []).some(s => ["signed", "adopted"].includes(s.status))) reason = "No trusted snapshot is listed. Inspect backups over SSH before restoring.";
        } else if (field.enum) {
          input = node("select"); for (const value of field.enum) { const option = node("option", value); option.value = value; input.append(option); }
        } else {
          input = node("input"); input.type = field.type === "boolean" ? "checkbox" : field.type === "integer" ? "number" : "text"; input.className = "bm-input";
          if (key === "ref") { input.value = detail.deploy?.current_ref || ""; label.append(node("span", `Known releases: ${(detail.deploy?.history || []).map(r => r.ref).join(", ") || "None recorded"}`, "bm-small")); }
          if (field.minLength !== undefined) input.minLength = field.minLength;
          if (field.maxLength !== undefined) input.maxLength = field.maxLength;
          if (field.minimum !== undefined) input.min = field.minimum;
        }
        input.setAttribute("aria-label", `${action.name}: ${key}`); fields.set(key, {input, field}); label.append(input); form.append(label);
      }
      const button = node("button", action.name.slice("project.".length)); button.type = "button";
      button.dataset.risk = action.risk === "low" ? "session" : "passkey";
      const risk = node("span", button.dataset.risk); risk.className = "bm-btn__risk"; risk.dataset.risk = button.dataset.risk; button.append(risk);
      button.title = action.summary;
      if (action.name === "project.backup") {
        const reason = await BM.backupReason(project, read);
        if (reason) { button.disabled = true; button.title = reason; form.append(node("p", reason)); }
      }
      if (reason) { button.setAttribute("aria-disabled", "true"); button.title = reason; form.append(node("p", reason)); }
      button.addEventListener("click", () => {
        if (reason) return;
        const params = {project};
        try {
          for (const [key, {input, field}] of fields) {
            if (field.type === "boolean") { if (input.checked) params[key] = true; }
            else if (input.value) params[key] = field.type === "integer" ? Number(input.value) : input.value;
            else if (schema.required?.includes(key)) throw new Error(`Enter ${key} before continuing.`);
          }
          start({action: action.name, params, risk: action.risk, description: action.summary, button});
        } catch (error) { form.append(node("p", error.message)); }
      });
      form.append(button); section.append(form); bindAction(button, action.name, project);
    }
    block.append(section);
  }

  window.appPanels = async (project, parent, isCurrent, read = BM.api) => {
    const reads = [];
    const block = node("section");
    block.append(node("p", "Reading the project's declared admin endpoints…"));
    parent.append(block);
    const platformBlock = node("section"); platformBlock.className = "bm-platform"; parent.prepend(platformBlock);
    try {
      // Reads work without controls; only actions need the control configuration.
      const unavailable = await configuration().then(() => null, error => error.message);
      const grants = BM.get("/api/catalog").then((r) => BM.body(r)); // one grant read per render
      if (unavailable) accessNote(project, platformBlock, `Controls are unavailable: ${unavailable}`);
      else await platformButtons(project, platformBlock, grants, read).catch((error) => { platformBlock.append(node("p", error.message)); });
      const response = await BM.get(`/api/app-catalog?project=${encodeURIComponent(project)}`);
      const result = await BM.body(response);
      if (!result.ok) throw new Error(result.error?.message || "App admin endpoints are unavailable.");
      if (!isCurrent()) return;
      const permission = await grants;
      if (!permission.ok) throw new Error(permission.error?.message || "Plugin grant is unavailable.");
      const canOperate = BM.actionAllowed(permission.data.actions.find((a) => a.name === "app.action"), project);
      block.replaceChildren();
      for (const item of result.data.data) {
        const panel = node("div"); panel.append(node("h4", item.name));
        const output = node("pre", "Loading…"); panel.append(output); block.append(panel);
        const more = node("button", "Load more"); more.type = "button"; more.hidden = true; panel.append(more);
        let cursor, argumentsInput, frozenArguments;
        if (item.params_schema) {
          const label = node("label", "Read parameters");
          argumentsInput = node("textarea"); argumentsInput.value = JSON.stringify(example(JSON.parse(item.params_schema)), null, 2);
          argumentsInput.setAttribute("aria-label", `Parameters for ${item.name}`); label.append(argumentsInput); panel.prepend(label);
          const read = node("button", "Read data"); read.type = "button";
          read.addEventListener("click", () => { cursor = undefined; frozenArguments = undefined; more.hidden = true; load(); }); panel.append(read);
          argumentsInput.addEventListener("input", () => { cursor = undefined; frozenArguments = undefined; more.hidden = true; output.textContent = "Parameters changed. Select Read data to restart pagination."; });
        }
        const load = async () => {
          more.disabled = true;
          try {
            const params = {project, name: item.name};
            if (cursor !== undefined) params.cursor = cursor;
            if (argumentsInput) { frozenArguments ??= JSON.stringify(JSON.parse(argumentsInput.value)); params.arguments = frozenArguments; }
            const response = await BM.get(`/api/app-data?${new URLSearchParams(params)}`);
            const body = await BM.body(response);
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
        const blocked = unavailable || (!canOperate && `${BM.grant(project, "operate").title}. Run as root: ${BM.grant(project, "operate").command}`);
        if (blocked) { button.setAttribute("aria-disabled", "true"); button.title = blocked; form.append(node("p", blocked)); }
        button.addEventListener("click", () => {
          if (blocked) return;
          try {
            const args = JSON.parse(input.value);
            if (!args || Array.isArray(args) || typeof args !== "object") throw new Error("Arguments must be a JSON object.");
            start({action: "app.action", params: {project, name: action.name, arguments: JSON.stringify(args)}, risk: action.risk, description: action.description, button});
          } catch (error) { message(error.message); }
        });
        form.append(label, button); block.append(form); bindAction(button, "app.action", project, action.name);
      }
      if (!result.data.data.length && !result.data.actions.length) { const none = node("p", "No admin data or actions declared. Add an admin: section to this project's manifest.yml to show them here."); none.className = "bm-small bm-t3"; block.append(none); }
      await Promise.all(reads);
    } catch (error) { if (isCurrent()) { const line = node("p", error.message); line.className = "bm-error"; block.replaceChildren(line); } }
  };
  window.bmBindAction = bindAction;
  window.bmStartAction = start;
  window.addEventListener("pagehide", clearPending);
})();
