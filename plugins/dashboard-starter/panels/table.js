/* SPDX-License-Identifier: Apache-2.0 */
// Tables and the known record shapes (project, vulnerabilities, backups). Every value is words:
// nested values become counts or a few "key: value" pairs, enums pass through BM.panelWords.
(() => {
  const W = BM.panelWords;
  const REF = /(^|_)(ref|id|cve_id|digest|sha|package|version)$/;
  function kv(ctx, rows) {
    const list = ctx.node("dl", undefined, "bm-kv");
    for (const [label, value, mono] of rows) list.append(ctx.node("dt", label), ctx.protectedText("dd", value, mono ? "bm-mono" : ""));
    return list;
  }
  function project(body, data, ctx) {
    const health = W.state(data.health?.status || data.lifecycle || "unknown");
    // A status screen's projection has no deploy fields and only staging.active (no ref); show only what was sent.
    const rows = [["Health", health.label]];
    if (data.deploy) rows.push(["Release", data.deploy.current_ref || "None", !!data.deploy.current_ref],
      ["Deployed", data.deploy.deployed_at ? BM.when(data.deploy.deployed_at) : "Not yet"]);
    if (data.staging?.active) rows.push(["Staged", data.staging.ref || "Yes", !!data.staging.ref]);
    body.append(kv(ctx, rows));
    const cause = data.health?.failure_reason || data.paused?.reason || data.quarantine?.explanation;
    if (cause) body.append(ctx.protectedText("p", W.say(cause, "Open the logs for details."), "bm-reason"));
  }
  function security(body, data, ctx) {
    body.append(kv(ctx, [["Status", W.state(data.status || "unknown").label], ["Last scan", data.last_scan ? BM.when(data.last_scan) : "Never"]]));
    if (data.unscanned?.length) body.append(ctx.protectedText("p", `Not scanned yet: ${data.unscanned.join(", ")}`, "bm-reason"));
    if (!data.findings?.length) body.append(ctx.node("p", data.last_scan && !data.unscanned?.length ? "No findings in the last scan." : "The scan is incomplete, so no findings is not a clean result.", "bm-small"));
    const entry = ctx.catalog?.actions.find(a => a.name === "project.rescan");
    if (!entry) return;
    const allowed = BM.actionAllowed(entry, data.project), label = "Rescan";
    const button = ctx.node("button", label, "bm-btn"); button.type = "button"; button.dataset.size = "sm";
    button.setAttribute("aria-disabled", String(!allowed));
    button.title = allowed ? "Scan the images again now. Asks for your passkey." : BM.grant(data.project, "manage").line;
    button.addEventListener("click", () => { if (allowed) BM.actions?.run({action: entry.name, project: data.project, params: {project: data.project}, label, passkey: entry.risk !== "low"}, button); });
    body.append(button);
  }
  function backups(body, data, ctx) {
    const snapshots = data.snapshots || [], available = snapshots.filter(row => ["signed", "adopted"].includes(row.status));
    const line = available.length ? `Latest verified backup: ${BM.when(available[0].taken_at) || available[0].name}`
      : snapshots.length ? `${snapshots.length} backups, none verified, so none can be restored here.` : "No backups yet.";
    body.append(ctx.protectedText("p", line, available.length ? "bm-small" : "bm-reason"));
  }
  BM.register({name: "table", optionsSchema: {type: "object", properties: {show: {type: "string"}}, additionalProperties: false}, sources: ["box", "app"], render(body, data, panel, ctx) {
    let value = data;
    if (panel.show) for (const key of panel.show.split(".")) value = value?.[key];
    const source = panel.source?.box;
    if (source === "project.get" && !panel.show) { project(body, data, ctx); return; }
    if (source === "security.project") security(body, data, ctx);
    if (source === "backups.list") backups(body, data, ctx);
    const rows = (Array.isArray(value) ? value : value?.findings || value?.snapshots || value?.history || Object.entries(value || {}).map(([name, value]) => ({name, value})))
      .map(row => row !== null && typeof row === "object" && !Array.isArray(row) ? row : {value: row});
    if (!rows.length) { if (source !== "security.project" && source !== "backups.list") BM.empty(body, "Nothing reported yet."); return; }
    const table = ctx.node("table", undefined, "bm-table"); table.append(ctx.node("caption", panel.title || "Data", "bm-sr"));
    const head = ctx.node("thead"), header = ctx.node("tr");
    const keys = source === "security.project" ? ["cve_id", "effective_severity", "disposition", "package", "installed_version", "fixed_version"] : Array.from(new Set(rows.flatMap(row => Object.keys(row)))).slice(0, 6);
    const labels = {cve_id: "Flaw", effective_severity: "Severity", installed_version: "Installed", fixed_version: "Fixed in"};
    for (const key of keys) header.append(ctx.node("th", labels[key] || W.human(key)));
    head.append(header); table.append(head);
    const tbody = ctx.node("tbody");
    for (const row of rows) {
      const tr = ctx.node("tr");
      for (const key of keys) {
        const cell = ctx.protectedText("td", W.value(key, row[key]), REF.test(key) && typeof row[key] === "string" ? "bm-mono" : "");
        cell.dataset.l = labels[key] || W.human(key); tr.append(cell);
      }
      tbody.append(tr);
    }
    table.append(tbody); const wrap = ctx.node("div", undefined, rows.length > 15 ? "bm-tablewrap bm-tablewrap--tall" : "bm-tablewrap"); wrap.append(table); body.append(wrap);
  }});
})();
