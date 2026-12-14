/* SPDX-License-Identifier: Apache-2.0 */
BM.register({name: "table", optionsSchema: {type: "object", properties: {show: {type: "string"}}, additionalProperties: false}, sources: ["box", "app"], render(body, data, panel, ctx) {
  let value = data;
  if (panel.show) for (const key of panel.show.split(".")) value = value?.[key];
  const source = panel.source?.box;
  const detail = (value, label) => {
    const disclosure = ctx.node("details"); disclosure.append(ctx.node("summary", label), ctx.protectedText("pre", JSON.stringify(value, null, 2), "bm-code")); return disclosure;
  };
  if (source === "project.get" && !panel.show) {
    const kv = ctx.node("dl", undefined, "bm-kv");
    for (const [label, value] of [["Lifecycle", data.lifecycle || "unknown"], ["Health", data.health?.status || "unknown"],
      ["Release", data.deploy?.current_ref || "none"], ["Deployed", BM.when(data.deploy?.deployed_at) || "not deployed"],
      ["Staging", data.staging?.active ? data.staging.ref || "active" : "none"]]) kv.append(ctx.node("dt", label), ctx.protectedText("dd", value));
    body.append(kv);
    const cause = data.health?.failure_reason || data.paused?.reason || data.quarantine?.explanation;
    if (cause) body.append(ctx.protectedText("p", cause, "bm-reason"));
    body.append(detail(data, "Health, staging and quarantine details")); return;
  }
  if (source === "security.project") {
    body.append(ctx.protectedText("p", `Posture: ${data.posture || "Not reported"} · ${data.status || "Unknown"}`));
    body.append(ctx.protectedText("p", !data.last_scan ? "Never scanned" : `Last scan: ${data.last_scan}`));
    if (data.unscanned?.length) body.append(ctx.protectedText("p", `Unscanned: ${data.unscanned.join(", ")}`, "bm-reason"));
    if (!data.findings?.length) body.append(ctx.node("p", data.last_scan && !data.unscanned?.length ? "No findings in completed scan." : "Scan coverage is incomplete; findings are not a clean bill of health."));
    body.append(detail({quarantine: data.quarantine, suppressions: data.active_suppressions, off_services: data.off_services, supply_chain_error: data.supply_chain_error}, "Coverage and dispositions"));
    const entry = ctx.catalog?.actions.find(a => a.name === "project.rescan");
    if (entry) {
      const button = ctx.node("button", "Rescan", "bm-btn"); button.type = "button";
      const allowed = BM.actionAllowed(entry, data.project);
      button.setAttribute("aria-disabled", String(!allowed));
      if (!allowed) { const need = BM.grant(data.project, "manage"); button.title = `${need.title}. Run as root: ${need.command}`; body.append(ctx.protectedText("p", button.title, "bm-small")); }
      button.addEventListener("click", () => { if (allowed) window.bmStartAction({action: entry.name, params: {project: data.project}, risk: entry.risk, description: entry.summary, button}); }); body.append(button);
    }
  }
  if (source === "backups.list") {
    const available = (data.snapshots || []).filter(row => ["signed", "adopted"].includes(row.status));
    body.append(ctx.protectedText("p", available.length ? `Latest trusted backup: ${BM.when(available[0].taken_at) || available[0].name}` : data.snapshots?.length ? `${data.snapshots.length} snapshots, none signed or adopted, so none can be restored from here. Inspect them with boxmunge backup list over SSH.` : "No backups yet. Run a backup; restores need a signed or adopted snapshot.", available.length ? "bm-small" : "bm-reason"));
  }
  const rows = Array.isArray(value) ? value : value?.findings || value?.snapshots || value?.history || Object.entries(value || {}).map(([name, value]) => ({name, value}));
  if (!rows.length) { if (source !== "security.project" && source !== "backups.list") BM.empty(body, "Nothing reported by this source yet."); return; }
  const table = ctx.node("table", undefined, "bm-table"); table.append(ctx.node("caption", panel.title || "Data", "bm-sr"));
  const head = ctx.node("thead"), header = ctx.node("tr");
  const keys = source === "security.project" ? ["cve_id", "effective_severity", "disposition", "package", "installed_version", "fixed_version"] : Array.from(new Set(rows.flatMap(row => Object.keys(row)))).slice(0, 8);
  for (const key of [...keys, "Details"]) header.append(ctx.node("th", key)); head.append(header); table.append(head);
  const tbody = ctx.node("tbody");
  for (const row of rows) {
    const tr = ctx.node("tr");
    for (const key of keys) tr.append(ctx.protectedText("td", typeof row[key] === "object" && row[key] !== null ? JSON.stringify(row[key]) : BM.when(row[key]) ?? "—", "bm-mono"));
    const cell = ctx.node("td"); cell.append(detail(row, "Complete record")); tr.append(cell); tbody.append(tr);
  }
  table.append(tbody); const wrap = ctx.node("div", undefined, "bm-tablewrap"); wrap.append(table); body.append(wrap);
}});
