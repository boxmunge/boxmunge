/* SPDX-License-Identifier: Apache-2.0 */
BM.register({name: "table", optionsSchema: {type: "object", properties: {show: {type: "string"}}, additionalProperties: false}, sources: ["box", "app"], render(body, data, panel, ctx) {
  let value = data;
  if (panel.show) for (const key of panel.show.split(".")) value = value?.[key];
  const source = panel.source?.box;
  const detail = (value, label) => {
    const disclosure = ctx.node("details"); disclosure.append(ctx.node("summary", label), ctx.protectedText("pre", JSON.stringify(value, null, 2), "bm-code")); return disclosure;
  };
  if (source === "project.get" && !panel.show) {
    body.append(ctx.protectedText("p", `${data.lifecycle || "Unknown lifecycle"} · ${data.health?.status || "Unknown health"}`),
      ctx.protectedText("p", data.health?.failure_reason || data.paused?.reason || data.quarantine?.explanation || "No health cause reported", "bm-reason"),
      ctx.protectedText("p", `Release: ${data.deploy?.current_ref || "None"} · ${data.deploy?.deployed_at || "Not deployed"}`, "bm-mono"), detail(data, "Health, staging and quarantine details")); return;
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
      const allowed = (entry.project_tiers?.[data.project] ?? entry.all_tier) === "operate";
      button.setAttribute("aria-disabled", String(!allowed));
      button.addEventListener("click", () => { if (allowed) window.bmStartAction({action: entry.name, params: {project: data.project}, risk: entry.risk, description: entry.summary, button}); }); body.append(button);
    }
  }
  if (source === "backups.list") {
    const available = (data.snapshots || []).filter(row => ["signed", "adopted"].includes(row.status));
    body.append(ctx.protectedText("p", available.length ? `Latest available backup: ${available[0].taken_at || available[0].name}` : "No available backup reported. Inspect snapshot status before restoring."));
  }
  const rows = Array.isArray(value) ? value : value?.findings || value?.snapshots || value?.history || Object.entries(value || {}).map(([name, value]) => ({name, value}));
  if (!rows.length) { if (source !== "security.project") body.append(ctx.node("p", "No entries reported.", "bm-empty")); return; }
  const table = ctx.node("table", undefined, "bm-table"); table.append(ctx.node("caption", panel.title || "Data"));
  const head = ctx.node("thead"), header = ctx.node("tr");
  const keys = source === "security.project" ? ["cve_id", "effective_severity", "disposition", "package", "installed_version", "fixed_version"] : Array.from(new Set(rows.flatMap(row => Object.keys(row)))).slice(0, 8);
  for (const key of [...keys, "Details"]) header.append(ctx.node("th", key)); head.append(header); table.append(head);
  const tbody = ctx.node("tbody");
  for (const row of rows) {
    const tr = ctx.node("tr");
    for (const key of keys) tr.append(ctx.protectedText("td", typeof row[key] === "object" ? JSON.stringify(row[key]) : row[key] ?? "—", "bm-mono"));
    const cell = ctx.node("td"); cell.append(detail(row, "Complete record")); tr.append(cell); tbody.append(tr);
  }
  table.append(tbody); const wrap = ctx.node("div", undefined, "bm-tablewrap"); wrap.append(table); body.append(wrap);
}});
