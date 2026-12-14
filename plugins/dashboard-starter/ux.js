/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
BM.ux = (() => {
  function projects(rows, include = false) {
    return rows.filter(row => include || !(row.fixture === true || row.kind === "fixture" || ["plugin", "system"].includes(row.kind)));
  }
  function select(rows, remembered, include = false) {
    const visible = projects(rows, include);
    return visible.find(row => row.project === remembered)?.project || visible.find(row => !["ok", "paused", "staged"].includes(row.status))?.project || visible[0]?.project || null;
  }
  function issue(row) {
    if (row.quarantine) return {section: "findings", reason: `${row.quarantine.cve_id || "Quarantined"}: ${row.quarantine.explanation || "Inspect scan findings before resuming."}`};
    return {section: "release", reason: row.error || row.supply_chain_error || (row.status !== "ok" ? `Inspect ${row.status || "unknown"} project health.` : "")};
  }
  function eventText(event) {
    return [event.timestamp || event.time || event.at || event.created_at, event.project, event.action, event.params && JSON.stringify(event.params), event.step, event.state || event.status, event.message, event.error && (typeof event.error === "string" ? event.error : JSON.stringify(event.error)), event.result && JSON.stringify(event.result)].filter(Boolean).join(" · ") || event.type || "Event";
  }
  function details(body, value, ctx, label = "Complete details") {
    const detail = ctx.node("details"), summary = ctx.node("summary", label);
    detail.append(summary, ctx.protectedText("pre", JSON.stringify(value, null, 2), "bm-code")); body.append(detail);
  }
  return {projects, select, issue, eventText, details};
})();
BM.location = {
  read() {
    const params = new URLSearchParams(location.hash.slice(1));
    return {layout: params.get("layout") || (location.hash === "#overview" ? "overview" : null), project: params.get("project"), section: params.get("section"), job: params.get("job")};
  },
  write(view, replace = false) {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(view)) if (value) params.set(key, value);
    history[replace ? "replaceState" : "pushState"](null, "", "#" + params);
  }
};
