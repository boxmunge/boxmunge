/* SPDX-License-Identifier: Apache-2.0 */
// Project tiles: name and status first, then release, CVE and supply-chain rows;
// a tile that needs you carries its one-line cause and drills to the right section.
(() => {
  const icons = {ok: "ok", healthy: "ok", paused: "pause", quarantined: "quar", failing: "fail", failed: "fail", degraded: "warn", held: "held", staged: "info"};
  const health = status => ({ok: "healthy", failing: "failed"}[status] || status || "unknown");
  function supply(project) {
    if (project.supply_chain_error) return "unreadable";
    const counts = project.supply_chain;
    if (!counts || typeof counts !== "object") return "not reported";
    const parts = Object.entries(counts).filter(([, value]) => typeof value === "number" && value > 0).map(([key, value]) => `${value} ${key}`);
    return parts.join(" · ") || "no services";
  }
  function row(ctx, label, value) {
    const line = ctx.node("p", undefined, "bm-tile__row");
    line.append(ctx.node("span", label), ctx.protectedText("span", value, "bm-mono"));
    return line;
  }
  BM.register({name: "status-grid", optionsSchema: {type: "object", additionalProperties: false}, sources: ["box"], render(body, data, panel, ctx) {
    const tiles = ctx.node("div", undefined, "bm-tiles");
    const rows = BM.ux ? BM.ux.projects(data.projects || [], ctx.includeInfrastructure) : data.projects || [];
    for (const project of rows) {
      const issue = BM.ux?.issue(project) || {section: "release", reason: project.error || ""};
      const tile = ctx.node("article", undefined, "bm-tile"); tile.dataset.health = health(project.status);
      const head = ctx.node("div", undefined, "bm-tile__head");
      const button = ctx.protectedText("button", project.project, "bm-tile__name"); button.type = "button";
      button.title = `Open ${project.project} in Project operations`;
      button.addEventListener("click", () => ctx.openProject(project.project, issue.section));
      const status = ctx.node("span", undefined, "bm-badge"); status.dataset.status = health(project.status);
      if (BM.icon) status.append(BM.icon(icons[project.status] || "unknown"));
      status.append(ctx.protectedText("span", project.status || "unknown"));
      head.append(button, status);
      tile.append(head);
      if (project.current_ref) tile.append(row(ctx, "Release", project.current_ref));
      tile.append(row(ctx, "Deployed", (BM.when || String)(project.deployed_at) || "never"),
        row(ctx, "CVE", project.quarantine ? `quarantined · ${project.quarantine.cve_id || "KEV"}` : project.autofixing ? "autofix running" : "not quarantined"),
        row(ctx, "Supply chain", supply(project)));
      if (issue.reason) tile.append(ctx.protectedText("p", issue.reason, "bm-reason"));
      tiles.append(tile);
    }
    body.append(tiles);
    if (!rows.length) {
      const box = BM.empty ? BM.empty(body, "No application projects are visible yet.") : body;
      if (!BM.empty) box.append(ctx.node("p", "No application projects are visible.", "bm-empty"));
      box.append(ctx.node("p", "Deploy a project, or include fixture, plugin and system projects above. To give a project its own panels, declare an admin endpoint:", "bm-small"),
        ctx.node("pre", "admin:\n  data:\n    summary:\n      path: /admin/summary", "bm-code"));
      const copy = ctx.node("button", "Copy prompt for your coding agent", "bm-btn"); copy.type = "button";
      copy.addEventListener("click", async () => {
        try { await navigator.clipboard.writeText("Read docs/plugins/BUILD_A_DASHBOARD.md and add a declared admin summary endpoint to this project's manifest."); copy.textContent = "Copied"; }
        catch (error) { box.append(ctx.node("p", `Cannot copy: ${error.message}. Read docs/plugins/BUILD_A_DASHBOARD.md.`, "bm-small")); }
      }); box.append(copy);
    }
  }});
})();
