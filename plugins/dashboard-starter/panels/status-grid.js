/* SPDX-License-Identifier: Apache-2.0 */
BM.register({name: "status-grid", optionsSchema: {type: "object", additionalProperties: false}, sources: ["box"], render(body, data, panel, ctx) {
  const tiles = ctx.node("div", undefined, "bm-tiles");
  const rows = BM.ux ? BM.ux.projects(data.projects || [], ctx.includeInfrastructure) : data.projects || [];
  for (const project of rows) {
    const issue = BM.ux?.issue(project) || {section: "release", reason: project.error || ""};
    const tile = ctx.node("article", undefined, "bm-tile");
    const button = ctx.protectedText("button", project.project, "bm-btn bm-tile__name"); button.type = "button";
    button.addEventListener("click", () => ctx.openProject(project.project, issue.section));
    const status = ctx.protectedText("span", project.status, "bm-badge"); status.dataset.status = project.status;
    tile.append(button, status, ctx.protectedText("p", project.current_ref || project.deployed_at || "Release details in project", "bm-small"));
    if (issue.reason) tile.append(ctx.protectedText("p", issue.reason, "bm-reason"));
    tile.append(ctx.protectedText("p", project.quarantine ? "CVE: quarantined" : `Supply chain: ${project.supply_chain_error || (project.supply_chain ? JSON.stringify(project.supply_chain) : "not reported")}`, "bm-small"));
    tiles.append(tile);
  }
  body.append(tiles);
  if (!rows.length) {
    body.append(ctx.node("p", "No application projects are visible.", "bm-empty"), ctx.node("pre", "admin:\n  data:\n    summary:\n      path: /admin/summary", "bm-code"));
    const copy = ctx.node("button", "Copy prompt for your coding agent", "bm-btn"); copy.type = "button";
    copy.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText("Read docs/plugins/BUILD_A_DASHBOARD.md and add a declared admin summary endpoint to this project's manifest."); copy.textContent = "Copied"; }
      catch (error) { body.append(ctx.node("p", `Cannot copy: ${error.message}. Read docs/plugins/BUILD_A_DASHBOARD.md.`)); }
    }); body.append(copy);
  }
}});
