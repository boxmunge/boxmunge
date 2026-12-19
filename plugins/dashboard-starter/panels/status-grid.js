/* SPDX-License-Identifier: Apache-2.0 */
// Project tiles: name and status word first, then release, deploy time, security and images;
// a tile that needs you carries its one-line cause and drills to the right section.
(() => {
  const icons = {ok: "ok", healthy: "ok", paused: "pause", quarantined: "quar", failing: "fail", failed: "fail", degraded: "warn", held: "held", staged: "info"};
  const IMAGES = {trusted: "verified", untrusted: "unverified", pinned: "pinned", unpinned: "not pinned"};
  function images(project) {
    if (project.supply_chain_error) return "Could not check";
    const counts = project.supply_chain;
    if (!counts || typeof counts !== "object") return "Not reported";
    const parts = Object.entries(counts).filter(([, value]) => typeof value === "number" && value > 0).map(([key, value]) => `${value} ${IMAGES[key] || BM.panelWords.human(key).toLowerCase()}`);
    return parts.join(", ") || "None";
  }
  function row(ctx, label, value, mono = false) {
    const line = ctx.node("p", undefined, "bm-tile__row");
    line.append(ctx.node("span", label), ctx.protectedText("span", value, mono ? "bm-mono" : ""));
    return line;
  }
  BM.register({name: "status-grid", optionsSchema: {type: "object", additionalProperties: false}, sources: ["box"], render(body, data, panel, ctx) {
    const W = BM.panelWords, tiles = ctx.node("div", undefined, "bm-tiles");
    const rows = (data.projects || []).filter(project => ctx.includeInfrastructure || !(project.kind === "plugin" || project.kind === "system" || project.fixture === true));
    for (const project of rows) {
      const word = W.project(project);
      const tile = ctx.node("article", undefined, "bm-tile"); tile.dataset.health = word.tone;
      const head = ctx.node("div", undefined, "bm-tile__head");
      const named = typeof project.project === "string" && project.project !== "";
      const button = ctx.protectedText("button", named ? project.project : "Unnamed project", "bm-tile__name"); button.type = "button";
      if (named) { button.title = `Open ${project.project}`; button.addEventListener("click", () => ctx.openProject?.(project.project)); }
      const status = ctx.node("span", undefined, "bm-badge"); status.dataset.status = word.tone;
      if (word.tip) status.title = word.tip;
      if (BM.icon) status.append(BM.icon(word.checking ? "stale" : icons[project.status] || "unknown"));
      status.append(ctx.protectedText("span", word.label));
      head.append(button, status);
      tile.append(head);
      if (project.current_ref) tile.append(row(ctx, "Release", project.current_ref, true));
      tile.append(row(ctx, "Deployed", project.deployed_at ? BM.when(project.deployed_at) : "Not yet"),
        row(ctx, "Security", project.quarantine ? "Offline: known-exploited flaw" : project.autofixing ? "Fixing a flaw" : "Online"),
        row(ctx, "Images", images(project)));
      const reason = project.quarantine?.explanation || project.error;
      if (reason) tile.append(ctx.protectedText("p", W.say(reason, "Open the project for details."), "bm-reason"));
      tiles.append(tile);
    }
    if (rows.length) body.append(tiles);
    else BM.empty(body, "No projects yet. Deployed projects appear here.");
  }});
})();
