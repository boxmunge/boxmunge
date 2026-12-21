/* SPDX-License-Identifier: Apache-2.0 */
// Host checks: a summary line, then one compact item per check (icon, plain name, status word,
// detail). Problems sort first. Names and detail wrap; nothing is cut off.
(() => {
  const icons = {ok: "ok", warn: "warn", warning: "warn", error: "fail", fail: "fail", failed: "fail", critical: "fail"};
  // Fails closed like the home verdict: only ok and skip are fine; any other status needs attention.
  const NEEDS_LOOK = "Needs a look: the health report has the details.";     // strings.js says the same
  const rank = status => ({error: 0, fail: 0, failed: 0, critical: 0, ok: 2, skip: 2}[status] ?? 1);
  BM.register({name: "health-strip", optionsSchema: {type: "object", additionalProperties: false}, sources: ["box"], render(body, data, panel, ctx) {
    const W = BM.panelWords, checks = [...(data.checks || [])].sort((a, b) => rank(a.status) - rank(b.status));
    const failing = checks.filter(check => rank(check.status) < 2).length;
    if (!checks.length) { BM.empty(body, "No host checks to show."); return; }
    body.append(ctx.node("p", failing ? `${failing} of ${checks.length} need attention` : `All ${checks.length} pass`, "bm-small"));
    const grid = ctx.node("div", undefined, "bm-checks");
    for (const check of checks) {
      const item = ctx.node("button", undefined, "bm-check"); item.type = "button"; item.dataset.status = check.status;
      // A status screen sends a fixed plain `reason`; the owner dashboard sends the check's own detail.
      // Only a check that is not fine says anything when its detail has no plain words left: that a
      // detail exists elsewhere, or that none was given.
      const raw = check.detail || check.message || "";
      const detail = (typeof check.reason === "string" && check.reason) || W.checkDetail(check.name, raw)
        || (rank(check.status) < 2 ? (raw ? NEEDS_LOOK : "No detail given.") : "");
      if (BM.icon) item.append(BM.icon(icons[check.status] || "unknown"));
      item.append(ctx.protectedText("span", W.check(check.name || check.check || ""), "bm-check__name"),
        ctx.protectedText("span", W.state(check.status, "check").label, "bm-check__state"));
      if (detail) item.append(ctx.protectedText("span", detail, "bm-check__detail"));
      item.addEventListener("click", () => ctx.openIssue?.(check));
      grid.append(item);
    }
    body.append(grid);
  }});
})();
