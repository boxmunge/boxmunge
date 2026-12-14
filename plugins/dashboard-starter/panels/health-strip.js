/* SPDX-License-Identifier: Apache-2.0 */
// Host checks: a summary line, then one compact button per check (icon, name, status);
// each opens the check's full detail. Problems sort first.
(() => {
  const icons = {ok: "ok", warn: "warn", warning: "warn", error: "fail", fail: "fail", failed: "fail", critical: "fail"};
  const rank = status => ({error: 0, fail: 0, failed: 0, critical: 0, warn: 1, warning: 1}[status] ?? 2);
  BM.register({name: "health-strip", optionsSchema: {type: "object", additionalProperties: false}, sources: ["box"], render(body, data, panel, ctx) {
    const checks = [...(data.checks || [])].sort((a, b) => rank(a.status) - rank(b.status));
    const failing = checks.filter(check => rank(check.status) < 2).length;
    if (checks.length) body.append(ctx.protectedText("p", failing ? `${failing} of ${checks.length} checks need attention. Select one for its detail.` : `All ${checks.length} checks pass.`, "bm-small"));
    const grid = ctx.node("div", undefined, "bm-checks");
    for (const check of checks) {
      const item = ctx.node("button", undefined, "bm-check"); item.type = "button"; item.dataset.status = check.status;
      item.title = check.detail || check.message || "";
      if (BM.icon) item.append(BM.icon(icons[check.status] || "unknown"));
      const badge = ctx.protectedText("span", check.status, "bm-mono");
      item.append(ctx.protectedText("span", check.name || check.check, "bm-check__name"), badge);
      item.addEventListener("click", () => ctx.openIssue?.(check));
      const detail = ctx.protectedText("span", check.detail || check.message || "", "bm-check__detail");
      item.append(detail); grid.append(item);
    }
    body.append(grid);
    if (!checks.length) {
      if (BM.empty) BM.empty(body, "No host checks are available to this plugin.");
      else body.append(ctx.node("p", "No host checks are available to this plugin.", "bm-empty"));
    }
  }});
})();
