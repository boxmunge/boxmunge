/* SPDX-License-Identifier: Apache-2.0 */
// Releases and jobs. Each job row: action and project, status pill, parameters, time,
// and a one-line reason when it failed. Active and failed jobs sort first.
(() => {
  const icons = {succeeded: "ok", failed: "fail", running: "refresh", queued: "stale", cancelled: "cancel"};
  const when = value => (BM.when || String)(value);
  const active = state => ["queued", "running", "failed"].includes(state);
  const params = job => BM.ux?.paramText(job.params || job.arguments) || "";
  function reason(error) {
    if (!error) return "";
    if (typeof error === "string") return error;
    return error.message || error.code || JSON.stringify(error);
  }
  BM.register({name: "timeline", optionsSchema: {type: "object", additionalProperties: false}, sources: ["box", "app"], render(body, data, panel, ctx) {
    const list = ctx.node("div", undefined, "bm-jobs");
    for (const release of data.deploy?.history || []) {
      const row = ctx.node("div", undefined, "bm-job"); row.dataset.state = "release";
      const name = ctx.node("div", undefined, "bm-job__name");
      name.append(ctx.protectedText("b", release.ref), ctx.protectedText("span", `Snapshot: ${release.snapshot || "none"}`));
      row.append(name, ctx.protectedText("span", when(release.deployed_at) || "Time unknown", "bm-job__time"));
      list.append(row);
    }
    const jobs = [...(data.jobs || [])].sort((a, b) => Number(!active(a.state)) - Number(!active(b.state)));
    for (const job of jobs) {
      const row = ctx.node("div", undefined, "bm-job"); row.dataset.state = job.state;
      const name = ctx.node("div", undefined, "bm-job__name");
      const action = ctx.protectedText("button", job.action, "bm-job__open"); action.type = "button";
      action.title = `Open job ${job.id}`; action.addEventListener("click", () => ctx.openJob(job.id));
      const meta = ctx.node("span");
      const state = ctx.node("span", undefined, "bm-badge"); state.dataset.status = job.state;
      if (BM.icon) state.append(BM.icon(icons[job.state] || "unknown"));
      state.append(ctx.protectedText("span", job.state));
      meta.append(ctx.protectedText("span", job.project || "box", "bm-mono"), state);
      name.append(action, meta);
      row.append(name, ctx.protectedText("span", params(job), "bm-job__params"), ctx.protectedText("span", when(job.created_at || job.started_at) || "Time unknown", "bm-job__time"));
      const why = reason(job.error);
      if (why) row.append(ctx.protectedText("p", why, "bm-job__reason"));
      list.append(row);
    }
    body.append(list);
    if (!list.childNodes.length) {
      const label = data.deploy ? "No releases recorded yet. The first deploy appears here." : "No jobs in the recent window. Actions you start appear here.";
      if (BM.empty) BM.empty(body, label); else body.append(ctx.node("p", label, "bm-empty"));
    }
    if (data.jobs) body.append(ctx.node("p", "Recent jobs only. For older history run boxmunge job list over SSH.", "bm-small bm-t3"));
  }});
})();
