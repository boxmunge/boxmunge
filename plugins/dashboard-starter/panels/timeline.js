/* SPDX-License-Identifier: Apache-2.0 */
// Releases and jobs. Each job row: what happened (plain title), status word, time, and a
// one-line reason when it failed. Active and failed jobs sort first.
(() => {
  const icons = {succeeded: "ok", failed: "fail", running: "refresh", queued: "stale", cancelled: "cancel"};
  const active = state => ["queued", "running", "failed"].includes(state);
  BM.register({name: "timeline", optionsSchema: {type: "object", additionalProperties: false}, sources: ["box", "app"], render(body, data, panel, ctx) {
    const W = BM.panelWords, list = ctx.node("div", undefined, "bm-jobs");
    for (const release of data.deploy?.history || []) {
      const row = ctx.node("div", undefined, "bm-job"); row.dataset.state = "release";
      const name = ctx.node("div", undefined, "bm-job__name");
      name.append(ctx.protectedText("b", release.ref, "bm-mono"));
      if (release.snapshot) name.append(ctx.node("span", "Backup taken", "bm-small"));
      row.append(name, ctx.protectedText("span", BM.when(release.deployed_at) || "", "bm-job__time"));
      list.append(row);
    }
    const jobs = [...(data.jobs || [])].sort((a, b) => Number(!active(a.state)) - Number(!active(b.state)));
    for (const job of jobs) {
      const row = ctx.node("div", undefined, "bm-job"); row.dataset.state = job.state;
      const name = ctx.node("div", undefined, "bm-job__name");
      const title = ctx.protectedText("button", W.job(job), "bm-job__open"); title.type = "button";
      title.title = "Open this job"; title.addEventListener("click", () => ctx.openJob?.(job.id));
      const word = W.state(job.state, "job"), state = ctx.node("span", undefined, "bm-badge"); state.dataset.status = word.tone;
      if (BM.icon) state.append(BM.icon(icons[job.state] || "unknown"));
      state.append(ctx.protectedText("span", word.label));
      name.append(title, state);
      row.append(name, ctx.protectedText("span", BM.when(job.created_at || job.started_at) || "", "bm-job__time"));
      const why = W.reason(job.error);
      if (why) row.append(ctx.protectedText("p", why, "bm-job__reason"));
      list.append(row);
    }
    if (list.childNodes.length) body.append(list);
    else BM.empty(body, data.deploy ? "No releases yet." : "No recent jobs.");
  }});
})();
