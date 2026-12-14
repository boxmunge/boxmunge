/* SPDX-License-Identifier: Apache-2.0 */
BM.register({name:"timeline",optionsSchema:{type:"object",additionalProperties:false},sources:["box","app"],render(body,data,panel,ctx){
  const list=ctx.node("div",undefined,"bm-jobs");
  for(const release of data.deploy?.history || []) list.append(ctx.protectedText("p",`${release.ref} · ${release.deployed_at || "Time unknown"} · Snapshot: ${release.snapshot || "None"}`,"bm-mono"));
  const jobs = [...(data.jobs || [])].sort((a,b)=> Number(!["queued","running","failed"].includes(a.state))-Number(!["queued","running","failed"].includes(b.state)));
  for(const job of jobs) {
    const row=ctx.node("div",undefined,"bm-job");row.dataset.state=job.state;
    const action=ctx.protectedText("button",job.action,"bm-btn bm-job__name");action.type="button";action.addEventListener("click",()=>ctx.openJob(job.id));
    const state=ctx.protectedText("span",job.state,"bm-badge");state.dataset.status=job.state;
    row.append(action,ctx.protectedText("span",job.project || "Box","bm-mono"),state,ctx.protectedText("span",job.created_at || job.started_at || "Time unknown","bm-time"),ctx.protectedText("p",JSON.stringify(job.params || job.arguments || {})),ctx.protectedText("p",typeof job.error === "object" ? JSON.stringify(job.error) : job.error || "","bm-reason"));list.append(row);
  }
  body.append(list);if(!list.childNodes.length)body.append(ctx.node("p",data.deploy ? "No release history recorded." : "No jobs in this recent window.","bm-empty"));
  if(data.jobs)body.append(ctx.node("p","Recent jobs only. Use boxmunge job list for older history.","bm-small"));
}});
