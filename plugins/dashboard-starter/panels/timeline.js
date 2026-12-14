/* SPDX-License-Identifier: Apache-2.0 */
BM.register({name:"timeline",optionsSchema:{type:"object",additionalProperties:false},sources:["box","app"],render(body,data,panel,ctx){
  const list=ctx.node("div",undefined,"bm-jobs");
  for(const job of data.jobs || []) { const row=ctx.node("div",undefined,"bm-job");row.dataset.state=job.state;const action=ctx.protectedText("button",job.action,"bm-btn bm-job__name");action.type="button";action.addEventListener("click",()=>ctx.openJob(job.id));const state=ctx.protectedText("span",job.state,"bm-badge");state.dataset.status=job.state;row.append(action,ctx.protectedText("span",job.project || "Box","bm-mono"),state);list.append(row); }
  body.append(list);if(!list.childNodes.length)body.append(ctx.node("p","No jobs are recorded.","bm-empty"));
}});
