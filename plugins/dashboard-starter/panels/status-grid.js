/* SPDX-License-Identifier: Apache-2.0 */
BM.register({name:"status-grid",optionsSchema:{type:"object",additionalProperties:false},sources:["box"],render(body,data,panel,ctx){
  const tiles=ctx.node("div",undefined,"bm-tiles");
  for(const project of data.projects || []) { const tile=ctx.node("article",undefined,"bm-tile"); const button=ctx.protectedText("button",project.project,"bm-btn bm-tile__name");button.type="button";button.addEventListener("click",()=>ctx.openProject(project.project));const status=ctx.protectedText("span",project.status,"bm-badge");status.dataset.status=project.status;tile.append(button,status,ctx.protectedText("p",project.current_ref || project.deployed_at || "No release","bm-small"));if(project.status!=="ok")tile.dataset.attn="warn";tiles.append(tile); }
  body.append(tiles);
  if(!tiles.childNodes.length){body.append(ctx.node("p","No projects are deployed.","bm-empty"),ctx.node("pre","admin:\n  data:\n    summary:\n      path: /admin/summary","bm-code"),ctx.node("p","Add an admin endpoint to your project's manifest. See docs/plugins/BUILD_A_DASHBOARD.md.","bm-small"));}
}});
