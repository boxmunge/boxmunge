/* SPDX-License-Identifier: Apache-2.0 */
BM.register({name:"app-panels",optionsSchema:{type:"object",additionalProperties:false},sources:["box"],async render(body,data,panel,ctx){
  const names=panel.source.project?[panel.source.project]:(BM.ux ? BM.ux.projects(data.projects || [], ctx.includeInfrastructure) : data.projects || []).map(project=>project.project);
  await Promise.all(names.map(async name => {const section=ctx.node("section");section.append(ctx.protectedText("h4",name,"bm-h4"));body.append(section);await window.appPanels?.(name,section,ctx.current || (()=>true),ctx.api); }));
  if(!names.length)body.append(ctx.node("p","App panels appear when a project declares admin data or actions.","bm-empty"));
}});
