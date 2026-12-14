/* SPDX-License-Identifier: Apache-2.0 */
BM.register({name:"app-panels",optionsSchema:{type:"object",additionalProperties:false},sources:["box"],async render(body,data,panel,ctx){
  const names=panel.source.project?[panel.source.project]:(BM.ux ? BM.ux.projects(data.projects || [], ctx.includeInfrastructure) : data.projects || []).map(project=>project.project);
  const sections=[];
  await Promise.all(names.map(async name => {const section=ctx.node("section");sections.push(section);section.append(ctx.protectedText("h4",name,"bm-h4"));body.append(section);await window.appPanels?.(name,section,ctx.current || (()=>true),ctx.api); }));
  // One cause shared by every project (no app bridge, controls off) is said once, not once per project.
  const errors=sections.map(section=>section.querySelector?.(".bm-error")?.textContent);
  if(sections.length>1&&errors[0]&&errors.every(text=>text===errors[0])){sections.forEach(section=>section.querySelector(".bm-error").remove());const line=ctx.protectedText("p",`${errors[0]} (applies to ${names.join(", ")})`,"bm-error");if(BM.icon)line.prepend?.(BM.icon("fail"));body.prepend(line);}
  if(!names.length&&BM.empty)BM.empty(body,"App panels appear when a project declares admin data or actions.");
  else if(!names.length)body.append(ctx.node("p","App panels appear when a project declares admin data or actions.","bm-empty"));
}});
