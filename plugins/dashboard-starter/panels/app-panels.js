/* SPDX-License-Identifier: Apache-2.0 */
// Each project's block gives up on its own after BLOCK_WAIT (kept under the panel's own 10 s limit),
// so one slow app neither holds back the others nor makes the whole panel time out; its block fills in
// when the app answers.
BM.register({name:"app-panels",optionsSchema:{type:"object",additionalProperties:false},sources:["box"],async render(body,data,panel,ctx){
  const BLOCK_WAIT=8000;
  const names=panel.source.project?[panel.source.project]:(BM.ux ? BM.ux.projects(data.projects || [], ctx.includeInfrastructure) : data.projects || []).map(project=>project.project);
  const sections=[];
  const reads=names.map(name=>{
    const section=ctx.node("section");sections.push(section);section.append(ctx.protectedText("h4",name,"bm-h4"));body.append(section);
    let finished=false,timer,notice;
    const slow=new Promise(resolve=>{if(typeof setTimeout==="function")timer=setTimeout(resolve,BLOCK_WAIT);}).then(()=>{if(finished)return;notice=ctx.protectedText("p",`${name} is taking longer than expected. It appears here when the app answers.`,"bm-small");section.append(notice);});
    const read=Promise.resolve().then(()=>window.appPanels?.(name,section,ctx.current || (()=>true),ctx.api))
      .catch(error=>section.append(ctx.protectedText("p",error.message,"bm-error")))
      .finally(()=>{finished=true;if(timer)clearTimeout(timer);if(notice)notice.hidden=true;});
    return {read,block:Promise.race([read,slow])};
  });
  // One cause shared by every project (no app bridge, controls off) is said once, not once per project.
  const dedupe=()=>{
    const errors=sections.map(section=>section.querySelector?.(".bm-error")?.textContent);
    if(sections.length>1&&errors[0]&&errors.every(text=>text===errors[0])){sections.forEach(section=>section.querySelector(".bm-error").remove());const line=ctx.protectedText("p",`${errors[0]} (applies to ${names.join(", ")})`,"bm-error");if(BM.icon)line.prepend?.(BM.icon("fail"));body.prepend(line);}
  };
  await Promise.all(reads.map(item=>item.block));
  dedupe();
  Promise.allSettled(reads.map(item=>item.read)).then(dedupe);
  if(!names.length&&BM.empty)BM.empty(body,"App panels appear when a project declares admin data or actions.");
  else if(!names.length)body.append(ctx.node("p","App panels appear when a project declares admin data or actions.","bm-empty"));
}});
