/* SPDX-License-Identifier: Apache-2.0 */
BM.register({name:"action",optionsSchema:{type:"object",additionalProperties:false},sources:["action"],async render(body,data,panel,ctx){
  const name=typeof panel.action==="string"?panel.action:"app.action";let action=panel.actionInfo;
  const params=typeof panel.action==="string"?panel.params:{project:panel.action.app,name:panel.action.name,arguments:JSON.stringify(panel.params || {})};
  if(name==="app.action"){const catalog=await ctx.api("/api/app-catalog?"+new URLSearchParams({project:panel.action.app}));const declared=catalog.actions.find(item=>item.name===panel.action.name);if(!declared)throw new Error(`Unknown app action: ${panel.action.name}. Choose an action declared by this project.`);action={...declared,summary:declared.description};}
  const button=ctx.protectedText("button",panel.title,"bm-btn");button.type="button";button.dataset.risk=action.risk==="low"?"session":"passkey";const risk=ctx.protectedText("span",button.dataset.risk,"bm-btn__risk");risk.dataset.risk=button.dataset.risk;button.append(risk);
  if(name==="project.backup"){const reason=await BM.backupReason(params.project,ctx.api);if(reason){button.disabled=true;button.title=reason;body.append(ctx.protectedText("p",reason));}}
  button.addEventListener("click",()=>window.bmStartAction({action:name,params,risk:action.risk,description:action.summary,button}));body.append(button,ctx.protectedText("pre",JSON.stringify(params,null,2),"bm-code"));window.bmBindAction?.(button,name,params.project,params.name);
}});
