/* SPDX-License-Identifier: Apache-2.0 */
BM.register({name:"feed",optionsSchema:{type:"object",additionalProperties:false},sources:["box","app"],render(body,data,panel,ctx){
  const list=ctx.node("ol",undefined,"bm-feed");for(const event of ctx.events || data.events || [])list.append(ctx.protectedText("li",typeof event==="string"?event:JSON.stringify(event),"bm-feed__ev"));body.append(list);if(!list.childNodes.length)body.append(ctx.node("p","Waiting for project events.","bm-empty"));
}});
