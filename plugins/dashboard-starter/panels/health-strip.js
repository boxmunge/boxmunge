/* SPDX-License-Identifier: Apache-2.0 */
BM.register({name:"health-strip",optionsSchema:{type:"object",additionalProperties:false},sources:["box"],render(body,data,panel,ctx){
  const strip=ctx.node("div",undefined,"bm-strip");
  for(const check of data.checks || []) { const item=ctx.node("div",undefined,"bm-strip__item"); const badge=ctx.protectedText("strong",check.status,"bm-badge");badge.dataset.status=check.status;item.append(ctx.node("span",check.name || check.check,"bm-label"),badge,ctx.node("span",check.message || "","bm-small"));strip.append(item); }
  body.append(strip);if(!strip.childNodes.length)body.append(ctx.node("p","No host checks are available to this plugin.","bm-empty"));
}});
