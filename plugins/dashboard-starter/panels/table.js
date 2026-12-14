/* SPDX-License-Identifier: Apache-2.0 */
BM.register({name:"table",optionsSchema:{type:"object",properties:{show:{type:"string"}},additionalProperties:false},sources:["box","app"],render(body,data,panel,ctx){
  let value=data;if(panel.show)for(const key of panel.show.split("."))value=value?.[key];
  const rows=Array.isArray(value)?value:value.findings || value.snapshots || value.history || Object.entries(value).map(([name,value])=>({name,value}));
  if(!rows.length){body.append(ctx.node("p","No entries reported.","bm-empty"));return;}
  const table=ctx.node("table",undefined,"bm-table"),head=ctx.node("thead"),headrow=ctx.node("tr");const keys=Array.from(new Set(rows.flatMap(row=>Object.keys(row)))).slice(0,8);for(const key of keys)headrow.append(ctx.node("th",key));head.append(headrow);table.append(head);const tbody=ctx.node("tbody");
  for(const row of rows){const tr=ctx.node("tr");for(const key of keys){const value=row[key];tr.append(ctx.protectedText("td",typeof value==="object"?JSON.stringify(value):value ?? "—","bm-mono"));}tbody.append(tr);}table.append(tbody);const wrap=ctx.node("div",undefined,"bm-tablewrap");wrap.append(table);body.append(wrap);
}});
