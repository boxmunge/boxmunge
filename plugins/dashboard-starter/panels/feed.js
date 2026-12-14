/* SPDX-License-Identifier: Apache-2.0 */
BM.register({name:"feed",optionsSchema:{type:"object",additionalProperties:false},sources:["box","app"],render(body,data,panel,ctx){
  const events=ctx.events || [], list=ctx.node("ol",undefined,"bm-feed");
  body.append(ctx.node("p",events.length >= 100 ? "Showing the latest 100 events from this visit; earlier events were discarded." : "Events received during this visit; this is not durable history.","bm-small"));
  for(const event of events) {
    const row=ctx.node("li",undefined,"bm-feed__row"), payload=event.payload || event;
    const marker=event.stream_event || event.type || "Event";
    row.append(ctx.protectedText("time",payload.timestamp || payload.at || "Time not supplied","bm-feed__time"),ctx.protectedText("span",event.project || ctx.project || "Box","bm-feed__project"),ctx.protectedText("span",payload.dropped !== undefined ? `Dropped events: ${payload.dropped}; reload bound data.` : payload.message || marker,"bm-feed__ev"));
    const detail=ctx.node("details");detail.append(ctx.node("summary","Event payload"),ctx.protectedText("pre",JSON.stringify(event,null,2),"bm-code"));row.append(detail);list.append(row);
  }
  body.append(list);if(!events.length)body.append(ctx.node("p","Waiting for events since this visit.","bm-empty"));
}});
