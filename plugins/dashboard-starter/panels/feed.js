/* SPDX-License-Identifier: Apache-2.0 */
BM.register({name:"feed",optionsSchema:{type:"object",additionalProperties:false},sources:["box","app"],render(body,data,panel,ctx){
  const events=ctx.events || [], list=ctx.node("ol",undefined,"bm-feed");
  body.append(ctx.node("p",events.length >= 100 ? "Showing the latest 100 events from this visit; earlier events were discarded." : "Events received during this visit; this is not durable history.","bm-small bm-t3"));
  for(const event of events) {
    const payload=event.payload || event, row=ctx.node("li",undefined,payload.dropped !== undefined ? "bm-feed__dropped" : "bm-feed__row");
    const marker=event.stream_event || event.type || "Event";
    row.append(ctx.protectedText("time",(BM.when||String)(payload.timestamp || payload.at) || "—","bm-feed__time"),ctx.protectedText("span",event.project || ctx.project || "Box","bm-feed__proj"),ctx.protectedText("span",payload.dropped !== undefined ? `Dropped events: ${payload.dropped}; reload bound data.` : payload.message || marker,"bm-feed__ev"));
    const detail=ctx.node("details");detail.append(ctx.node("summary","Event payload"),ctx.protectedText("pre",JSON.stringify(event,null,2),"bm-code"));row.append(detail);list.append(row);
  }
  body.append(list);if(!events.length){const label="Waiting for events. App events appear here as they happen.";if(BM.empty)BM.empty(body,label,"stale");else body.append(ctx.node("p",label,"bm-empty"));}
}});
