/* SPDX-License-Identifier: Apache-2.0 */
// App events seen during this visit, newest last: time, project and one plain summary line each.
// Kept for custom layouts; the shipped layouts no longer use it.
BM.register({name: "feed", optionsSchema: {type: "object", additionalProperties: false}, sources: ["box", "app"], render(body, data, panel, ctx) {
  const W = BM.panelWords, events = (ctx.events || []).slice(-20), list = ctx.node("ol", undefined, "bm-feed");
  const summary = event => {
    const payload = event.payload && typeof event.payload === "object" ? event.payload : event;
    if (payload.dropped !== undefined) return "Some events were missed. Refresh to catch up.";
    const said = typeof payload.message === "string" ? W.say(payload.message) : "";
    if (said) return said;
    const name = String(event.stream_event || event.type || "").split(".").pop();
    return name ? W.human(name) : "Something changed";
  };
  for (const event of events) {
    const payload = event.payload && typeof event.payload === "object" ? event.payload : event;
    const row = ctx.node("li", undefined, payload.dropped !== undefined ? "bm-feed__dropped" : "bm-feed__row");
    row.append(ctx.protectedText("time", BM.when(payload.timestamp || payload.at) || "", "bm-feed__time"),
      ctx.protectedText("span", event.project || ctx.project || "Box", "bm-feed__proj"), ctx.protectedText("span", summary(event), "bm-feed__ev"));
    list.append(row);
  }
  if (events.length) body.append(list);
  else BM.empty(body, "App events appear here as they happen.", "stale");
}});
