/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
BM.register({
  name: "sparkline",
  optionsSchema: {type: "object", properties: {
    show: {type: "string"}, format: {enum: ["number", "bytes", "duration", "percent", "time", "text"]}
  }, additionalProperties: false},
  sources: ["box", "app"],
  render(body, data, panel, ctx) {
    const chart = BM.types.get("chart");
    if (!chart) throw new Error("Sparkline needs the chart module. Load panels/chart.js in the starter.");
    chart.render(body, data, panel, ctx);
  }
});
