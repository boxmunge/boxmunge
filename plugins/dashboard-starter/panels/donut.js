/* SPDX-License-Identifier: Apache-2.0 */
/* Donut: each project's share of CPU time, requests or data sent over a usage window. Reads a usage.get document
   (the owner's and a status screen's have the same shape). The ring model is share-model.js, shared with the Box page;
   nothing here animates, so a status screen paints it once per poll. */
"use strict";
(() => {
  const SVG = "http://www.w3.org/2000/svg", SIZE = 136, MID = SIZE / 2, WIDTH = 14;
  const FIELDS = {
    cpu_seconds: {section: "cpu", rest: d => d.other_seconds, what: "CPU time"},
    requests: {section: "traffic", rest: d => d.other_requests + d.platform_requests, what: "requests"},
    bytes_out: {section: "traffic", rest: d => d.other_bytes_out + d.platform_bytes_out, what: "data sent"},
  };
  const bytes = n => {
    const scale = Math.min(4, Math.max(0, Math.floor(Math.log2(Math.max(1, n)) / 10)));
    return `${(n / 1024 ** scale).toFixed(scale ? 1 : 0)} ${["B", "KiB", "MiB", "GiB", "TiB"][scale]}`;
  };
  const text = (field, value, covered) => field === "cpu_seconds" ? `${(value / covered).toFixed(2)} vCPU` : field === "requests" ? BM.shareModel.compact(value) : bytes(value);
  /** Ring items for one field of a usage document: a slice per project row (production and staging apart), then Other. */
  function items(doc, field) {
    const spec = FIELDS[field], section = doc[spec.section];
    if (!section || !Array.isArray(section.projects)) throw new Error("This donut needs usage data. Choose the Usage source.");
    const SM = BM.shareModel, grouped = SM.group(section.projects.map(row => ({name: row.project, env: row.env, value: row[field]})));
    const colors = SM.assignColors(section.projects.map(row => row.project));
    const slice = row => ({label: row.env === "staging" ? `${row.name} · staging` : row.name, value: row.value,
      color: row.env === "staging" ? SM.stagingColor(colors.get(row.name)) : colors.get(row.name)});
    const list = grouped.own.map(slice);
    const other = grouped.other.reduce((sum, row) => sum + row.value, 0) + spec.rest(section);
    if (other > 0) list.push({label: grouped.other.length ? `${grouped.other.length} others and the rest` : "Other", value: other, color: "var(--bm-text-3)"});
    return {list, covered: section.covered_s};
  }
  function ring(node, list) {
    const SM = BM.shareModel, svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("viewBox", `0 0 ${SIZE} ${SIZE}`); svg.setAttribute("class", "bm-donut__ring"); svg.setAttribute("aria-hidden", "true");
    const arcs = document.createElementNS(SVG, "g"); arcs.setAttribute("transform", `rotate(-90 ${MID} ${MID})`);
    const track = document.createElementNS(SVG, "circle");
    for (const [name, value] of [["cx", MID], ["cy", MID], ["r", SM.R], ["class", "bm-donut__track"]]) track.setAttribute(name, value);
    arcs.append(track);
    SM.geometry(list.map(item => item.value)).forEach((g, index) => {
      if (!g.len) return;
      const arc = document.createElementNS(SVG, "circle");
      for (const [name, value] of [["cx", MID], ["cy", MID], ["r", SM.R], ["class", "bm-donut__arc"], ["stroke-dasharray", `${g.len.toFixed(2)} ${SM.C.toFixed(2)}`], ["stroke-dashoffset", (-g.off).toFixed(2)]]) arc.setAttribute(name, value);
      arc.style.setProperty("stroke", list[index].color);
      arcs.append(arc);
    });
    svg.append(arcs);
    return svg;
  }
  BM.register({
    name: "donut",
    optionsSchema: {type: "object", properties: {show: {title: "Share of", description: "What the slices measure: CPU time, requests or data sent.", enum: Object.keys(FIELDS)}}, additionalProperties: false},
    sources: ["box"],
    render(body, data, panel, ctx) {
      const field = panel.show ?? "cpu_seconds";
      if (!FIELDS[field]) throw new Error("Choose what the donut shares: CPU time, requests or data sent.");
      const {list, covered} = items(data, field), SM = BM.shareModel;
      if (!(covered > 0)) { BM.empty(body, "Waiting for the first reading."); return; }
      const total = list.reduce((sum, item) => sum + item.value, 0);
      if (!(total > 0)) { BM.empty(body, `No ${FIELDS[field].what} in this period.`); return; }
      const percent = SM.percents(list.map(item => item.value)), wrap = ctx.node("div", undefined, "bm-donut");
      wrap.append(ring(ctx.node, list));
      const legend = ctx.node("ul", undefined, "bm-donut__legend");
      list.forEach((item, index) => {
        const row = ctx.node("li", undefined, "bm-donut__row"), swatch = ctx.node("span", undefined, "bm-donut__swatch");
        swatch.style.setProperty("background", item.color); swatch.setAttribute("aria-hidden", "true");
        row.append(swatch, ctx.protectedText("span", item.label, "bm-donut__name"),
          ctx.node("span", `${SM.pctText(percent[index], item.value)} · ${text(field, item.value, covered)}`, "bm-donut__value bm-num"));
        legend.append(row);
      });
      wrap.append(legend);
      body.append(wrap, ctx.node("p", `${FIELDS[field].what}, last ${SM.PERIOD[data.window] || data.window}`, "bm-small"));
    }
  });
})();
