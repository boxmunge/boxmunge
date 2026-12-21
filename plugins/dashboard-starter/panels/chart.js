/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
(() => {
  const formats = ["number", "bytes", "duration", "percent", "time", "text"];
  let sequence = 0;
  function svgNode(tag, attributes = {}, text) {
    const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [key, value] of Object.entries(attributes)) element.setAttribute(key, String(value));
    if (text !== undefined) element.textContent = text;
    return element;
  }
  function formatValue(value, format) {
    switch (format) {
      case "bytes": {
        const scale = Math.min(4, Math.max(0, Math.floor(Math.log2(Math.max(1, Math.abs(value))) / 10)));
        return `${(value / 1024 ** scale).toFixed(scale ? 1 : 0)} ${["B", "KiB", "MiB", "GiB", "TiB"][scale]}`;
      }
      case "duration": return `${new Intl.NumberFormat().format(value)} s`;
      case "percent": return `${new Intl.NumberFormat().format(value)}%`;
      case "time": {
        const time = new Date(value);
        if (!Number.isFinite(time.valueOf())) throw new Error("Invalid chart time. Fix the source or choose another format.");
        return time.toLocaleString();
      }
      case "text": return String(value);
      default: return new Intl.NumberFormat().format(value);
    }
  }
  function points(data, show) {
    let value = data;
    if (show) for (const key of show.split(".")) value = value?.[key];
    if (!Array.isArray(value)) {
      throw new Error("Charts need an array of points. Choose a source with a list of readings, or set the value field to that list.");
    }
    const objects = typeof value[0] === "object" && value[0] !== null;
    const offset = Math.max(0, value.length - 1000);
    return Array.from(value.slice(offset), (point, index) => {
      let t = index, v = point;
      if (objects) {
        if (!point || typeof point !== "object" || Array.isArray(point) || !("t" in point) || !("v" in point)) {
          throw new Error("Charts need numbers or {t, v} points throughout. Fix the source array.");
        }
        t = typeof point.t === "string" && point.t.trim() ? Date.parse(point.t) : point.t;
        v = point.v;
      }
      if (typeof t !== "number" || !Number.isFinite(t) || typeof v !== "number" || !Number.isFinite(v)) {
        throw new Error("Charts need finite numeric values and numeric or date timestamps. Fix the source array.");
      }
      return {t, v, label: objects && typeof point.t === "string" ? new Date(t).toLocaleString() : BM.panelStrings.point(index + offset + 1)};
    });
  }
  // Scaling before subtraction keeps opposite finite extremes within range.
  function scale(value, min, max, start, end) {
    if (min === max) return (start + end) / 2;
    const magnitude = Math.max(Math.abs(min), Math.abs(max), 1);
    return start + ((value / magnitude - min / magnitude) / (max / magnitude - min / magnitude)) * (end - start);
  }
  BM.register({
    name: "chart",
    optionsSchema: {type: "object", properties: {
      show: {type: "string"}, kind: {enum: ["line", "area", "bar"]},
      format: {enum: formats}, y: {enum: ["zero", "auto"]}
    }, additionalProperties: false},
    sources: ["box", "app"],
    render(body, data, panel, ctx) {
      const spark = panel.type === "sparkline", kind = panel.kind ?? "line", minimum = panel.y ?? (spark ? "auto" : "zero");
      if ((spark && (panel.kind !== undefined || panel.y !== undefined)) || (panel.kind !== undefined && !["line", "area", "bar"].includes(panel.kind)) || (panel.y !== undefined && !["zero", "auto"].includes(panel.y)) || (panel.format !== undefined && !formats.includes(panel.format))) {
        throw new Error("Invalid chart options. Choose a supported kind, format and y minimum; sparklines accept format only.");
      }
      const series = points(data, panel.show), values = series.map(point => point.v), times = series.map(point => point.t);
      if (!series.length) {
        BM.empty(body, BM.panelStrings.noData);
        body.append(ctx.node("p", BM.panelStrings.waitForData, "bm-small")); return;
      }
      let source = data;
      if (panel.show) for (const key of panel.show.split(".")) source = source?.[key];
      if (source.length > 1000) body.append(ctx.node("p", BM.panelStrings.latestPoints, "bm-small bm-chart__note"));
      const min = Math.min(...values), max = Math.max(...values), first = Math.min(...times), last = Math.max(...times);
      const includeZero = minimum === "zero" || (kind === "bar" && min === max);
      const low = includeZero ? Math.min(0, min) : min, high = includeZero ? Math.max(0, max) : max;
      const fmt = value => formatValue(value, panel.format);
      const summary = `Min: ${fmt(min)}. Max: ${fmt(max)}. Last: ${fmt(values[values.length - 1])}.`;
      const description = `bm-chart-description-${++sequence}`;
      const svg = svgNode("svg", {viewBox: "0 0 300 100", preserveAspectRatio: "none", role: "img", "aria-label": panel.title, "aria-describedby": description, ...(spark ? {class: "bm-spark"} : {})});
      svg.append(svgNode("desc", {id: description}, summary));
      const xy = series.map(point => [scale(point.t, first, last, 4, 296), scale(point.v, low, high, 96, 4)]);
      const baseline = scale(Math.max(low, Math.min(high, 0)), low, high, 96, 4);
      const path = xy.map(([x, y], i) => `${i ? "L" : "M"}${x},${y}`).join(" ");
      if (kind === "bar") {
        const xs = [...new Set(xy.map(point => point[0]))].sort((a, b) => a - b);
        const gaps = xs.slice(1).map((x, i) => x - xs[i]);
        const width = Math.min(280 / series.length, gaps.length ? Math.min(...gaps) * .8 : 8, 8);
        for (const [x, y] of xy) svg.append(svgNode("rect", {class: "bar", x: x - width / 2, y: Math.min(y, baseline), width, height: Math.abs(y - baseline)}));
      } else {
        if (kind === "area") svg.append(svgNode("path", {class: "area", d: `${path} L${xy[xy.length - 1][0]},${baseline} L${xy[0][0]},${baseline} Z`}));
        svg.append(svgNode("path", {class: "line", d: path}));
        if (series.length === 1) svg.append(svgNode("circle", {class: "bm-chart__point", cx: xy[0][0], cy: xy[0][1], r: 2}));
      }
      const wrapper = ctx.node("div", undefined, spark ? "bm-sparkwrap" : "bm-chart");
      wrapper.dataset.series = "1";
      if (spark) wrapper.append(svg);
      else {
        const yAxis = ctx.node("div", undefined, "bm-chart__y"); yAxis.setAttribute("aria-hidden", "true");
        yAxis.append(ctx.node("span", fmt(high)), ctx.node("span", fmt(low)));
        const plot = ctx.node("div", undefined, "bm-chart__plot"); plot.append(svg);
        const xAxis = ctx.node("div", undefined, "bm-chart__x"); xAxis.setAttribute("aria-hidden", "true");
        xAxis.append(ctx.node("span", series[0].label), ctx.node("span", series[series.length - 1].label));
        wrapper.append(yAxis, plot, xAxis);
      }
      body.append(wrapper);
    }
  });
})();
