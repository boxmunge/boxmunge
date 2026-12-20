/* SPDX-License-Identifier: Apache-2.0 */
/* Box screen "By project" donuts: the pure model, no DOM. Turns live memory and a usage.get document into
   ring items (named projects, Other, System, Free), percentages, ring geometry, notes, header words and the
   centre readouts. share.js draws what this returns; tests/starter_share.cjs loads it on its own. */
"use strict";
(() => {
  /* ---------- geometry (SVG user units in a 136 x 136 box) ---------- */
  const R = 57, C = 2 * Math.PI * R, GAP = 2, MIN = 2;
  /** Each value's arc on the ring: `start`/`arc` (hit layer, no gaps) and `off`/`len` (the drawn slice, gap
      centred, never under MIN). A single slice with a value gets no gap. */
  function geometry(values) {
    const total = values.reduce((a, v) => a + (v > 0 ? v : 0), 0);
    const gap = values.filter(v => v > 0).length > 1 ? GAP : 0;
    let start = 0;
    return values.map(v => {
      if (!(total > 0) || !(v > 0)) return {start, arc: 0, off: start, len: 0};
      const arc = v / total * C, len = Math.max(MIN, arc - gap);
      const g = {start, arc, off: start + (arc - len) / 2, len};
      start += arc;
      return g;
    });
  }

  /* ---------- colours: FNV-1a name hash into the theme's six series, then a softened second tier ---------- */
  const cmp = (a, b) => a < b ? -1 : a > b ? 1 : 0;
  function utf8(s) {
    const out = [];
    for (const ch of String(s)) {
      const c = ch.codePointAt(0);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | c >> 6, 0x80 | c & 63);
      else if (c < 0x10000) out.push(0xe0 | c >> 12, 0x80 | c >> 6 & 63, 0x80 | c & 63);
      else out.push(0xf0 | c >> 18, 0x80 | c >> 12 & 63, 0x80 | c >> 6 & 63, 0x80 | c & 63);
    }
    return out;
  }
  function fnv1a(s) {
    let h = 0x811c9dc5;
    for (const b of utf8(s)) h = Math.imul(h ^ b, 0x01000193) >>> 0;
    return h >>> 0;
  }
  const tierColor = (tier, i) => tier === 1 ? `var(--bm-series-${i + 1})` : `color-mix(in oklab, var(--bm-series-${i + 1}) 50%, var(--bm-text-2))`;
  /** name -> CSS colour for every user project. Sorted by codepoint so adding a project rarely recolours others. */
  function assignColors(names) {
    const taken = new Set(), out = new Map();
    for (const name of [...new Set(names)].sort(cmp)) {
      const h = fnv1a(name) % 6;
      let slot = null;
      for (const tier of [1, 2]) {
        for (let k = 0; k < 6 && !slot; k++) if (!taken.has(`${tier}:${(h + k) % 6}`)) slot = [tier, (h + k) % 6];
        if (slot) break;
      }
      if (slot) taken.add(`${slot[0]}:${slot[1]}`); else slot = [2, h];    // 13+ projects: names disambiguate
      out.set(name, tierColor(...slot));
    }
    return out;
  }
  /** A project's staging colour: its own hue, mixed toward the surface (lighter on light themes, quieter on dark).
      70 % keeps it at least 0.127 OKLab from its project and 2.5:1 (light) / 3.5:1 (dark) against the surface. */
  const stagingColor = color => `color-mix(in oklab, ${color} 70%, var(--bm-surface-solid))`;

  /* ---------- rows: a project's production and, while it runs, its staging ---------- */
  const STAGING = "staging";
  const staged = i => i.env === STAGING;
  const rowKey = i => `${staged(i) ? "s" : "p"}:${i.name}`;
  const rowLabel = i => staged(i) ? `${i.name} · staging` : i.name;
  const byRow = (a, b) => cmp(a.name, b.name) || staged(a) - staged(b);

  /* ---------- grouping and percentages ---------- */
  /** Split rows ({name, env?, value}: null unmeasured, 0 nothing, > 0 measured) into own slices and Other. A project's
      production and staging rows stay together, ordered by the project's total. Up to 6 measured rows get a slice
      each; from 7, whole projects take slices while they fit in 5 and the rest (2 rows or more) are Other. */
  function group(items) {
    const projects = new Map();
    for (const i of items.filter(i => i.value > 0)) (projects.get(i.name) || projects.set(i.name, []).get(i.name)).push(i);
    const units = [...projects].map(([name, rows]) => ({name, rows: rows.sort(byRow), total: rows.reduce((a, r) => a + r.value, 0)}))
      .sort((a, b) => b.total - a.total || cmp(a.name, b.name));
    let own = units.flatMap(u => u.rows), other = [];
    if (own.length > 6) {
      let n = 0;
      while (n < units.length && units.slice(0, n + 1).reduce((a, u) => a + u.rows.length, 0) <= 5) n++;
      own = units.slice(0, n).flatMap(u => u.rows); other = units.slice(n).flatMap(u => u.rows);
    }
    return {own, other, zero: items.filter(i => i.value === 0).sort(byRow), unmeasured: items.filter(i => i.value == null).sort(byRow)};
  }
  /** Whole percentages by largest remainder: they always sum to 100 (or are all 0 when nothing has a value). */
  function percents(values) {
    const total = values.reduce((a, v) => a + v, 0);
    if (!(total > 0)) return values.map(() => 0);
    const raw = values.map(v => v / total * 100), out = raw.map(Math.floor);
    const left = 100 - out.reduce((a, v) => a + v, 0);
    const order = raw.map((r, i) => [r - out[i], i]).sort((a, b) => b[0] - a[0] || a[1] - b[1]);
    for (let k = 0; k < left; k++) out[order[k][1]]++;
    return out;
  }
  const pctText = (p, value) => value > 0 && p === 0 ? "<1%" : `${p}%`;
  const shareText = (value, total) => total > 0 ? pctText(Math.round(value / total * 100), value) : "0%";

  /* ---------- formats ---------- */
  const tenth = v => v < 10 ? v.toFixed(1) : String(Math.round(v));
  const compact = n => n < 1000 ? String(n) : n < 1e6 ? tenth(n / 1000) + "k" : tenth(n / 1e6) + "M";
  const split = text => { const i = text.lastIndexOf(" "); return i < 0 ? {n: text, u: ""} : {n: text.slice(0, i), u: text.slice(i + 1)}; };
  const FMT = {
    mem: v => split(BM.fmt.bytes(v)),
    web: v => ({n: compact(v), u: ""}),
    cpu: v => ({n: v > 0 && v < 0.01 ? "<0.01" : v.toFixed(2), u: "vCPU"}),
  };
  const plain = v => v.u ? `${v.n} ${v.u}` : v.n;
  const WINDOWS = {"24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400};
  const STEP = {"24h": 300, "7d": 3600, "30d": 3600};
  const PERIOD = {"24h": "24 h", "7d": "7 d", "30d": "30 d"};
  const PERIOD_LONG = {"24h": "24 hours", "7d": "7 days", "30d": "30 days"};
  function span(s) {
    if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min`;
    if (s < 48 * 3600) return `${Math.round(s / 3600)} h`;
    return `${Math.round(s / 86400)} d`;
  }
  /** How much of the window a usage section covers. Full within two buckets (or 2 %) of the window; otherwise
      "so far" while history is younger than the window, or "of the window" when the box missed time. */
  function coverage(covered, window, since, now) {
    const full = WINDOWS[window], tol = Math.max(2 * STEP[window], 0.02 * full);
    if (!(covered > 0)) return {state: "collecting"};
    if (covered >= full - tol) return {state: "full", sub: `in ${PERIOD[window]}`};
    const began = BM.fmt.time(since), d = span(covered);
    if (Number.isFinite(began) && (now - began) / 1000 < full)
      return {state: "partial", chip: `${d} so far`, sub: `in ${d} so far`, tip: `Counting began ${BM.fmt.abs(since)}; this covers ${d} of the ${PERIOD[window]}.`};
    return {state: "partial", chip: `${d} of ${PERIOD[window]}`, sub: `in ${d} of ${PERIOD[window]}`,
      tip: `The box recorded ${d} of the last ${PERIOD[window]}; the rest was not recorded, for example while it was off or restarting.`};
  }

  /* ---------- one ring ---------- */
  const BASIS = {mem: "of memory", web: "of requests", cpu: "of CPU use"};
  const ZERO = {mem: ["Stopped", "stopped"], web: ["No requests", "no requests"], cpu: ["No CPU use", "no CPU use"]};   // "Idle" is the box's spare capacity slice
  // A project whose staging has a row: its zero is production's, said so ("Production stopped: blog").
  const ZERO_PROD = {mem: "Production stopped", web: "No production requests", cpu: "No production CPU use"};
  const LABEL = {mem: "Memory", web: "Traffic", cpu: "CPU"};
  /** Ring items, lookup and notes from user projects, System (with its parts) and the spare capacity (Memory's Free,
      CPU's Idle): spare {key, label, value, tip}, always last and hatched.
      users: [{name, env?, value, reason?}] (env "staging": the project's staging; value null: not measured);
      sys: {value, parts: [{name, value}], rest, tip, key?, label?} (Traffic's is "boxmunge", not System); tipOf(row, value, pct): a project row's tip; fmt(value): its readout ({n, u}). */
  function ring(chart, {users, sys, spare = null, colors, tipOf, detail, fmt = FMT[chart]}) {
    const g = group(users);
    const projectItem = p => {
      const color = colors.get(p.name) || tierColor(2, 0);
      return {key: rowKey(p), kind: "project", name: p.name, env: staged(p) ? STAGING : "production", label: rowLabel(p), value: p.value,
        color: staged(p) ? stagingColor(color) : color};
    };
    const items = g.own.map(projectItem);
    if (g.other.length) items.push({key: `other:${chart}`, kind: "other", label: `${g.other.length} others`, value: g.other.reduce((a, p) => a + p.value, 0),
      children: g.other.map(projectItem)});
    if (sys.value > 0) {
      const parts = detail ? sys.parts.filter(p => p.value > 0).sort((a, b) => b.value - a.value || cmp(a.name, b.name))
        .map(p => ({key: `sys:${p.name}`, kind: "sys", name: p.name, label: p.name, value: p.value})) : [];
      if (parts.length && sys.rest > 0) parts.push({key: "sys:", kind: "sys", name: "", label: sys.restLabel, value: sys.rest});
      items.push({key: sys.key || "system", kind: "system", label: sys.label || "System", value: sys.value, tip: sys.tip, children: parts.length ? parts : null});
    }
    if (spare && spare.value > 0) items.push({...spare, kind: "free"});
    const total = items.reduce((a, i) => a + i.value, 0), pcts = percents(items.map(i => i.value));
    const lookup = new Map();
    items.forEach((it, i) => {
      it.pct = pcts[i]; it.pctText = pctText(pcts[i], it.value); it.v = fmt(it.value);
      if (it.kind === "project") it.tip = tipOf(it, it.value, it.pctText);
      if (it.kind === "other") it.tip = `${it.children.length} smaller ${it.children.some(staged) ? "rows" : "projects"}. Open to list them.`;
      lookup.set(it.key, {slice: it.key, label: it.label, v: it.v, pct: it.pctText, basis: true});
      for (const c of it.children || []) {
        c.pctText = shareText(c.value, total); c.v = fmt(c.value);
        if (c.kind === "project") c.tip = tipOf(c, c.value, c.pctText);
        lookup.set(c.key, {slice: it.key, label: c.label, v: c.v, pct: `in ${it.kind === "system" ? it.label : "Other"} · ${c.pctText}`});
      }
    });
    for (const p of g.zero) lookup.set(rowKey(p), {slice: null, label: rowLabel(p), v: {n: "–", u: ""}, pct: ZERO[chart][1]});
    for (const p of g.unmeasured) lookup.set(rowKey(p), {slice: null, label: rowLabel(p), v: {n: "–", u: ""}, pct: "not measured"});
    const notes = [], names = list => list.map(rowLabel).join(", ");
    if (g.unmeasured.length) notes.push({icon: "warn", tone: "warn", text: `Not measured: ${names(g.unmeasured)}`,
      tip: g.unmeasured.map(p => `${rowLabel(p)}: ${p.reason || "No reading yet."}`).join(" ") + (chart === "web" ? "" : " Its share is counted in System until it is.")});
    const withStaging = new Set(users.filter(staged).map(p => p.name));
    const prodZero = g.zero.filter(p => !staged(p) && withStaging.has(p.name)), zero = g.zero.filter(p => !prodZero.includes(p));
    if (zero.length) notes.push({icon: "info", text: `${ZERO[chart][0]}: ${names(zero)}`, tip: `${ZERO[chart][0]}: ${names(zero)}.`});
    if (prodZero.length) notes.push({icon: "info", text: `${ZERO_PROD[chart]}: ${names(prodZero)}`,
      tip: `${ZERO_PROD[chart]}: ${names(prodZero)}. ${prodZero.length === 1 ? "Its" : "Their"} staging is shown on its own.`});
    if (!users.length) notes.push({icon: "info", text: "No projects yet."});
    return {items, lookup, notes, total, largest: items.find(i => i.kind === "project") || null, unmeasured: g.unmeasured.length};
  }

  /* ---------- the three charts ---------- */
  const problem = (chart, text, meta) => ({chart, state: "off", problem: text, meta});
  /** Memory now. used/total: the box (bytes, latest sample); users: [{name, env?, value, reason}] (value null: running but
      not measured, 0: stopped; env "staging": a project's running staging); sys: [{name, value}] system and plugin
      projects; failed: why live metrics stopped. */
  function memory({users, sys = [], used, total, colors, failed = "", asOf = null, paused = false, detail = false}) {
    const meta = [];
    if (paused) meta.push({text: "Paused", icon: "pause", tip: "Live charts are paused. Press Live in the top bar to carry on."});
    else if (asOf) meta.push({text: `As of ${asOf.time}`, icon: "stale", tip: asOf.reason});
    else meta.push({text: "Now"});
    if (used == null || !total) return failed ? problem("mem", failed, meta) : {chart: "mem", state: "loading", meta};
    const measured = users.reduce((a, p) => a + (p.value > 0 ? p.value : 0), 0);
    // Only a box that reports more in use than it has is wrong. Projects count their active file cache, which the box's
    // used figure treats as reclaimable, so projects adding up past used is expected: the ring is built on the larger.
    if (Math.max(used, measured) > total * 1.02) return {chart: "mem", state: "mismatch", meta,
      problem: "These figures don't add up: the box reported more memory in use than it has. Reload, and report it if this repeats."};
    const base = Math.max(used, measured), system = Math.max(0, used - measured), free = Math.max(0, total - base);
    const ours = sys.reduce((a, p) => a + (p.value > 0 ? p.value : 0), 0);
    const tipOf = (row, v, pct) => `${staged(row) ? "Staging: " : ""}${BM.fmt.bytes(v)} now, ${pct} of ${BM.fmt.bytes(total)}.`;
    const m = ring("mem", {users, colors, tipOf, detail,
      spare: {key: "free", label: "Free", value: free, tip: "Memory nothing is using. Disk cache lives here too and gives way when apps need it."},
      sys: {value: system, parts: sys, rest: Math.max(0, system - ours), restLabel: "Linux and the rest",
        tip: `boxmunge's own services and plugins, plus Linux itself. ${BM.fmt.bytes(Math.min(ours, system))} of it is boxmunge and plugins.`}});
    if (m.unmeasured) meta.push({text: `${m.unmeasured} not measured`, tag: "warn"});
    if (measured > used) m.notes.unshift({icon: "info", text: "Projects include file cache the system can reclaim, so they add up to more than used memory.",
      tip: `Projects: ${BM.fmt.bytes(measured)}. Used by the box: ${BM.fmt.bytes(used)}. Each project's figure includes its active file cache; the box's used figure does not.`});
    return {chart: "mem", state: "ok", stale: !!asOf, ...m, meta, basis: BASIS.mem,
      rest: {l1: "Used", v: FMT.mem(used), l3: `of ${BM.fmt.bytes(total)}`},
      summary: `${BM.fmt.bytes(used)} of ${BM.fmt.bytes(total)} used.${m.largest ? ` Largest: ${m.largest.label}, ${BM.fmt.bytes(m.largest.value)}.` : ""} ${BM.fmt.bytes(free)} free.`};
  }

  /** Traffic ("web") or CPU over a window from a usage.get document. users: user project names; systemNames:
      system and plugin projects (their rows join System); offText: why the source cannot count, if known.
      A user project's staging row (env "staging") is a row of its own, beside the project's. */
  function usage(chart, {doc, window, users, systemNames, colors, now = Date.now(), error = "", stale = null, offText = "", detail = false}) {
    const meta = [];
    if (error && !doc) return problem(chart, error, [{text: `Last ${PERIOD[window]}`}]);
    if (!doc) return {chart, state: "loading", meta: [{text: `Last ${PERIOD[window]}`}]};
    const web = chart === "web", sec = web ? doc.traffic : doc.cpu, cov = coverage(sec.covered_s, window, doc.since, now);
    if (stale) meta.push({text: `As of ${stale.time}`, icon: "stale", tip: stale.reason});
    else if (cov.state === "partial") meta.push({text: cov.chip, icon: "stale", tip: cov.tip, chip: true});
    else meta.push({text: `Last ${PERIOD[window]}`});
    // Under a minute of CPU history, rounding covered_s can put exact busy time past capacity: still waiting.
    if (cov.state === "collecting" || (!web && sec.covered_s < 60)) return offText ? problem(chart, offText, meta)
      : {chart, state: "collecting", meta, note: "Waiting for the first reading.", summary: `${LABEL[chart]}: waiting for the first reading.`};
    const value = web ? r => r.requests : r => r.cpu_seconds;
    const keyOf = r => rowKey({name: r.project, env: r.env}), rows = new Map(sec.projects.map(r => [keyOf(r), r]));
    const userSet = new Set(users), sysRows = new Map();
    for (const r of sec.projects) if (!userSet.has(r.project)) {   // a system project's environments are one part of System
      const was = sysRows.get(r.project) || {name: r.project, value: 0, bytes: 0};
      sysRows.set(r.project, {...was, value: was.value + value(r), bytes: was.bytes + (r.bytes_out || 0)});
    }
    const parts = [...sysRows.values()];
    const known = parts.filter(p => systemNames.has(p.name));
    // Traffic: boxmunge's own hosts (dashboard, plugin UIs, sign-in) and its system projects are "boxmunge"; requests
    // for no site at all are "Unmatched", the spare slice. CPU: the platform and the kernel are System.
    const rest = web ? sec.platform_requests : sec.other_seconds;
    const sysValue = rest + parts.reduce((a, p) => a + p.value, 0);
    const covered = sec.covered_s, cpus = sec.cpus;
    // CPU is drawn out of the box's capacity over the covered time, so Idle shows what was left. Counter jitter can put
    // busy a little past capacity (Idle 0); well past it the figures are wrong.
    const capacity = !web && cpus ? cpus * covered : null, busySeconds = web ? 0 : sec.total_busy_seconds;
    if (capacity && busySeconds > capacity * 1.05) return {chart, state: "mismatch", meta,
      problem: "These figures don't add up: the box reported more CPU time than its cores have. Reload, and report it if this repeats."};
    const list = users.map(name => ({name, value: rows.has(`p:${name}`) ? value(rows.get(`p:${name}`)) : 0}));
    for (const name of users) if (rows.has(`s:${name}`)) list.push({name, env: STAGING, value: value(rows.get(`s:${name}`))});
    const env = row => staged(row) ? "Staging: " : "";
    const tipOf = web
      ? (row, v, pct) => `${env(row)}${BM.fmt.num(v)} requests in ${cov.sub.slice(3)}, ${pct} of all. ${BM.fmt.bytes(rows.get(rowKey(row))?.bytes_out ?? 0)} sent.`
      : capacity ? (row, v, pct) => `${env(row)}${plain(FMT.cpu(v / covered))} on average over ${cov.sub.slice(3)}: ${pct} of the box's ${cpus} vCPU, ${shareText(v, busySeconds)} of the CPU used.`
        : (row, v, pct) => `${env(row)}${plain(FMT.cpu(v / covered))} on average over ${cov.sub.slice(3)}: ${pct} of the CPU used.`;
    const sysTip = web
      ? "Requests to boxmunge's own pages: this dashboard, plugin screens and the sign-in page."
      : `boxmunge's own services and plugins, plus Linux itself. ${plain(FMT.cpu(known.reduce((a, p) => a + p.value, 0) / covered))} of it is boxmunge and plugins.`;
    const m = ring(chart, {users: list, colors, tipOf, detail, fmt: web ? FMT.web : v => FMT.cpu(v / covered),
      sys: web ? {value: sysValue, parts, rest, restLabel: "Dashboard and sign-in", tip: sysTip, key: "platform", label: "boxmunge"}
        : {value: sysValue, parts, rest, restLabel: "Linux and the rest", tip: sysTip},
      spare: web ? {key: "unmatched", label: "Unmatched", value: sec.other_requests,
        tip: "Requests for no site on this box: mostly scanners and bots probing the address."}
        : capacity ? {key: "idle", label: "Idle", value: Math.max(0, capacity - busySeconds),
          tip: `CPU time nothing used: the box's ${cpus} vCPU had this much to spare on average.`} : null});
    if (web) {
      for (const it of m.items) if (it.kind === "project") it.extra = BM.fmt.bytes(rows.get(it.key)?.bytes_out ?? 0);
      if (!m.total) m.notes.push({icon: "info", text: `No requests in the last ${PERIOD[window]}.`});
      return {chart, state: "ok", stale: !!stale, ...m, meta, basis: BASIS.web,
        rest: {l1: "Requests", v: FMT.web(m.total), l3: cov.sub},
        summary: `${compact(m.total)} requests ${cov.sub}.${m.largest ? ` Largest: ${m.largest.label}, ${m.largest.pctText}.` : ""}`};
    }
    if (!m.items.some(i => i.kind !== "free")) m.notes.push({icon: "info", text: "The box was idle."});
    const busy = busySeconds / covered;
    const pct = cpus ? busy / cpus * 100 : null;
    return {chart, state: "ok", stale: !!stale, ...m, meta, basis: capacity ? "of the box's CPU" : BASIS.cpu,
      rest: cpus ? {l1: "Busy", v: {n: pct > 0 && pct < 1 ? "<1" : String(Math.round(pct)), u: "%"}, l3: `of ${cpus} vCPU`}
        : {l1: "Busy", v: FMT.cpu(busy), l3: cov.sub},
      summary: `CPU ${cpus ? `${Math.round(pct)}% busy` : `${plain(FMT.cpu(busy))} busy`} on average over ${PERIOD_LONG[window]}.${m.largest ? ` Largest: ${m.largest.label}, ${m.largest.pctText} of ${capacity ? "the box" : "use"}.` : ""}`};
  }
  BM.shareModel = {R, C, GAP, MIN, geometry, fnv1a, assignColors, stagingColor, group, percents, pctText, coverage, compact, memory, usage,
    PERIOD, WINDOWS};
})();
