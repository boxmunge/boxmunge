/* SPDX-License-Identifier: Apache-2.0 */
/* Box (home) screen: verdict, needs-you, box live strip, share by project, projects, activity, running now
   (schedule.js), traffic and shield.
   Renders from the store at once and patches one section at a time; canvases are mounted once.
   The summary functions at the top are pure (no DOM) so tests/starter_home.cjs can load them. */
"use strict";
(() => {
  const {esc, ic, tip} = BM.ui;
  const {say} = BM.words;

  /* ---------- pure summaries ---------- */
  /** Whether a snapshot can vouch for the box: "ok", "pending" (first health pass not in) or "stale" (the box
      says health, status or jobs, everything the verdict reads, may be out of date), with the box's reason. */
  function checksState(snap) {
    if (!snap.health) return {state: "pending"};
    const stale = (snap.stale || []).find(s => ["health", "status", "jobs"].includes(s.section));
    return stale ? {state: "stale", reason: stale.reason} : {state: "ok"};
  }
  /** The headline from the needs list and the checks' state: text, tone, glyph and tooltip.
      "All fine" only when nothing needs the owner AND the box checks are in and current. Setup gaps
      (BM.words.setup) are no need: they only add " · 2 to set up" to "All fine". */
  function verdict(needs, checksNow = {state: "ok"}, toSetUp = 0) {
    const n = needs.length;
    if (n) {
      const danger = needs.some(x => x.tone === "danger");
      const text = danger ? (n === 1 ? "1 thing needs you" : `${n} things need you`) : (n === 1 ? "1 thing needs attention" : `${n} things need attention`);
      return {text, tone: danger ? "danger" : "warn", icon: danger ? "fail" : "warn", tip: ""};
    }
    if (checksNow.state === "pending") return {text: "Checking…", tone: "info", icon: "refresh", tip: "The box checks are running for the first time; this takes a few seconds."};
    if (checksNow.state === "stale") return {text: "Checks delayed", tone: "warn", icon: "stale", tip: say(checksNow.reason, "The box has not reported for a while.")};
    if (toSetUp) return {text: `All fine · ${toSetUp} to set up`, tone: "ok", icon: "ok", tip: "Nothing is wrong. The list below has things worth setting up."};
    return {text: "All fine", tone: "ok", icon: "ok", tip: ""};
  }
  /** Box checks: "12 of 13", with the checks that are not fine named in plain words. */
  function checks(health) {
    const list = health?.checks || [];
    if (!list.length) return null;
    const toneOf = c => BM.words.checkTone(c.status);
    // A setup gap is no failure: it counts as passing, so the chip never contradicts "All fine".
    const bad = list.filter(c => toneOf(c) !== "ok" && !BM.words.isSetup(c));
    const gaps = list.filter(BM.words.isSetup);
    const ok = list.length - bad.length;
    const tone = bad.some(c => toneOf(c) === "danger") ? "danger" : bad.length ? "warn" : "ok";
    const gapText = gaps.length ? ` To set up: ${gaps.map(c => BM.words.check(c.name)).join(", ")}.` : "";
    const tipText = (bad.length
      ? bad.map(c => `${BM.words.check(c.name)}: ${BM.words.checkDetail(c.name, c.detail) || BM.words.NEEDS_LOOK}`).join(" ")
      : "Every box check passes.") + gapText;
    return {text: `${ok} of ${list.length}`, ok, total: list.length, tone, tip: tipText};
  }
  const TRAFFIC_REASONS = {
    "Caddy metrics not enabled": "Traffic counting is not switched on yet.",
    "first reading pending": "First reading in a few seconds.",
  };
  const SHIELD_REASONS = {
    "CrowdSec not installed": "The shield is not installed.",
    "first reading pending": "First reading in a few seconds.",
  };
  const refusedText = e => e?.status === 403 ? "This dashboard cannot read this yet. Settings, Access shows why." : say(e?.message, "Could not be read.");
  const tenth = v => v < 10 ? v.toFixed(1) : String(Math.round(v));
  const compact = n => n < 1000 ? String(n) : n < 1e6 ? tenth(n / 1000) + "k" : tenth(n / 1e6) + "M";
  /** Web traffic over the last 15 min from a traffic.get document (or the error that read raised). */
  function traffic(doc, error) {
    if (error) return {state: "off", text: refusedText(error)};
    if (!doc) return {state: "loading"};
    const caddy = (doc.unavailable || []).find(u => u.source === "caddy");
    const w = (doc.windows || []).find(x => x.window === "15m");
    const box = w?.box;
    if (!box || !box.covered_s) {
      const reason = caddy?.reason;
      const pending = !reason || reason === "first reading pending";
      return {state: pending ? "pending" : "off", text: TRAFFIC_REASONS[reason] || (pending ? TRAFFIC_REASONS["first reading pending"] : "The web server's counts could not be read.")};
    }
    const requests = box.requests || 0, errors = box.status?.["5xx"] || 0;
    const share = requests ? errors / requests * 100 : 0;
    return {
      state: "ok", requests, rps: box.rps, errors, share, p95: box.p95_ms, coveredMin: Math.round(box.covered_s / 60),
      requestsText: compact(requests),
      shareText: requests ? (share > 0 && share < 0.1 ? "<0.1%" : `${share < 10 ? share.toFixed(1) : Math.round(share)}%`) : "–",
      shareTone: share >= 10 ? "danger" : share >= 2 ? "warn" : "",
      p95Text: box.p95_ms == null ? "–" : box.p95_ms >= 1000 ? `${(box.p95_ms / 1000).toFixed(1)} s` : `${Math.round(box.p95_ms)} ms`,
      stale: caddy ? TRAFFIC_REASONS[caddy.reason] || "Latest counts could not be read." : "",
    };
  }
  /** Shield over the last day from a shield.get document (or the error that read raised). */
  function shield(doc, error) {
    if (error) return {state: "off", text: refusedText(error)};
    if (!doc) return {state: "loading"};
    const un = new Map((doc.unavailable || []).map(u => [u.source, u.reason]));
    const bans = doc.bans || {};
    const reason = un.get("bans") ?? un.get("alerts");
    if (!doc.checked_at || (bans.active == null && bans.alerts_24h == null)) {
      const pending = !doc.checked_at || reason === "first reading pending";
      return {state: pending ? "pending" : "off", text: SHIELD_REASONS[reason] || (pending ? SHIELD_REASONS["first reading pending"] : "The shield could not be read.")};
    }
    const kinds = (doc.scenarios_24h || []).slice(0, 3).map(s => ({label: s.label || BM.fmt.humanise(s.scenario), alerts: s.alerts || 0}));
    return {
      state: "ok", active: bans.active, attacks: bans.alerts_24h, capped: !!bans.capped, kinds,
      passkeyFails: doc.passkey_failures?.count_24h ?? null,
      banText: bans.active == null ? "–" : bans.active === 1 ? "1 ban" : `${bans.active} bans`,
      attackText: bans.alerts_24h == null ? "–" : `${bans.capped ? "2000+" : bans.alerts_24h}`,
    };
  }
  const FIREWALL_NAMES = {ufw: "UFW", crowdsec: "CrowdSec"};
  const FIREWALL_REASONS = {
    "UFW not active": "UFW is not active.",
    "CrowdSec firewall tables not loaded": "CrowdSec's firewall rules are not loaded.",
    "no previous reading": "Waiting for a second reading to count from.",
    "first reading pending": "First reading in a few seconds.",
    "firewall counters not recorded yet": "Not counted yet; the first reading comes within minutes.",
    "firewall record stale": "The counts have not been refreshed for a while.",
    "firewall record not trusted": "The counts could not be trusted.",
    "firewall record dated in the future": "The box clock looks wrong, so the counts were set aside.",
    "source unreadable": "The firewall could not be read.",
    "source output too large": "The firewall's rules were too large to read.",
    "unexpected source format": "The firewall's answer was not understood.",
  };
  /** Firewall drops from a shield.get document's `firewall`: one line, detail in the tooltip (null: no such section). */
  function firewall(doc) {
    const fw = doc?.firewall;
    if (!fw) return null;
    const un = new Map((fw.unavailable || []).map(u => [u.source, u.reason]));
    const live = ["ufw", "crowdsec"].filter(k => !un.has(k) && fw[k]?.packets_24h != null);
    const why = ["ufw", "crowdsec"].filter(k => un.has(k)).map(k => `${FIREWALL_NAMES[k]}: ${FIREWALL_REASONS[un.get(k)] || "Could not be read."}`);
    if (!live.length) return {state: "off", text: "Firewall drops: \u2013", tip: why.join(" ") || "Not counted yet."};
    const day = live.reduce((n, k) => n + fw[k].packets_24h, 0);
    const rated = live.filter(k => fw[k].per_min != null);
    const perMin = rated.reduce((n, k) => n + fw[k].per_min, 0);
    const secs = Math.max(0, ...rated.map(k => fw[k].interval_s || 0));
    const mins = Math.round(secs / 60);
    // Under a minute between readings the rate is noise (and would read "0 min"): say only the day's count.
    const recent = !rated.length || secs < 60 ? "" : mins === 5 ? ` \u00b7 ${tenth(perMin)}/min now` : ` \u00b7 ${tenth(perMin)}/min in the last ${mins} min`;
    const per = live.map(k => `${FIREWALL_NAMES[k]} ${BM.fmt.num(fw[k].packets_24h)} in 24 h.`).join(" ");
    const part = live.some(k => fw[k].covered_s < 86400 - 600) ? " Counting began less than a day ago." : "";
    const tipText = `${per}${part} UFW counts drops by its rules plus its default deny (the INPUT and FORWARD policy). CrowdSec counts its drops of banned addresses.${why.length ? " " + why.join(" ") : ""}`;
    const what = firewallDetail(fw.detail);
    return {state: "ok", text: `Firewall drops: ${compact(day)} in 24 h${recent}`, tip: what ? `${what} ${tipText}` : tipText, day, perMin, what};
  }
  const BAN_ORIGINS = {crowdsec: "seen here", community: "community blocklist", lists: "subscribed list", manual: "manual", other: "other"};
  /** What the drops are, from firewall.detail: "Blocklist: 13,272 Probing for pages that don't exist (community
      blocklist), … · Blocked ports (a sample of UFW's log): UDP 443 (1.6k), …". Empty when there is none to say. */
  function firewallDetail(d) {
    if (!d) return "";
    const parts = [];
    if (d.bans?.top?.length) parts.push(`Blocklist: ${d.bans.top.slice(0, 3).map(b => `${BM.fmt.num(b.count)} ${b.label} (${BAN_ORIGINS[b.origin] || b.origin})`).join(", ")}${d.bans.total > d.bans.top.slice(0, 3).reduce((n, b) => n + b.count, 0) ? `; ${BM.fmt.num(d.bans.total)} bans in all` : ""}.`);
    if (d.ports?.top?.length) parts.push(`Blocked ports in the last day (a sample of UFW's log): ${d.ports.top.map(p => `${p.proto}${p.port == null ? "" : " " + p.port} (${compact(p.count)})`).join(", ")}.${d.ports.unparsed ? ` ${BM.fmt.num(d.ports.unparsed)} log lines were not understood.` : ""}`);
    return parts.join(" ");
  }
  /** One Activity row's words from a job. */
  function jobLine(job) {
    let sub = "", subTip = "";
    if (job.state === "failed") { const f = BM.words.failure(job.error?.message, job.action); sub = f.what; subTip = f.next; }
    else if (job.state === "succeeded" && job.result && typeof job.result === "object") sub = job.result.summary || job.result.message ? say(job.result.summary || job.result.message, "") : "";
    else if (job.state === "succeeded" && typeof job.result === "string") sub = say(job.result, "");
    return {title: BM.words.jobTitle(job), sub, subTip, tone: BM.words.JOB_TONE[job.state] || "stale", icon: BM.words.JOB_ICON[job.state] || "stale",
      at: job.finished_at || job.started_at || job.created_at};
  }
  /** Whether a project's usage figures mean anything: stopped projects show a dash and a flat line,
      unless containers still run (a paused app's maintenance page), which is worth saying.
      `staging`: the staging containers running; `staging: true` in the answer adds the staging line. */
  function usage(status, containers, staging = 0) {
    const r = BM.words.running(status, {containers, staging: {containers: staging}});
    return {show: r.live, staging: r.staging, tip: r.tip};
  }
  /** Byte readouts: "4.7 GB" as a number and a small unit. Rates share one unit across values. */
  function sized(text) { const i = text.lastIndexOf(" "); return i < 0 ? esc(text) : `${esc(text.slice(0, i))}<small>${esc(text.slice(i + 1))}</small>`; }
  function rateUnit(max) {
    const U = ["B/s", "KB/s", "MB/s", "GB/s"]; let i = 0, d = 1;
    while (max >= 1000 * d && i < U.length - 1) { d *= 1000; i++; }
    return {d, u: U[i]};
  }
  const short = tenth;

  /* ---------- formats for chart readouts ---------- */
  const DASH = "–";
  const fPct = ([v]) => v == null ? DASH : `${Math.round(v)}<small>%</small>`;
  const fBytes = ([v]) => v == null ? DASH : sized(BM.fmt.bytes(v));
  const fRate = ([v]) => { if (v == null) return DASH; const s = rateUnit(v); return `${short(v / s.d)}<small>${s.u}</small>`; };
  const fNet = ([a, b]) => {
    if (a == null && b == null) return DASH;
    const s = rateUnit(Math.max(a || 0, b || 0));
    return `<span class="k s3"></span>${a == null ? DASH : short(a / s.d)}<span class="k s4"></span>${b == null ? DASH : short(b / s.d)}<small>${s.u}</small>`;
  };

  /* ---------- view state ---------- */
  const M = BM.store.metrics;
  const diskSum = new Array(M.N).fill(null);     // read + write, kept in place so its identity holds
  let el = null, S = {}, visible = false, dirty = true, refreshTimer = 0, pendingTimer = 0;
  const net = {traffic: null, trafficErr: null, shield: null, shieldErr: null, schedule: null, scheduleErr: null};
  const rows = new Map();                        // project -> row element (keyed, canvases kept)
  const stagingRows = new Map();                 // project -> its staging line (kept while the row is, hidden when staging is down)
  const showSystem = () => !!BM.settings?.prefs?.().system;
  const FLAT = new Array(M.N).fill(0);
  const DASH_EM = "—";
  const usageOf = name => { const p = M.projects.get(name); return usage(BM.store.project(name)?.status, p?.containers, p?.staging?.containers); };

  function cell(key, label, series, format, colors, opts) {
    return {key, label, series, format, colors, opts};
  }
  const CELLS = [
    cell("cpu", "CPU", [M.box.cpu], fPct, ["series-1"], {max: () => 100}),
    cell("mem", "Memory", [M.box.mem], fBytes, ["series-2"], {max: () => M.box.memTotal || Math.max(...M.box.mem.map(v => v || 0), 1)}),
    cell("net", "Network", [M.box.netIn, M.box.netOut], fNet, ["series-3", "series-4"], {floor: 2000}),
    cell("disk", "Disk", [diskSum], fRate, ["series-6"], {floor: 2000}),
  ];
  function cellTip(key) {
    const b = M.box, gb = v => BM.fmt.bytes(v);
    if (key === "cpu") return M.cpus ? `All ${M.cpus} cores. 100% means every core is busy.` : "100% means every core is busy.";
    if (key === "mem") return b.memTotal ? `Used of ${gb(b.memTotal)}. Cache is excluded.` : "Used memory. Cache is excluded.";
    if (key === "net") return "In and out, all projects.";
    return b.diskTotal ? `Reads and writes. ${Math.round((b.diskUsed || 0) / b.diskTotal * 100)}% of ${gb(b.diskTotal)} used.` : "Reads and writes.";
  }

  function build() {
    el.innerHTML = `
      <header class="verdict" id="h-verdict"></header>
      <section class="panel needs rows" id="h-needs" aria-label="Needs you" hidden></section>
      <section class="panel needs setup rows" id="h-setup" aria-label="To set up" hidden></section>
      <section class="sec" aria-label="Box resources">
        <div class="sec-h"><h2>Box</h2><span class="meta" id="h-mx-meta" hidden${tip("Hover a chart to read any moment.")}>${ic("chart", "sm")}Last 15 min</span></div>
        <div class="panel">
          <div class="problem" id="h-mx-off" hidden>${ic("stale")}<span class="grow"></span></div>
          <div id="h-mx">
            <div class="strip">${CELLS.map(c => `<div class="cell"><div class="cell-h"><span class="lbl" data-k="${c.key}">${c.label}</span>
              <span class="val" data-r="${c.key}"></span></div><canvas data-c="${c.key}" data-group="box" aria-label="${c.label}, last 15 minutes"></canvas></div>`).join("")}</div>
            <div class="strip-f" data-group="box"><span>15 min ago</span><span class="t">now</span></div>
          </div>
        </div>
      </section>
      <section class="sec" aria-label="Share by project" id="h-share-sec"></section>
      <div class="home-grid">
        <section class="sec" aria-label="Projects">
          <div class="sec-h"><h2>Projects</h2><span class="meta" id="h-pcount"></span></div>
          <div class="panel rows" id="h-projects"><div class="prow head" aria-hidden="true"><span></span><span>Name</span><span>State</span><span>CPU</span><span>Memory</span><span></span></div></div>
        </section>
        <div class="home-side">
          <section class="sec" aria-label="Activity">
            <div class="sec-h"><h2>Activity</h2><a class="meta see" href="${BM.router.href(null, "jobs")}">See all${ic("chevr", "sm")}</a></div>
            <div class="panel rows" id="h-activity"></div>
          </section>
          <section class="sec" aria-label="Running now">
            <div class="sec-h"><h2>Running now</h2><span class="meta" id="h-sched-meta"></span></div>
            <div class="panel rows sched" id="h-sched"></div>
          </section>
          <section class="sec" aria-label="Traffic and shield">
            <div class="sec-h"><h2>Traffic</h2><span class="meta"${tip("Requests to every site on this box.")}>Last 15 min</span></div>
            <div class="panel" id="h-traffic"></div>
          </section>
        </div>
      </div>`;
    S = {verdict: el.querySelector("#h-verdict"), needs: el.querySelector("#h-needs"), setup: el.querySelector("#h-setup"), mxOff: el.querySelector("#h-mx-off"),
      mx: el.querySelector("#h-mx"), mxMeta: el.querySelector("#h-mx-meta"), projects: el.querySelector("#h-projects"), pcount: el.querySelector("#h-pcount"),
      activity: el.querySelector("#h-activity"), traffic: el.querySelector("#h-traffic"),
      sched: el.querySelector("#h-sched"), schedMeta: el.querySelector("#h-sched-meta")};
    BM.share.mount(el.querySelector("#h-share-sec"), {onPeriod: pickPeriod});
    for (const c of CELLS) {
      BM.charts.mount(el.querySelector(`canvas[data-c="${c.key}"]`), {kind: "strip", group: "box", series: c.series, color: c.colors, ...c.opts});
      BM.charts.readout(el.querySelector(`[data-r="${c.key}"]`), {group: "box", series: c.series, format: c.format});
    }
  }

  /* ---------- sections ---------- */
  function renderVerdict() {
    const snap = BM.store.snap;
    if (!snap.status) { BM.ui.patch(S.verdict, `<span class="skel skel-h"></span>`); return; }
    // The verdict, the needs list and the checks chip all read snap.health, the same section the checks grid shows.
    const v = verdict(BM.words.needs(snap), checksState(snap), BM.words.setup(snap).length), c = checks(snap.health), sh = shield(net.shield, net.shieldErr);
    const facts = [];
    if (c) facts.push(`<span class="chip c-${c.tone}"${tip(c.tip, "Box checks")}>${ic("shield")}${esc(c.text)}</span>`);
    if (M.cpus) {
      const b = M.box, parts = [`${M.cpus} CPUs`, b.memTotal && `${BM.fmt.bytes(b.memTotal)} memory`, b.diskTotal && `${BM.fmt.bytes(b.diskTotal)} disk`].filter(Boolean);
      facts.push(`<span class="chip"${tip(parts.join(", ") + ".")}>${ic("cpu")}${M.cpus} vCPU</span>`);
    }
    if (sh.state === "ok" && sh.active != null)
      facts.push(`<span class="chip"${tip(`Addresses the shield is blocking now. ${sh.attackText} attacks stopped in the last day.`, "Shield")}>${ic("lock")}${esc(sh.banText)}</span>`);
    BM.ui.patch(S.verdict, `<span class="glyph c-${v.tone}">${ic(v.icon)}</span><h1${tip(v.tip)}>${esc(v.text)}</h1><div class="facts">${facts.join("")}</div>`);
  }
  /** The page where the owner decides on access requests, on the box's sign-in host; null while that is not known. */
  function approvalsHref(ui) {
    return ui && !ui.fixture && /^https:\/\/[a-z0-9.-]+$/.test(String(ui.auth_origin)) ? ui.auth_origin + "/approvals" : null;
  }
  function renderNeeds() {
    const list = BM.store.snap.status ? BM.words.needs(BM.store.snap) : [];
    S.needs.hidden = !list.length;
    BM.ui.patch(S.needs, list.map(n => {
      const body = `${ic(n.icon, "lead")}<span class="txt"><b>${esc(n.title)}</b><span class="why"${tip(n.tip)}>${esc(n.why)}</span></span>`;
      if (n.check) return `<div class="need c-${n.tone}">${body}</div>`;     // a box check has no page of its own
      const page = n.approvals && approvalsHref(BM.store.ui);
      if (page) return `<a class="need c-${n.tone}" href="${esc(page)}" target="_blank" rel="noopener noreferrer">${body}<span class="btn sm">Open</span></a>`;
      if (!n.project && !n.claim) return `<div class="need c-${n.tone}">${body}</div>`;
      const href = n.claim ? BM.router.href(null, "settings") : BM.router.href(n.project);
      return `<a class="need c-${n.tone}" href="${href}">${body}<span class="btn sm">Open</span></a>`;
    }).join(""));
    // Setup gaps: quieter, and never counted by the verdict. Where Settings covers one, it opens that row.
    const gaps = BM.store.snap.status ? BM.words.setup(BM.store.snap) : [];
    S.setup.hidden = !gaps.length;
    BM.ui.patch(S.setup, gaps.map(g => {
      const body = `${ic("info", "lead")}<span class="txt"><b>${esc(g.title)}</b><span class="why">${esc(g.why)}</span></span>`;
      if (!g.section) return `<div class="need c-info">${body}</div>`;
      return `<a class="need c-info" href="${BM.router.href(null, "settings", g.section)}">${body}<span class="btn sm">Set up</span></a>`;
    }).join(""));
  }
  function renderMetrics() {
    for (let i = 0; i < M.N; i++) {
      const r = M.box.diskRead[i], w = M.box.diskWrite[i];
      diskSum[i] = r == null && w == null ? null : (r || 0) + (w || 0);
    }
    if (!visible || document.hidden) return;          // a hidden tab catches up on visibilitychange
    renderShareMem();
    const hasData = M.box.cpu.some(v => v != null) || M.box.mem.some(v => v != null);
    const off = M.failed ? say(M.failed, "Live charts stopped.") : M.seq != null && !hasData ? "The box could not measure its resources just now." : "";
    S.mxOff.hidden = !off; S.mx.hidden = !!off;
    if (off) BM.ui.patch(S.mxOff.querySelector(".grow"), esc(off));
    let samples = 0; for (const v of M.box.cpu) if (v != null && ++samples >= 10) break;
    S.mxMeta.hidden = samples < 10 || !!off;     // "Last 15 min" over a single dot would mislead
    rowTips();
    for (const lbl of el.querySelectorAll(".cell-h .lbl")) {
      const t = cellTip(lbl.dataset.k);
      if (lbl.getAttribute("data-tip") !== t) lbl.setAttribute("data-tip", t);
    }
    if (M.cpus && !S.verdict.querySelector('[data-i="cpu"]')) renderVerdict();
  }

  function makeRow(name) {
    const a = document.createElement("a");
    a.className = "prow"; a.href = BM.router.href(name);
    a.innerHTML = `<span class="dot"></span><span class="name"><b>${esc(name)}</b><span class="ago"></span></span><span class="state"><span class="sw"></span><span class="only" hidden>Only staging is running</span></span>
      ${sparks()}<span class="chev">${ic("chevr", "sm")}</span>`;
    mountSparks(a, () => usageOf(name).show, () => M.projects.get(name));
    return a;
  }
  const sparks = () => `<span class="spark cpu"><canvas aria-hidden="true"></canvas><span class="v"></span></span>
      <span class="spark mem"><canvas aria-hidden="true"></canvas><span class="v"></span></span>`;
  /** A line's CPU and memory sparklines: `live()` says whether its figures mean anything, `part()` gives its series. */
  function mountSparks(a, live, part) {
    const ser = key => () => live() ? part()?.[key] : FLAT;
    const dim = () => !live();
    const shown = f => values => live() ? f(values) : DASH_EM;
    const [cc, mc] = a.querySelectorAll("canvas"), [cv, mv] = a.querySelectorAll(".v");
    BM.charts.mount(cc, {kind: "spark", win: 150, series: [ser("cpu")], color: ["series-1"], floor: 5, dim});
    BM.charts.mount(mc, {kind: "spark", win: 150, series: [ser("mem")], color: ["series-2"], range: true, dim});
    BM.charts.readout(cv, {series: [ser("cpu")], format: shown(fPct)});
    BM.charts.readout(mv, {series: [ser("mem")], format: shown(fBytes)});
  }
  /** The project's staging line: subordinate, its own state, CPU and memory; shown only while staging runs. */
  function makeStagingRow(name) {
    const a = document.createElement("a");
    a.className = "prow stg"; a.href = BM.router.href(name); a.hidden = true;
    a.setAttribute("aria-label", `${name}, staging`);
    a.innerHTML = `<span></span><span class="name"><span class="env">staging</span></span><span class="state"><span class="st c-ok"${tip("Staging's containers are running.")}>Running</span></span>
      ${sparks()}<span></span>`;
    mountSparks(a, () => usageOf(name).staging, () => M.projects.get(name)?.staging);
    return a;
  }
  function renderProjects() {
    const list = BM.store.snap.status ? BM.store.projects(showSystem()) : null;
    if (!list) { BM.ui.patch(S.pcount, ""); if (!rows.size && !S.projects.querySelector(".skel")) S.projects.insertAdjacentHTML("beforeend", `<span class="skel"></span><span class="skel skel-s"></span>`); return; }
    for (const s of S.projects.querySelectorAll(".skel")) s.remove();
    BM.ui.patch(S.pcount, String(list.length));
    const keep = new Set(list.map(r => r.project));
    for (const [name, row] of rows) if (!keep.has(name)) { row.remove(); rows.delete(name); stagingRows.get(name)?.remove(); stagingRows.delete(name); }
    for (const r of list) {
      let row = rows.get(r.project);
      if (!row) { row = makeRow(r.project); rows.set(r.project, row); }
      const s = BM.store.projectState(r);
      row.firstElementChild.className = `dot c-${s.tone}`;
      BM.ui.patch(row.querySelector(".ago"), r.deployed_at ? BM.ui.when(r.deployed_at, "") : "");
      BM.ui.patch(row.querySelector(".sw"), `<span class="st c-${s.tone}"${tip(s.tip)}>${esc(s.label)}</span>`);
      if (!stagingRows.has(r.project)) stagingRows.set(r.project, makeStagingRow(r.project));
      S.projects.append(row, stagingRows.get(r.project));   // keeps order; moving a node keeps its canvases
    }
    rowTips();
    if (!list.length) BM.ui.patch(S.pcount, "0");
    let empty = S.projects.querySelector(".empty");
    if (!list.length && !empty) S.projects.insertAdjacentHTML("beforeend", `<div class="empty">No projects yet.</div>`);
    else if (list.length && empty) empty.remove();
  }
  /** The usage tooltip on each row's figures (a paused app with running containers says so), and the
      staging line, shown while staging runs (live samples, not snapshots, say when it comes and goes). */
  function rowTips() {
    for (const [name, row] of rows) {
      const u = usageOf(name), t = u.tip, line = stagingRows.get(name), only = row.querySelector(".only");
      if (line && line.hidden === u.staging) line.hidden = !u.staging;
      if (only.hidden === (u.staging && !u.show)) only.hidden = !(u.staging && !u.show);
      for (const sp of row.querySelectorAll(".spark")) {
        if ((sp.getAttribute("data-tip") || "") === t) continue;
        if (t) sp.setAttribute("data-tip", t); else sp.removeAttribute("data-tip");
      }
    }
  }
  function renderActivity() {
    const jobs = BM.store.snap.jobs?.jobs;
    if (!jobs) { BM.ui.patch(S.activity, BM.store.snap.status ? `<div class="empty">Nothing has run yet.</div>` : `<span class="skel"></span>`); return; }
    const latest = jobs.slice().sort((a, b) => String(b.created_at).localeCompare(String(a.created_at))).slice(0, 5);
    BM.ui.patch(S.activity, latest.length ? latest.map(j => {
      const l = jobLine(j);
      return `<a class="act c-${l.tone}" href="${BM.router.href(j.project, "job", j.id)}">${ic(l.icon)}<span>${esc(l.title)}${l.sub ? `<span class="sub"${tip(l.subTip)}>${esc(l.sub)}</span>` : ""}</span>${BM.ui.when(l.at)}</a>`;
    }).join("") : `<div class="empty">Nothing has run yet.</div>`);
  }
  function renderSchedule() { BM.schedule.render(S.sched, S.schedMeta, net.schedule, net.scheduleErr, visible); }
  function waitLine(text, icon = "stale") { return `<div class="tline">${ic(icon, "sm")}<span>${esc(text)}</span></div>`; }
  function renderTraffic() {
    const t = traffic(net.traffic, net.trafficErr), s = shield(net.shield, net.shieldErr);
    let web;
    if (t.state === "loading") web = `<span class="skel"></span>`;
    else if (t.state !== "ok") web = waitLine(t.text, t.state === "pending" ? "stale" : "info");
    else web = `<div class="tstats">
        <div class="tstat"${tip(`${BM.fmt.num(t.requests)} requests, about ${short(t.rps || 0)} a second.`)}><span class="l">Requests</span><span class="n">${esc(t.requestsText)}</span></div>
        <div class="tstat${t.shareTone ? ` c-${t.shareTone}` : ""}"${tip(`${BM.fmt.num(t.errors)} requests ended in a server error.`)}><span class="l">Errors</span><span class="n">${esc(t.shareText)}</span></div>
        <div class="tstat"${tip("95 of 100 requests were answered faster than this.")}><span class="l">Slowest 5%</span><span class="n">${esc(t.p95Text)}</span></div>
      </div>${t.stale ? waitLine(t.stale, "info") : ""}`;
    let sh;
    if (s.state === "loading") sh = `<span class="skel"></span>`;
    else if (s.state !== "ok") sh = waitLine(s.text, s.state === "pending" ? "stale" : "info");
    else {
      const max = Math.max(1, ...s.kinds.map(k => k.alerts));
      sh = `<div class="kinds">${s.kinds.length ? s.kinds.map(k => `<div class="kind"><span class="kl">${esc(k.label)}</span><i class="kb" data-w="${Math.round(k.alerts / max * 100)}"></i><span class="kn">${esc(BM.fmt.num(k.alerts))}</span></div>`).join("") : `<div class="tline">${ic("check", "sm")}<span>No attacks in the last day.</span></div>`}</div>`;
    }
    const shMeta = s.state === "ok" ? `<span class="meta"${tip(`${s.attackText} attacks detected in the last day${s.capped ? " (counted from the newest 2000)" : ""}.${s.passkeyFails ? ` ${s.passkeyFails} failed passkey sign-ins.` : ""}`)}>${esc(s.banText)} now</span>` : "";
    const fw = s.state === "ok" ? firewall(net.shield) : null;
    const fwLine = fw ? `<div class="tline"${tip(fw.tip)}>${ic("shield", "sm")}<span>${esc(fw.text)}</span></div>` : "";
    BM.ui.patch(S.traffic, `<div class="tweb">${web}</div><div class="subh">${ic("shield", "sm")}Shield${shMeta}</div><div class="tshield">${sh}${fwLine}</div>`);
    for (const b of S.traffic.querySelectorAll(".kb[data-w]")) b.style.setProperty("--w", b.dataset.w + "%");   // CSP: no inline style attributes
  }

  /* ---------- traffic and shield reads: on show, then at most once a minute while visible ---------- */
  async function fetchOne(path, key, force) {
    try { net[key] = await BM.cache.read(path, {maxAge: 60000, force}); net[key + "Err"] = null; }
    catch (e) { net[key + "Err"] = e; }
  }
  async function refreshNet(force = false) {
    await Promise.all([fetchOne("/api/traffic", "traffic", force), fetchOne("/api/shield", "shield", force),
      fetchOne("/api/schedule", "schedule", force)]);
    if (!visible) return;
    renderTraffic(); renderSchedule(); renderVerdict(); renderShareUsage(false);
    // The watchers start on the first read and answer "first reading pending"; look once more shortly after.
    const pending = traffic(net.traffic, net.trafficErr).state === "pending" || shield(net.shield, net.shieldErr).state === "pending";
    clearTimeout(pendingTimer);
    if (pending && !force) pendingTimer = setTimeout(() => visible && refreshNet(true), 12000);
  }

  /* ---------- share by project: memory with every live sample; traffic and CPU from usage.get ---------- */
  const share = {usage: new Map(), memInput: null, busyTimer: 0, retry: 0};   // usage: window -> {doc, err, at}
  const usagePath = w => `/api/usage?window=${w}`;
  const clock = t => new Date(t).toLocaleTimeString("en-GB", {hour: "2-digit", minute: "2-digit"});
  const lastOf = arr => arr ? arr[arr.length - 1] : null;
  /** The *System projects* setting decides whether plugins' own projects are rows of their own here too, or
      fold into System (memory, CPU) and boxmunge (traffic). */
  function shareProjects() {
    const users = BM.store.projects(showSystem()), names = new Set(users.map(r => r.project));
    return {users, names, system: BM.store.projects(true).filter(r => !names.has(r.project))};
  }
  function renderShareColors() { BM.share.setColors(BM.shareModel.assignColors(BM.store.projects(showSystem()).map(r => r.project))); }
  function renderShareMem() {
    if (!BM.store.snap.status) return;
    if (BM.charts.live || !share.memInput) {
      const {users, system} = shareProjects(), used = lastOf(M.box.mem), age = performance.now() - M.lastAt;
      const staleWhy = M.failed ? say(M.failed, "Live charts stopped.") : M.seq != null && age > 10000 ? "No new reading for more than 10 seconds." : "";
      share.memInput = {used, total: M.box.memTotal, colors: BM.share.colors(),
        failed: M.failed ? say(M.failed, "Live charts stopped.") : M.seq != null && used == null ? "The box could not measure its memory just now." : "",
        asOf: used != null && staleWhy ? {time: clock(Date.now() - age), reason: staleWhy} : null,
        users: users.flatMap(r => {
          const p = M.projects.get(r.project), u = usageOf(r.project), v = lastOf(p?.mem), sv = lastOf(p?.staging?.mem);
          const prod = v != null ? {name: r.project, value: v}
            : u.show ? {name: r.project, value: null, reason: say(p?.unavailable, "No reading yet.")} : {name: r.project, value: 0};
          if (!u.staging) return [prod];   // staging not up: no row (a stopped staging is not news)
          return [prod, sv != null ? {name: r.project, env: "staging", value: sv}
            : {name: r.project, env: "staging", value: null, reason: say(p.staging.unavailable, "No reading yet.")}];
        }),
        sys: system.map(r => ({name: r.project, value: lastOf(M.projects.get(r.project)?.mem) ?? 0}))};
    }
    BM.share.update("mem", BM.shareModel.memory({...share.memInput, paused: !BM.charts.live, detail: showSystem()}), {entry: true});
  }
  function renderShareUsage(entry) {
    if (!BM.store.snap.status) return;
    const w = BM.share.period, u = share.usage.get(w) || {}, {names, system} = shareProjects(), t = traffic(net.traffic, net.trafficErr);
    const stale = u.doc && u.err ? {time: clock(u.at), reason: refusedText(u.err)}
      : u.doc && Date.now() - u.at > 300000 ? {time: clock(u.at), reason: "These figures have not been refreshed for over 5 minutes."} : null;
    const common = {doc: u.doc, window: w, users: [...names], systemNames: new Set(system.map(r => r.project)), colors: BM.share.colors(),
      error: u.err ? refusedText(u.err) : "", stale, detail: showSystem()};
    BM.share.update("web", BM.shareModel.usage("web", {...common, offText: t.state === "off" ? t.text : ""}), {entry});
    BM.share.update("cpu", BM.shareModel.usage("cpu", {...common, offText: M.failed ? say(M.failed, "Live charts stopped.") : ""}), {entry});
  }
  async function refreshUsage(force = false) {
    const w = BM.share.period, u = share.usage.get(w) || {};
    share.usage.set(w, u);
    try { const doc = await BM.cache.read(usagePath(w), {maxAge: 60000, force}); if (doc !== u.doc) { u.doc = doc; u.at = Date.now(); } u.err = null; }
    catch (e) { u.err = e; }
    if (!visible || w !== BM.share.period) return;
    renderShareUsage(true);
    // History starts with the upgrade: while a section has no reading yet, look once more shortly after.
    clearTimeout(share.retry);
    if (!force && u.doc && !(u.doc.cpu.covered_s && u.doc.traffic.covered_s)) share.retry = setTimeout(() => visible && refreshUsage(true), 15000);
  }
  /** A new period: keep the old rings until its figures arrive; past 150 ms, fade them and say it is loading. */
  function pickPeriod(w) {
    clearTimeout(share.busyTimer);
    if (share.usage.get(w)?.doc) renderShareUsage(false);
    else share.busyTimer = setTimeout(() => { for (const k of ["web", "cpu"]) BM.share.busy(k, `loading ${BM.shareModel.PERIOD[w]}…`); }, 150);
    refreshUsage().finally(() => { clearTimeout(share.busyTimer); for (const k of ["web", "cpu"]) BM.share.busy(k, ""); });
  }

  function renderAll() { renderVerdict(); renderNeeds(); renderShareColors(); renderMetrics(); renderShareUsage(false); renderProjects(); renderActivity(); renderSchedule(); renderTraffic(); dirty = false; }

  function init(root) {
    el = root; build();
    net.traffic = BM.cache.peek("/api/traffic") ?? null; net.shield = BM.cache.peek("/api/shield") ?? null;
    net.schedule = BM.cache.peek("/api/schedule") ?? null;
    BM.on("snapshot", () => { if (!visible) { dirty = true; return; } renderVerdict(); renderNeeds(); renderShareColors(); renderShareUsage(false); renderProjects(); renderActivity(); });
    BM.store.loadUi().then(() => { if (visible) renderNeeds(); else dirty = true; }, () => {});   // for the link to /approvals
    BM.on("metrics", renderMetrics);
    document.addEventListener("visibilitychange", () => { if (visible && !document.hidden) renderMetrics(); });
    BM.on("prefs", () => { if (visible) { renderProjects(); renderShareColors(); renderShareMem(); renderShareUsage(false); } else dirty = true; });
  }
  function show() {
    visible = true;
    if (dirty) renderAll(); else renderMetrics();
    refreshNet(); refreshUsage();
    clearInterval(refreshTimer);
    refreshTimer = setInterval(() => { if (visible && !document.hidden) { refreshNet(); refreshUsage(); } }, 60000);
  }
  function hide() { visible = false; BM.schedule.beat(S.sched, false); clearInterval(refreshTimer); clearTimeout(pendingTimer); clearTimeout(share.retry); }

  BM.home = {init, show, hide, verdict, checksState, checks, traffic, shield, firewall, firewallDetail, jobLine, usage, rateUnit, approvalsHref};
})();
