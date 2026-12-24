"""Host state: edge network and ports, firewall, journald, THP, AIDE,
CrowdSec and the build worker's memory cap."""
from __future__ import annotations

import gzip
import json
import re
from datetime import datetime

from gate_harness import checks_health, checks_upgrade, parse
from gate_harness.core import BOX, Ctx, HarnessError, Result, failed, passed, skipped

CADDY = "boxmunge-caddy"
JOURNALD_MAIN = "/etc/systemd/journald.conf"
JOURNALD_DIR = "/etc/systemd/journald.conf.d"
JOURNALD_DROPIN = f"{JOURNALD_DIR}/50-boxmunge-size.conf"
THP = "/sys/kernel/mm/transparent_hugepage/enabled"
THP_TMPFILES = "/etc/tmpfiles.d/boxmunge-thp.conf"
AIDE_CONF = "/etc/aide/aide.conf"
AIDE_DIR = "/etc/aide/aide.conf.d"
AIDE_RULES = f"{AIDE_DIR}/90_boxmunge"
AIDE_DB = "/var/lib/aide/aide.db"
AIDE_STATE = "/var/lib/aide"
AIDE_DB_PRIVATE = "aide.db.boxmunge-new"
AIDE_PRIORITY = "/etc/systemd/system/dailyaidecheck.service.d/boxmunge-priority.conf"
AIDE_REBASELINE = "/opt/boxmunge/upgrade-root/aide-rebaseline.json"
REBASELINE_UNIT = "boxmunge-aide-rebaseline.service"
# The unit's own start or end, as systemd 257 (Debian 13) logs them with -o cat
# (gate A8). Anything else for the unit, notably the "Failed to open
# /run/systemd/transient/..." lines systemd logs after the transient unit is
# collected, is not a run.
_RUN_LINE = re.compile(rf"^(?:(?:Started|Finished) {re.escape(REBASELINE_UNIT)}\b"
                       rf"|{re.escape(REBASELINE_UNIT)}: (?:Deactivated successfully|Failed with result|Main process exited))")
NO_RECORD_EXPECTED = "expected a rebaseline this upgrade (--expect-rebaseline), but there is no record"


@BOX.check("EDGE-NET")
def check_edge_net(ctx: Ctx) -> Result:
    """boxmunge-edge is dual-stack and Caddy has an IPv6 address on it."""
    cmd = ctx.run(["docker", "network", "inspect", "boxmunge-edge"])
    if not cmd.ok:
        return failed(f"docker network inspect boxmunge-edge failed: {cmd.err.strip()[:120]}")
    problems, desc = parse.edge_network_problems(cmd.out, CADDY)
    return failed(f"{'; '.join(problems)} ({desc})") if problems else passed(desc)


@BOX.check("CADDY-PORTS")
def check_caddy_ports(ctx: Ctx) -> Result:
    """Caddy publishes 80/443 tcp (and 443/udp for HTTP/3) on IPv4 and IPv6."""
    cmd = ctx.run(["docker", "port", CADDY])
    if not cmd.ok:
        return failed(f"docker port {CADDY} failed: {cmd.err.strip()[:120]}")
    found = parse.parse_docker_ports(cmd.out)
    missing = parse.missing_ports(found, http3=not ctx.opts.no_http3)
    listed = " ".join(sorted(f"{p}/{f}" for p, f in found))
    return failed(f"missing {', '.join(missing)}; has {listed}") if missing else passed(listed)


@BOX.check("UFW-RULES")
def check_ufw(ctx: Ctx) -> Result:
    """UFW is active and allows 443/tcp (and 443/udp for HTTP/3) on v4 and v6."""
    cmd = ctx.run(["ufw", "status"])
    if not cmd.ok or "Status: active" not in cmd.out:
        return failed(f"ufw is not active: {cmd.out.strip()[:80]}")
    allow = parse.parse_ufw_allow(cmd.out)
    want = ["443/tcp"] + ([] if ctx.opts.no_http3 else ["443/udp"])
    missing = [f"{r} {f}" for r in want for f in ("v4", "v6") if (r, f) not in allow]
    return failed(f"no ALLOW for {', '.join(missing)}") if missing else passed(f"ALLOW {' '.join(want)} v4+v6")


@BOX.check("JOURNALD")
def check_journald(ctx: Ctx) -> Result:
    """boxmunge's journal size cap is in place, unless the operator set one."""
    files = {p: ctx.read(p) or "" for p in [JOURNALD_MAIN, *ctx.glob(f"{JOURNALD_DIR}/*.conf")]}
    operator = parse.operator_journal_caps(files, JOURNALD_DROPIN)
    dropin = files.get(JOURNALD_DROPIN)
    ctx.note(json.dumps(files, indent=1))
    if operator:
        if dropin is not None:
            return failed(f"operator caps in {', '.join(operator)} but {JOURNALD_DROPIN} is also present")
        return passed(f"operator caps kept ({', '.join(operator)}); no boxmunge drop-in")
    if dropin is None:
        return failed(f"no {JOURNALD_DROPIN} and no operator cap (a logging.max_age or hold "
                      "blocks it? see the journald line in the transcript)")
    caps = " ".join(m.group(0).strip() for m in re.finditer(r"^\s*\w+MaxUse=\S+", dropin, re.M))
    return passed(f"drop-in: {caps}")


@BOX.check("THP")
def check_thp(ctx: Ctx) -> Result:
    """Transparent huge pages are not [always]."""
    text = ctx.read(THP)
    if text is None:
        return skipped(f"{THP} does not exist (kernel without THP)")
    mode = parse.thp_mode(text)
    tmp = "tmpfiles present" if ctx.exists(THP_TMPFILES) else "no tmpfiles entry"
    return failed(f"THP is [always] ({tmp})") if mode == "always" else passed(f"[{mode}], {tmp}")


@BOX.check("AIDE-DROPIN")
def check_aide_dropin(ctx: Ctx) -> Result:
    """boxmunge's AIDE rules exist under a name aide.conf includes."""
    if not ctx.exists(AIDE_DIR):
        return skipped(f"no {AIDE_DIR} (AIDE not installed)")
    problems = []
    if ctx.exists(f"{AIDE_RULES}.conf"):
        problems.append(f"{AIDE_RULES}.conf still present (never read)")
    rules = ctx.read(AIDE_RULES)
    if rules is None:
        problems.append(f"{AIDE_RULES} absent")
    elif "!/var/lib/docker" not in rules:
        problems.append("rules lack !/var/lib/docker")
    regex = parse.aide_include_regex(ctx.read(AIDE_CONF) or "", AIDE_DIR)
    ctx.note(f"include regex: {regex!r}")
    name = AIDE_RULES.rsplit("/", 1)[1]
    if regex is None:
        problems.append(f"no @@x_include of {AIDE_DIR} in {AIDE_CONF}")
    elif not re.fullmatch(regex.strip("^$"), name):
        problems.append(f"{name} does not match the include regex {regex}")
    return failed("; ".join(problems)) if problems else passed(f"{AIDE_RULES} present, matches {regex}")


@BOX.check("AIDE-PRIORITY")
def check_aide_priority(ctx: Ctx) -> Result:
    """The daily AIDE check runs at idle priority (boxmunge drop-in)."""
    text = ctx.read(AIDE_PRIORITY)
    if text is None:
        return failed(f"{AIDE_PRIORITY} absent")
    props = parse.systemd_props(text)
    line = " ".join(f"{k}={props.get(k, '-')}" for k in ("Nice", "IOSchedulingClass", "CPUWeight", "MemoryHigh"))
    ok = props.get("Nice") == "19" and props.get("IOSchedulingClass") == "idle"
    return passed(line) if ok else failed(line)


@BOX.check("AIDE-DB")
def check_aide_db(ctx: Ctx) -> Result:
    """AIDE's database exists and holds no Docker or containerd paths."""
    if not ctx.exists(AIDE_DIR):
        return skipped("AIDE not installed")
    if _rebaseline_pending(ctx):
        return skipped(f"{REBASELINE_UNIT} still running or waiting to start; run this check again when it ends")
    raw = ctx.read_bytes(AIDE_DB)
    if raw is None:
        return failed(f"{AIDE_DB} absent")
    db = gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw
    counts = parse.aide_docker_entries(db)
    # aide.db.new is Debian's own (aideinit and the daily check write it): normal, not looked at.
    line = f"docker {counts['docker']}, containerd {counts['containerd']} entries"
    if any(counts.values()) and (_rebaseline_record(ctx) or {}).get("status") == "refused":
        # A refusal keeps the old database, Docker's entries and all; AIDE-REBASELINE
        # and AIDE-DB-KEPT judge the refusal itself.
        return passed(f"{line}, kept: the rebaseline refused (see AIDE-REBASELINE)")
    return failed(line) if any(counts.values()) else passed(line)


def _rebaseline_record(ctx: Ctx) -> dict | None:
    text = ctx.read(AIDE_REBASELINE)
    return None if text is None else json.loads(text)


def _rebaseline_pending(ctx: Ctx) -> bool:
    """The rebaseline unit is loaded: running, or queued behind dailyaidecheck (loaded but
    inactive). --collect unloads it once it ends. Same test as bootstrap/aide-dropin.sh."""
    return ctx.run(["systemctl", "show", "-p", "LoadState", "--value", REBASELINE_UNIT]).out.strip() == "loaded"


def _ran_this_apply(ctx: Ctx, start: str) -> bool:
    """The rebaseline unit started or ended since the apply began (it ran in this
    upgrade: install.sh may start it just before the apply entry, so its end counts too)."""
    stamp = start.replace("T", " ")[:19] + " UTC"
    cmd = ctx.run(["journalctl", "--no-pager", "-q", "-u", REBASELINE_UNIT, "--since", stamp, "-o", "cat"],
                  timeout=120)
    if not cmd.ok:
        raise HarnessError(f"journalctl -u {REBASELINE_UNIT} failed (rc {cmd.rc}): {cmd.err.strip()[:120]}")
    return any(_RUN_LINE.match(ln.strip()) for ln in cmd.out.splitlines())


def _not_this_upgrades(ctx: Ctx, doc: dict, start: str) -> Result | None:
    """A Result when the record is not this upgrade's to judge, else None.
    The rebaseline did not run since the apply: SKIP (FAIL under --expect-rebaseline).
    It ran but the record's "at" is before the apply (or missing): FAIL."""
    at = doc.get("at")
    if not _ran_this_apply(ctx, start):
        dated = f"record from {at}" if isinstance(at, str) else "record with no date"
        line = f"the rebaseline did not run in this upgrade ({dated}, {doc.get('status')}); nothing to judge"
        return failed(f"{line}, but --expect-rebaseline was given") if ctx.opts.expect_rebaseline else skipped(line)
    if not isinstance(at, str):
        return failed("the rebaseline ran in this upgrade but its record has no time (\"at\")")
    written = datetime.fromisoformat(at.replace("Z", "+00:00"))
    applied = datetime.fromisoformat(start.replace("Z", "+00:00"))
    if applied.tzinfo is None:
        applied = applied.replace(tzinfo=written.tzinfo)
    if written < applied:
        return failed(f"the rebaseline ran in this upgrade, but its record is from an earlier release "
                      f"(at {at[:19]}, this upgrade applied {start[:19]})")
    return None


@BOX.check("AIDE-REBASELINE", profiles=("upgrade",))
def check_aide_rebaseline(ctx: Ctx) -> Result:
    """The upgrade's AIDE rebaseline record, written by this upgrade, says rebuilt, current or
    built (a first database the install did not get to), or refused with examples."""
    text = ctx.read(AIDE_REBASELINE)
    if text is None:
        if ctx.opts.expect_rebaseline:
            return failed(NO_RECORD_EXPECTED)
        return skipped("no rebaseline record (the rules were already in place before this upgrade)")
    if _rebaseline_pending(ctx):
        return skipped(f"{REBASELINE_UNIT} still running or waiting to start; run this check again when it ends")
    ctx.note(text)
    doc = json.loads(text)
    start = checks_upgrade.since(ctx)
    if start is None:
        raise HarnessError("no upgrade apply time to date the rebaseline record against (see UPG-APPLY)")
    verdict = _not_this_upgrades(ctx, doc, start)
    if verdict is not None:
        return verdict
    status = doc.get("status")
    line = f"{status}: {doc.get('message', '')[:100]}"
    if status == "refused" and doc.get("examples"):
        # A refusal leaves AIDE as it was; the examples say what it would not bless.
        return passed(f"{line} ({doc.get('count', 0)} change(s), e.g. {', '.join(doc['examples'][:3])})")
    return passed(line) if status in ("rebuilt", "current", "built") else failed(line)


@BOX.check("AIDE-DB-KEPT", profiles=("upgrade",))
def check_aide_db_kept(ctx: Ctx) -> Result:
    """When the rebaseline refused, aide.db is older than the upgrade (it was not replaced)."""
    doc = _rebaseline_record(ctx)
    if doc is None and ctx.opts.expect_rebaseline:
        return failed(NO_RECORD_EXPECTED)
    if doc is None or doc.get("status") != "refused":
        return skipped("the rebaseline did not refuse")
    start = checks_upgrade.since(ctx)
    if start is None:
        return skipped("no upgrade start time (see UPG-APPLY)")
    verdict = _not_this_upgrades(ctx, doc, start)
    if verdict is not None:
        return verdict
    if not ctx.exists(AIDE_DB):
        return failed(f"{AIDE_DB} absent")
    changed = ctx.path(AIDE_DB).stat().st_mtime
    began = datetime.fromisoformat(start.replace("Z", "+00:00")).timestamp()
    line = f"aide.db modified {datetime.fromtimestamp(changed).isoformat(timespec='seconds')}, upgrade began {start[:19]}"
    return failed(f"refused, but aide.db changed after the upgrade began: {line}") if changed >= began else passed(line)


@BOX.check("AIDE-LEFTOVER")
def check_aide_leftover(ctx: Ctx) -> Result:
    """The rebaseline left no private database or aide.conf copy behind."""
    if not ctx.exists(AIDE_DIR):
        return skipped("AIDE not installed")
    if _rebaseline_pending(ctx):
        return skipped(f"{REBASELINE_UNIT} still running or waiting to start; run this check again when it ends")
    left = [*ctx.glob(f"{AIDE_STATE}/{AIDE_DB_PRIVATE}"), *ctx.glob(f"{AIDE_STATE}/.boxmunge-aide-*.conf")]
    return failed(f"left behind: {', '.join(left)}") if left else passed(f"no aide.db.boxmunge-new or private aide.conf in {AIDE_STATE}")


@BOX.check("AIDE-HEALTH-ROW")
def check_aide_health_row(ctx: Ctx) -> Result:
    """The aide health row says what the rebaseline record says (a refusal is OK and names examples)."""
    if not ctx.exists(AIDE_DIR):
        return skipped("AIDE not installed")
    row = checks_health.health(ctx, None).rows.get("aide")
    if row is None:
        return failed("no aide row in health")
    status, detail = row
    doc = _rebaseline_record(ctx) or {}
    problems = []
    if "None" in detail or "\n" in detail:
        problems.append("the detail has 'None' or a line break")
    if doc.get("status") == "refused":
        if status != "ok":
            problems.append(f"status {status} for a refused rebaseline (should be ok)")
        if "database not rebuilt" not in detail:
            problems.append("the detail does not say the database was not rebuilt")
        if doc.get("examples") and doc["examples"][0] not in detail:
            problems.append(f"the detail does not name {doc['examples'][0]}")
    elif status == "error":
        problems.append(f"status error: {detail[:100]}")
    return failed("; ".join(problems)) if problems else passed(f"{status}: {detail[:120]}")


@BOX.check("CROWDSEC")
def check_crowdsec(ctx: Ctx) -> Result:
    """CrowdSec and its bouncer are active, Caddy's collection is installed."""
    states = {u: ctx.run(["systemctl", "is-active", u]).out.strip()
              for u in ("crowdsec", "crowdsec-firewall-bouncer")}
    listing = ctx.run(["cscli", "collections", "list", "-o", "json"])
    if not listing.ok:
        raise HarnessError(f"cscli collections list failed: {listing.err.strip()[:120]}")
    cols = parse.collection_states(listing.out)
    shown = {k: cols.get(f"crowdsecurity/{k}", "absent") for k in ("caddy", "apache2", "nginx")}
    line = (" ".join(f"{u}={s}" for u, s in states.items()) + "; "
            + " ".join(f"{k}={v}" for k, v in shown.items()))
    ok = all(s == "active" for s in states.values()) and shown["caddy"].startswith("enabled")
    return passed(line) if ok else failed(line)


@BOX.check("BUILD-WORKER-MEM")
def check_build_memory(ctx: Ctx) -> Result:
    """Every capped build worker has the expected cap (half of RAM, 64 MB steps)."""
    names = ctx.run(["docker", "ps", "-a", "--filter", "name=^boxmunge-build-", "--format", "{{.Names}}"])
    workers = sorted(n for n in names.out.split() if n)
    if not workers:
        return skipped("no build worker yet (deploy a project with a build to check)")
    want = parse.expected_build_memory(parse.mem_total_kib(ctx.read("/proc/meminfo") or ""))
    wrong, uncapped, ok = [], [], []
    for w in workers:
        out = ctx.run(["docker", "inspect", "--format", "{{.HostConfig.Memory}} {{.HostConfig.MemorySwap}}", w]).out
        mem, swap = (int(x) for x in out.split())
        if mem == 0:
            uncapped.append(w)
        elif mem == want and swap == want:
            ok.append(w)
        else:
            wrong.append(f"{w}={mem}/{swap}")
    line = f"want {want}; ok {len(ok)}, uncapped until next build {len(uncapped)}"
    if wrong:
        return failed(f"{line}; wrong: {', '.join(wrong)}")
    if not ok:
        return skipped(f"{line} (no worker built on this release yet)")
    return passed(line)
