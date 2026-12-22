"""Release, upgrade and probation checks: config/version, the operational
log's upgrade record, the probation state, and the agent's transcript."""
from __future__ import annotations

import gzip
import json

from gate_harness import parse
from gate_harness.core import BOX, Ctx, Result, failed, passed, skipped

ROOT = "/opt/boxmunge"
LOG = f"{ROOT}/logs/boxmunge.log"
LOG_ARCHIVES_KEPT = 3


def load_log(ctx: Ctx) -> list[dict]:
    """The operational log's entries: the active file and the newest few
    daily archives (an upgrade near midnight UTC spans two files)."""
    def load() -> list[dict]:
        texts = []
        for path in ctx.glob(f"{LOG}.*")[-LOG_ARCHIVES_KEPT:]:
            raw = ctx.read_bytes(path) or b""
            texts.append((gzip.decompress(raw) if path.endswith(".gz") else raw).decode(errors="replace"))
        active = ctx.read(LOG)
        if active is None:
            ctx.note(f"{LOG} does not exist")
        texts.append(active or "")
        entries, bad = parse.parse_log("\n".join(texts))
        ctx.note(f"operational log: {len(entries)} entries, {bad} non-JSON line(s)")
        return sorted(entries, key=lambda e: e["ts"])
    return ctx.cached("log", load)


def record(ctx: Ctx) -> parse.UpgradeRecord:
    return ctx.cached("upgrade-record", lambda: parse.upgrade_record(load_log(ctx), ctx.opts.expect_version))


def since(ctx: Ctx) -> str | None:
    """Where the time-bounded checks start: --since, else the upgrade's
    Apply entry (upgrade profile)."""
    if ctx.opts.since:
        return ctx.opts.since
    rec = record(ctx) if ctx.opts.profile == "upgrade" else None
    return rec.apply["ts"] if rec and rec.apply else None


def _quote(entry: dict) -> str:
    return f"{entry['ts'][:19]}Z {entry['msg']}"


@BOX.check("VERSION")
def check_version(ctx: Ctx) -> Result:
    """config/version is the expected release."""
    text = ctx.read(f"{ROOT}/config/version")
    if text is None:
        return failed(f"{ROOT}/config/version does not exist")
    got = text.strip()
    want = ctx.opts.expect_version
    return passed(f"config/version {got}") if got == want else failed(f"config/version is {got}, expected {want}")


@BOX.check("INSTALL-MARKED")
def check_install_marked(ctx: Ctx) -> Result:
    """install.sh marked itself complete (upgrade-root/installer.sha256)."""
    path = f"{ROOT}/upgrade-root/installer.sha256"
    if ctx.exists(path):
        return passed(f"{path} present")
    tx = _transcript(ctx)
    if tx is not None and tx.applied_incomplete:
        return skipped(f"expected-incomplete: {path} absent and the transcript says install steps did not "
                       "complete; TX-INCOMPLETE names them")
    return failed(f"{path} absent: install.sh noted a step incomplete; the transcript lists "
                  "it above 'Install not marked complete'")


@BOX.check("UPG-APPLY", profiles=("upgrade",))
def check_apply(ctx: Ctx) -> Result:
    """The log records the apply and probation entry for this release."""
    rec = record(ctx)
    if rec.apply is None:
        return failed(f"no 'Apply X -> {ctx.opts.expect_version}' entry in the operational log")
    ctx.note("\n".join(json.dumps(e) for e in [rec.apply, rec.probation_entered] if e))
    if rec.probation_entered is None:
        return failed(f"{_quote(rec.apply)}; no 'probation entered' after it")
    return passed(f"{_quote(rec.apply)}; probation entered {rec.probation_entered['ts'][11:19]}Z")


@BOX.check("UPG-NO-ROLLBACK", profiles=("upgrade",))
def check_no_rollback(ctx: Ctx) -> Result:
    """No rollback of this release in the log, and it is not blocklisted."""
    rec = record(ctx)
    want = ctx.opts.expect_version
    problems = [_quote(e) for e in rec.rollbacks]
    blocklist = ctx.read(f"{ROOT}/upgrade-state/blocklist.json")
    ctx.note(f"blocklist.json: {blocklist!r}")
    if blocklist and blocklist.strip():
        if want in json.loads(blocklist):
            problems.append(f"blocklist.json lists {want}")
    if rec.apply is None:
        problems.append("no apply entry to anchor on (see UPG-APPLY)")
    if problems:
        return failed("; ".join(problems))
    return passed(f"no rollback entry since the apply; {want} not blocklisted")


@BOX.check("UPG-PROBATION", profiles=("upgrade",))
def check_probation(ctx: Ctx) -> Result:
    """Probation is running for this release, or ended by a recorded route."""
    want = ctx.opts.expect_version
    text = ctx.read(f"{ROOT}/upgrade-state/probation.json")
    rec = record(ctx)
    if text is not None:
        ctx.note(f"probation.json:\n{text}")
        doc = json.loads(text)
        if doc.get("version") != want:
            return failed(f"probation.json names {doc.get('version')}, expected {want}")
        if ctx.opts.require_probation_ended:
            return failed(f"{want} still on probation until {doc.get('expires_at')} (--require-probation-ended)")
        return passed(f"{want} on probation until {doc.get('expires_at', '?')[:16]}")
    if rec.probation_end is not None:
        return passed(f"ended: {_quote(rec.probation_end)}")
    return failed("probation.json is gone but the log records no end (removed by hand?)")


def _transcript(ctx: Ctx) -> parse.Transcript | None:
    path = ctx.opts.transcript
    if not path:
        return None

    def load() -> parse.Transcript:
        text = ctx.read(path)
        if text is None:
            raise FileNotFoundError(f"--transcript {path} does not exist")
        return parse.parse_transcript(text, ctx.opts.expect_version, ctx.opts.profile)
    return ctx.cached("transcript", load)


NO_TRANSCRIPT = "no --transcript given"


@BOX.check("TX-EXIT")
def check_exit(ctx: Ctx) -> Result:
    """The upgrade or install command exited 0 (--exit-code)."""
    if ctx.opts.exit_code is None:
        return skipped("no --exit-code given")
    rc = ctx.opts.exit_code
    return passed("exit 0") if rc == 0 else failed(f"exit {rc}")


@BOX.check("TX-COMPLETE")
def check_complete(ctx: Ctx) -> Result:
    """The transcript's completion line names this release."""
    tx = _transcript(ctx)
    if tx is None:
        return skipped(NO_TRANSCRIPT)
    if tx.complete:
        return passed(tx.complete)
    if tx.applied_incomplete:
        return skipped(f"expected-incomplete: the transcript has the applied-but-steps-did-not-complete WARN, "
                       f"not the completion line ({tx.applied_incomplete[-90:]})")
    return failed("no completion line for this release in the transcript")


@BOX.check("TX-COSIGN", profiles=("upgrade",))
def check_cosign(ctx: Ctx) -> Result:
    """The shim verified the release's cosign signature."""
    tx = _transcript(ctx)
    if tx is None:
        return skipped(NO_TRANSCRIPT)
    return passed(parse.COSIGN_LINE) if tx.cosign else failed("no cosign verification line in the transcript")


@BOX.check("TX-DASHBOARD", profiles=("upgrade",))
def check_dashboard(ctx: Ctx) -> Result:
    """The dashboard was updated to this release (when the UI is enabled)."""
    tx = _transcript(ctx)
    if tx is None:
        return skipped(NO_TRANSCRIPT)
    if tx.dashboard_failed:
        return failed(tx.dashboard_failed)
    if tx.dashboard:
        return passed(tx.dashboard)
    return skipped("no dashboard line in the transcript (UI not enabled?)")


@BOX.check("TX-NO-ROLLBACK")
def check_tx_rollback(ctx: Ctx) -> Result:
    """No rollback line and no traceback in the transcript."""
    tx = _transcript(ctx)
    if tx is None:
        return skipped(NO_TRANSCRIPT)
    problems = tx.rollback[:2] + ([f"{tx.tracebacks} traceback(s)"] if tx.tracebacks else [])
    return failed("; ".join(problems)) if problems else passed("no ROLLBACK line, no traceback")


@BOX.check("TX-INCOMPLETE")
def check_tx_incomplete(ctx: Ctx) -> Result:
    """install.sh did not report incomplete steps."""
    tx = _transcript(ctx)
    if tx is None:
        return skipped(NO_TRANSCRIPT)
    return failed("; ".join(tx.incomplete[:2])) if tx.incomplete else passed("no incomplete-install text")


@BOX.check("TRACEBACK")
def check_tracebacks(ctx: Ctx) -> Result:
    """No Python traceback in the journal or operational log since the apply (or --since)."""
    start = since(ctx)
    if start is None:
        return skipped("no start time: pass --since (fresh profile) or see UPG-APPLY")
    stamp = start.replace("T", " ")[:19] + " UTC"
    journal = ctx.run(["journalctl", "--no-pager", "-o", "short-iso", "--since", stamp], timeout=120)
    if not journal.ok:
        return failed(f"journalctl failed (rc {journal.rc}): {journal.err.strip()[:120]}")
    j_hits = [ln for ln in journal.out.splitlines() if "Traceback (most recent call last)" in ln]
    l_hits = parse.tracebacks_in_log(load_log(ctx), start)
    ctx.note("journal hits:\n" + "\n".join(j_hits) + "\nlog hits:\n" + "\n".join(json.dumps(e) for e in l_hits))
    if j_hits or l_hits:
        first = j_hits[0] if j_hits else _quote(l_hits[0])
        return failed(f"{len(j_hits)} in the journal, {len(l_hits)} in the log since {start[:19]}; first: {first}")
    return passed(f"none since {start[:19]}")
