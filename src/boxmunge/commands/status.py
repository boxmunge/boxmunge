"""boxmunge status — dashboard view of all projects."""

import json
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from boxmunge.commands.argv import parse_args
from boxmunge.commands.health_state import MONITOR_STOPPED
from boxmunge.cve.autofix_record import read_autofixing, read_records
from boxmunge.cve.autofix_view import (
    BRING_INTO_REPO, autofixing_line, autofixing_summary, patched_line, patched_summary,
)
from boxmunge.cve.quarantine import (
    checked_quarantine_record, is_quarantined, read_quarantine_state,
)
from boxmunge.git_target import recorded_target
from boxmunge.fleet import PROJECT_INPUT_ERRORS, report_project_failure
from boxmunge.paths import BoxPaths, InvalidProjectName
from boxmunge.manifest import ManifestError, ManifestTooNew, load_manifest
from boxmunge.release_txn import open_install_reason
from boxmunge.project_inventory import (
    Inventory, classify, damaged_detail, project_dir_names, project_dirs,
)
from boxmunge.pause import awaiting_deploy, is_paused, pause_incomplete
from boxmunge.staged_release import SlotError, load_slot
from boxmunge.state import StateError, read_state
from boxmunge.config import ConfigError
from boxmunge.supply_chain.views import (
    FleetDrift, cooldown_warning, load_supply_chain_config, project_rows, target_json,
    tier_counts,
)
from boxmunge.supply_chain.views_text import status_cell
from boxmunge.cmd_hint import cmd_hint


def _short_ts(raw: str) -> str:
    """Trim an ISO timestamp to 'YYYY-MM-DD HH:MM:SS' (UTC). Pass-through on parse failure."""
    if not raw or raw == "-":
        return "-"
    # Normalize trailing Z so fromisoformat works on Python <3.11
    iso = raw.replace("Z", "+00:00") if raw.endswith("Z") else raw
    try:
        ts = datetime.fromisoformat(iso)
    except ValueError:
        return raw[:19]
    if ts.tzinfo is not None:
        ts = ts.astimezone(timezone.utc)
    return ts.strftime("%Y-%m-%d %H:%M:%S")


# Health states the health checks write; a missing state is "unknown".
HEALTH_STATES = ("ok", "failing", MONITOR_STOPPED, "unknown")
# Every value a row's "state" takes.
ROW_STATES = (*HEALTH_STATES, "quarantined", "paused", "pause_incomplete",
              "awaiting_deploy", "staged", "pre_registered", "error")
_LABELS = {"ok": "OK", MONITOR_STOPPED: "CRITICAL (stopped)", "failing": "FAILING",
           "unknown": "UNKNOWN", "quarantined": "QUARANTINED", "paused": "PAUSED",
           "pause_incomplete": "PAUSED (incomplete)",
           "awaiting_deploy": "PAUSED (awaiting deploy)",
           "staged": "STAGED (not live)", "pre_registered": "PRE-REGISTERED", "error": "ERROR"}


@dataclass
class StatusSnapshot:
    """Every project's dashboard row, and the projects that could not be read.

    Rows hold machine values: "state" is one of ROW_STATES, timestamps are
    as stored or None when absent, "quarantine", "patched" (the project runs
    images autofix patched: cve.autofix_view.patched_summary), "autofixing"
    (a patch is in progress), "git_manifest" (a non-default manifest path), "open_install" (why production starts wait
    for an install transaction left open: release_txn.open_install_reason)
    and "error" are None unless they apply.
    "supply_chain" counts a deployed project's services by protection tier
    (supply_chain.views.tier_counts); None for a row that is not one, and
    for one whose supply-chain records (or the host config) cannot be
    read, when "supply_chain_error" says why. A supply-chain fault never
    changes the row's state; it does make `status` exit 1.
    display_rows() turns them into what `status` prints.
    """

    projects_dir_exists: bool
    rows: list[dict[str, Any]] = field(default_factory=list)
    failures: list[tuple[str, Exception]] = field(default_factory=list)
    # Settings a project's manifest sets that are ignored (views.cooldown_warning).
    warnings: list[str] = field(default_factory=list)


def _row(name: str, state: str, *, last_check: str | None = None,
         deployed_at: str | None = None, quarantine: dict[str, str] | None = None,
         patched: dict[str, Any] | None = None, autofixing: dict[str, Any] | None = None,
         supply_chain: dict[str, Any] | None = None, supply_chain_error: str | None = None,
         error: str | None = None, next_step: str | None = None,
         open_install: str | None = None,
         git_manifest: str | None = None) -> dict[str, Any]:
    return {"project": name, "state": state, "last_check": last_check,
            "deployed_at": deployed_at, "quarantine": quarantine, "patched": patched,
            "autofixing": autofixing, "supply_chain": supply_chain,
            "supply_chain_error": supply_chain_error, "error": error, "next_step": next_step,
            "open_install": open_install, "git_manifest": git_manifest}


@dataclass(frozen=True)
class _SupplyChain:
    """The host config the tiers need, loaded once per collect_status, or
    why it cannot be, and one FleetDrift for every row."""

    config: dict[str, Any] | None
    error: str | None
    now: datetime
    drift: FleetDrift

    @classmethod
    def load(cls, paths: BoxPaths) -> "_SupplyChain":
        now = datetime.now(timezone.utc)
        try:
            return cls(load_supply_chain_config(paths), None, now, FleetDrift())
        except ConfigError as e:
            return cls(None, str(e), now, FleetDrift())

    def counts(self, paths: BoxPaths, name: str,
               records: tuple) -> tuple[dict[str, Any] | None, str | None]:
        if self.config is None:
            return None, self.error
        try:
            rows = project_rows(paths, name, self.now, self.config, records, self.drift)
        except PROJECT_INPUT_ERRORS as e:
            return None, str(e)
        return tier_counts([target_json(name, rows)]), None


def collect_status(paths: BoxPaths, *, projects: tuple[str, ...] | None = None) -> StatusSnapshot:
    """Build the dashboard rows without printing anything.

    A project whose state files cannot be read gets an "error" row and an
    entry in ``failures``; the other rows are still built.
    """
    projects_dir = paths.projects
    if not projects_dir.exists():
        return StatusSnapshot(projects_dir_exists=False)

    if projects is None:
        deployed = project_dir_names(paths)
        pre_registered = [p.name for p in project_dirs(paths) if p.name not in deployed]
    else:
        deployed = sorted(p for p in projects if classify(p, paths) is not Inventory.AWAITING)
        pre_registered = sorted(set(projects) - set(deployed))

    snapshot = StatusSnapshot(projects_dir_exists=True)
    supply_chain = _SupplyChain.load(paths)
    for name in deployed:
        try:
            if classify(name, paths) is Inventory.DAMAGED:
                raise ManifestError(damaged_detail(name))
            _refuse_too_new(paths, name)
            row = _project_row(name, paths, supply_chain)
            snapshot.rows.append(row)
            if supply_chain.config is not None and row["supply_chain_error"] is None:
                warning = cooldown_warning(paths, name, supply_chain.config)
                snapshot.warnings.extend([warning] if warning else [])
        except PROJECT_INPUT_ERRORS as e:
            snapshot.failures.append((name, e))
            snapshot.rows.append(_row(name, "error", error=f"{name}: {e}"))

    for name in pre_registered:
        try:
            snapshot.rows.append(_never_deployed_row(paths, name))
        except PROJECT_INPUT_ERRORS as e:
            snapshot.failures.append((name, e))
            snapshot.rows.append(_row(name, "error", error=f"{name}: {e}"))
    return snapshot


def _refuse_too_new(paths: BoxPaths, name: str) -> None:
    """Raise ManifestTooNew for a manifest written for a newer boxmunge: the
    row is then an error naming why and what to do, since this boxmunge
    cannot tell how that project runs. Any other manifest fault keeps the
    row's state and is named in its supply-chain cell, as before."""
    try:
        load_manifest(paths.project_manifest(name))
    except ManifestTooNew:
        raise
    except ManifestError:
        return   # reported by supply_chain.counts on the same row


def _non_default_manifest(paths: BoxPaths, name: str) -> str | None:
    target = recorded_target(paths, name)
    return None if target.is_default else target.manifest


def _never_deployed_row(paths: BoxPaths, name: str) -> dict[str, Any]:
    """Never deployed: "staged" when a release is in the staging slot (its
    next step depends on how far the stage or a promote got), else
    "pre_registered". An unreadable slot is a StateError."""
    try:
        slot = load_slot(paths, name)
    except InvalidProjectName:
        return _row(name, "pre_registered")   # no slot can be kept under such a name
    except SlotError as e:
        raise StateError(f"the staged release is unreadable: {e}") from e
    # A first install stopped before its files were in place.
    install = open_install_reason(paths, name)
    manifest = _non_default_manifest(paths, name)
    if slot is None:
        return _row(name, "pre_registered", open_install=install, git_manifest=manifest)
    return _row(name, "staged", next_step=staged_next_step(name, slot.state),
                open_install=install, git_manifest=manifest)


def staged_next_step(name: str, slot_state: str) -> str:
    """What to run for a project never deployed whose staging slot is in
    *slot_state* (staged_release.STATES)."""
    if slot_state == "starting":
        return (f"nothing is live yet, and the stage did not finish. Upload the bundle "
                f"and stage again, or remove it with `{cmd_hint(f'unstage {name}')}`")
    if slot_state == "retired":
        return (f"a promote of the staged release did not finish. Run "
                f"`{cmd_hint(f'promote {name}')}` again to finish it")
    return (f"nothing is live yet. Put the staged release live with "
            f"`{cmd_hint(f'promote {name}')}`, or upload a new bundle and run "
            f"`{cmd_hint('prod-deploy ' + name)}`")


def display_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The rows as `status` and `status --json` print them: display labels,
    "-" for an absent value, raw_status alongside, and "patched" and
    "autofixing" as the row holds them (null when they do not apply)."""
    shown = []
    for row in rows:
        state = row["state"]
        item = {
            "project": row["project"],
            "status": _LABELS[state],
            "last_check": row["last_check"] or "-",
            "deployed_at": row["deployed_at"] or "-",
            "raw_status": "pre-registered" if state == "pre_registered" else state,
            "patched": row["patched"],
            "autofixing": row["autofixing"],
            "supply_chain": row["supply_chain"],
            "supply_chain_error": row["supply_chain_error"],
            "next_step": row["next_step"],
            "open_install": row["open_install"],
        }
        if row["git_manifest"] is not None:   # only a non-default target shows
            item["git_manifest"] = row["git_manifest"]
        if row["quarantine"] is not None:
            item.update(row["quarantine"])
        if row["error"] is not None:
            item["error"] = row["error"]
        shown.append(item)
    return shown


def run_status(paths: BoxPaths, as_json: bool = False, projects: tuple[str, ...] | None = None) -> int:
    """Show status dashboard for all projects, or for *projects* only.

    A project whose state files cannot be read gets an ERROR row (and an
    ERROR line on stderr); the rest of the dashboard still renders. Returns
    1 if any project failed, else 0.
    """
    snapshot = collect_status(paths, projects=projects)
    if not snapshot.projects_dir_exists:
        print("No projects directory found.")
        return 0
    if not snapshot.rows:
        print("No projects registered.")
        return 0

    for name, error in snapshot.failures:
        report_project_failure("status", name, error, paths)
    for warning in snapshot.warnings:
        print(f"WARNING: {warning}", file=sys.stderr)

    rows = display_rows(snapshot.rows)
    if as_json:
        # JSON output keeps full-precision timestamps for machine consumption.
        print(json.dumps(rows, indent=2))
    else:
        _print_table(rows)
        _print_rehearsals(paths, projects)

    # A supply-chain fault leaves the row's state, but is a failure too: a
    # script must not read an unreadable ledger or config as healthy.
    sc_failed = [r for r in snapshot.rows if r["supply_chain_error"]]
    for row in sc_failed:
        report_project_failure("status", row["project"],
                               StateError(f"supply chain: {row['supply_chain_error']}"), paths)
    return 1 if snapshot.failures or sc_failed else 0


def _project_row(name: str, paths: BoxPaths, supply_chain: _SupplyChain) -> dict[str, Any]:
    """Build one deployed project's dashboard row from its state files."""
    deploy = read_state(paths.project_deploy_state(name))
    records = read_records(paths, name)
    counts, counts_error = supply_chain.counts(paths, name, records)
    facts = {"patched": patched_summary(records),
             "autofixing": autofixing_summary(read_autofixing(paths, name)),
             "supply_chain": counts, "supply_chain_error": counts_error,
             "open_install": open_install_reason(paths, name)}
    deployed_at = deploy.get("deployed_at")
    facts["git_manifest"] = _non_default_manifest(paths, name)
    # Quarantine takes precedence over pause if both markers exist
    # (mirrors lifecycle.is_blocked ordering — the security action is
    # the more specific one).
    if is_quarantined(name, paths):
        qstate = checked_quarantine_record(
            read_quarantine_state(name, paths), paths.project_quarantine_state(name))
        return _row(name, "quarantined", deployed_at=deployed_at, quarantine={
            "cve_id": qstate["cve_id"],
            "severity": qstate["effective_severity"] or qstate["severity"],
            "explanation": qstate["explanation"],
            "quarantined_at": qstate["quarantined_at"],
        }, **facts)
    if is_paused(name, paths):
        state = ("pause_incomplete" if pause_incomplete(name, paths) else
                 "awaiting_deploy" if awaiting_deploy(name, paths) else "paused")
        return _row(name, state, deployed_at=deployed_at, **facts)
    health = read_state(paths.project_health_state(name))
    state = health.get("status", "unknown")
    if state not in HEALTH_STATES:
        raise StateError(f"Health state {paths.project_health_state(name)} has the status "
                         f"{state!r}; boxmunge writes one of {', '.join(HEALTH_STATES)}")
    return _row(name, state, last_check=health.get("last_check"), deployed_at=deployed_at,
                **facts)


def _print_table(rows: list[dict[str, Any]]) -> None:
    """Human-readable dashboard."""
    # Trim timestamps to the second; widen STATUS to fit
    # "CRITICAL (stopped)" (18 chars) and "PRE-REGISTERED" (14 chars).
    col_project = 25
    col_status = 20
    col_ts = 19  # "YYYY-MM-DD HH:MM:SS"
    header = (
        f"{'PROJECT':<{col_project}} "
        f"{'STATUS':<{col_status}} "
        f"{'LAST CHECK (UTC)':<{col_ts}} "
        f"{'DEPLOYED (UTC)':<{col_ts}} "
        f"SUPPLY CHAIN"
    )
    print(header)
    print(
        f"{'-'*col_project} {'-'*col_status} "
        f"{'-'*col_ts} {'-'*col_ts} {'-'*12}"
    )
    for row in rows:
        print(
            f"{row['project']:<{col_project}} "
            f"{row['status']:<{col_status}} "
            f"{_short_ts(row['last_check']):<{col_ts}} "
            f"{_short_ts(row['deployed_at']):<{col_ts}} "
            f"{_supply_chain_cell(row)}"
        )

    # Rationale block — a quarantine without its CVE rationale is
    # actionably useless. Surface CVE id, severity, and explanation
    # directly so operators don't have to round-trip through
    # `security <project>` to find out why a site is offline.
    quarantined = [r for r in rows if r["raw_status"] == "quarantined"]
    if quarantined:
        print()
        print("Quarantined projects:")
        for row in quarantined:
            cve = row.get("cve_id", "-")
            sev = row.get("severity", "-")
            explanation = row.get("explanation", "") or ""
            since = _short_ts(row.get("quarantined_at", "-"))
            print(f"  {row['project']}: {cve} {sev} (since {since} UTC)")
            if explanation:
                print(f"    reason: {explanation}")
            print(f"    lift with: a deploy of a fixed release, or security resume "
                  f"{row['project']}")
    _print_git_manifests(rows)
    _print_staged(rows)
    _print_open_installs(rows)
    _print_autofix(rows)
    _print_supply_chain_errors(rows)


def _print_rehearsals(paths: BoxPaths, projects: tuple[str, ...] | None) -> None:
    from boxmunge.health_checks.recovery import summary
    shown = summary(paths, projects=projects)
    if shown is not None:
        mark = "WARNING: " if shown.status == "warn" else ""
        print(f"\nRecovery rehearsal: {mark}{shown.detail}")


def _print_git_manifests(rows: list[dict[str, Any]]) -> None:
    """Which manifest of its repository each git project deploys, when it
    is not the repository's top-level manifest.yml."""
    nested = [r for r in rows if "git_manifest" in r]
    if not nested:
        return
    print()
    print("Git manifests (a path other than manifest.yml):")
    for row in nested:
        print(f"  {row['project']}: {row['git_manifest']}")


def _print_staged(rows: list[dict[str, Any]]) -> None:
    """What to run for a project staged but never deployed to production."""
    staged = [r for r in rows if r["raw_status"] == "staged"]
    if not staged:
        return
    print()
    print("Staged, awaiting the first production deploy:")
    for row in staged:
        print(f"  {row['project']}: {row['next_step']}")


def _print_open_installs(rows: list[dict[str, Any]]) -> None:
    """An install left open (a deploy refused or stopped part-way) holds every
    production start of the project, and its nightly base judging, until an
    operator finishes it: never silent."""
    open_rows = [r for r in rows if r["open_install"]]
    if not open_rows:
        return
    print()
    print("Open installs (production starts of these wait for them):")
    for row in open_rows:
        print(f"  {row['project']}: {row['open_install']}")


def _supply_chain_cell(row: dict[str, Any]) -> str:
    if row["supply_chain_error"]:
        return "ERROR"
    return status_cell(row["supply_chain"]) if row["supply_chain"] else "-"


def _print_supply_chain_errors(rows: list[dict[str, Any]]) -> None:
    """Why a SUPPLY CHAIN cell says ERROR (the rest of the row stands)."""
    failed = [r for r in rows if r["supply_chain_error"]]
    if not failed:
        return
    print()
    print("Supply chain (tiers not shown):")
    for row in failed:
        print(f"  {row['project']}: ERROR: {row['supply_chain_error']}")


def _print_autofix(rows: list[dict[str, Any]]) -> None:
    """The projects running images autofix patched (the fix belongs in the
    repo), and those being patched now."""
    touched = [r for r in rows if r["patched"] or r["autofixing"]]
    if not touched:
        return
    print()
    print("Autofix:")
    for row in touched:
        name = row["project"]
        if row["autofixing"]:
            print(f"  {name}: {autofixing_line(row['autofixing'])}")
        if row["patched"]:
            print(f"  {name}: {patched_line(row['patched'])}")
            print(f"    {BRING_INTO_REPO}; details: boxmunge security {name}")


def cmd_status(args: list[str]) -> None:
    """CLI entry point for status command."""
    as_json = parse_args("status", args, flags={"--json"}).has("--json")
    paths = BoxPaths()
    sys.exit(run_status(paths, as_json=as_json))
