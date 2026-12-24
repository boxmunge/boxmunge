# SPDX-License-Identifier: Apache-2.0
"""Observe actions over CVE policy: security.summary (the fleet) and
security.project (one project's findings and dispositions)."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from boxmunge.access.presets import SCOPE_FILTERED, SCOPE_PROJECT
from boxmunge.api.actions._common import (
    AUTOFIXING_SCHEMA, NO_PARAMS, PATCH_RECORD_SCHEMA, PROJECT_PARAM, QUARANTINE_SCHEMA,
    SEVERITY, autofix_view, deployed_project, machine_enum, machine_value,
    quarantine_view, severity_value,
)
from boxmunge.api.actions.supply_chain_views import SERVICE_TIER, TIER_COUNTS
from boxmunge.api.context import ActionContext
from boxmunge.api.principal import Tier
from boxmunge.api.registry import Action
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.schema import (
    BOOLEAN, INTEGER, NULLABLE_BOOLEAN, NULLABLE_INTEGER, NULLABLE_STRING, STRING,
    arr, enum, nullable, obj,
)
from boxmunge.commands.security_cmd import (
    SecurityViewError, fleet_summary, load_project_security,
)
from boxmunge.commands.security_views import project_cve_status
from boxmunge.api.timefmt import NULLABLE_TIMESTAMP, utc_timestamp
from boxmunge.cve.breaker import BreakerError, read_held
from boxmunge.cve.exploited import ExploitedSource
from boxmunge.cve.policy import Disposition
from boxmunge.cve.scan_state import stored_enum, stored_severities
from boxmunge.cve.scanner import AttackVector, PkgClass, VulnStatus
from boxmunge.paths import BoxPaths
from boxmunge.security_overlay import services_with_off_profile
from boxmunge.state import StateError
from boxmunge.supply_chain.views import fleet_view, tier_counts

POSTURES = ("relaxed", "balanced", "strict", "paranoid")

SUMMARY = obj({
    "projects_count": INTEGER,
    "posture_distribution": obj({posture: INTEGER for posture in POSTURES}),
    "quarantined": arr(obj({
        "project": STRING, "cve_id": STRING, "severity": SEVERITY, "since": NULLABLE_TIMESTAMP,
    })),
    "at_risk_running": arr(STRING),
    "active_suppressions_count": INTEGER,
    "active_suppressions_projects": INTEGER,
    "active_suppressions_host": INTEGER,
    "host_suppressions": arr(obj({"cve_id": STRING, "until": STRING, "reason": STRING})),
    "last_fleet_scan": NULLABLE_STRING,
    "held_by_breaker": obj({
        "projects": arr(obj({"project": STRING, "cves": arr(STRING)})),
        "error": NULLABLE_STRING,
    }),
    # Where the CISA KEV catalog came from; stale_reason is null when fresh.
    "kev": obj({
        "source": NULLABLE_STRING, "released_at": NULLABLE_TIMESTAMP,
        "fetched_at": NULLABLE_TIMESTAMP, "entries": INTEGER, "stale_reason": NULLABLE_STRING,
    }),
    # Services of Caddy and every project, by protection tier (supply_chain.summary);
    # null when the host config cannot be used, which is then in unreadable.
    "tier_counts": nullable(TIER_COUNTS),
    # Projects left out of the counts because a file could not be read
    # ("caddy" when Caddy's supply-chain ledger cannot be read); a
    # null project is a box-wide file (host suppressions, the project
    # registry, the host config), which the error names.
    "unreadable": arr(obj({"project": NULLABLE_STRING, "error": STRING})),
})

# Keys older scan-state files may lack; they read back as null.
_OPTIONAL_FINDING_KEYS: dict[str, dict[str, Any]] = {
    "explanation": NULLABLE_STRING, "package": NULLABLE_STRING, "title": NULLABLE_STRING,
    "installed_version": NULLABLE_STRING, "fixed_version": NULLABLE_STRING,
    "primary_url": NULLABLE_STRING, "attack_vector": nullable(machine_enum(AttackVector)),
    "status": nullable(machine_enum(VulnStatus)), "pkg_class": nullable(machine_enum(PkgClass)),
    "pkg_type": NULLABLE_STRING,
    "fix_available": NULLABLE_BOOLEAN,
    "exploited_by": nullable(arr(enum(*(s.value for s in ExploitedSource)))),
    "fix_would_quarantine": NULLABLE_BOOLEAN, "hardening_would_quarantine": NULLABLE_BOOLEAN, "hardening_penalty": NULLABLE_INTEGER,
}

FINDING = obj({
    "image_ref": NULLABLE_STRING,
    "cve_id": STRING,
    "disposition": enum(*(d.value for d in Disposition)),
    "base_severity": SEVERITY,
    "effective_severity": SEVERITY,
    **_OPTIONAL_FINDING_KEYS,
})

PROJECT_SECURITY = obj({
    "project": STRING,
    "posture": STRING,
    "dangerously_disable_quarantine": BOOLEAN,
    "status": enum("normal", "quarantined", "at_risk_running"),
    "last_scan": NULLABLE_TIMESTAMP,
    "unscanned": arr(STRING),
    "findings": arr(FINDING),
    "quarantine": nullable(QUARANTINE_SCHEMA),
    "active_suppressions": arr(obj({
        "cve_id": STRING, "until": STRING, "reason": STRING, "reviewed_by": STRING,
        "added": STRING, "scope": enum("project", "host"),
    })),
    "off_services": arr(obj({"service": STRING, "reason": STRING})),
    "patches": arr(PATCH_RECORD_SCHEMA),
    "autofixing": nullable(AUTOFIXING_SCHEMA),
    # Each service's protection tier (as supply_chain.project); null, with
    # supply_chain_error naming the file, when its records cannot be read.
    "supply_chain": nullable(arr(SERVICE_TIER)),
    "supply_chain_error": NULLABLE_STRING,
})


def _security_summary(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    summary = fleet_summary(ctx.paths)
    summary.setdefault("unreadable", [])  # the CLI omits it when empty; the API always has it
    summary["held_by_breaker"] = _held(ctx.paths)
    tiers = fleet_view(ctx.paths, datetime.now(timezone.utc))
    summary["tier_counts"] = tiers["counts"]
    # A target whose supply-chain records (or the host config, a null
    # target) cannot be read is unreadable too; registry problems are
    # already listed. The CVE summary stands either way.
    for item in tiers["unreadable"]:
        entry = {"project": item["target"], "error": item["error"]}
        if entry not in summary["unreadable"]:
            summary["unreadable"].append(entry)
    for entry in summary["quarantined"]:
        entry["severity"] = severity_value(entry["severity"])
        entry["since"] = utc_timestamp(
            entry["since"], f"{ctx.paths.project_quarantine_state(entry['project'])} "
                            f"quarantined_at")
    summary["last_fleet_scan"] = utc_timestamp(summary["last_fleet_scan"], "the latest scan state")
    for key in ("released_at", "fetched_at"):
        summary["kev"][key] = utc_timestamp(summary["kev"][key],
                                            f"{ctx.paths.kev_catalog} {key}")
    return summary


def project_totals(paths: BoxPaths, names: list[str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The summary's totals over *names* alone, and those that could not be
    read. Like the summary, a project without a manifest counts nothing."""
    postures, scans, suppressed, tiers = dict.fromkeys(POSTURES, 0), [], [], []
    unreadable = []
    for name in names:
        if not paths.project_manifest(name).exists():
            continue
        try:
            view = load_project_security(name, paths)
        except SecurityViewError as e:
            unreadable.append({"project": name, "error": str(e)})
            continue
        if view.posture in postures:
            postures[view.posture] += 1
        scans += filter(None, [(view.scan_state or {}).get("scanned_at")])
        suppressed += filter(None, [len(view.active_suppressions)])
        tiers += filter(None, [view.supply_chain])
    return {"posture_distribution": postures, "active_suppressions_count": sum(suppressed),
            "active_suppressions_projects": len(suppressed),
            "last_fleet_scan": utc_timestamp(max(scans, default=None), "the latest scan state"),
            "tier_counts": tier_counts(tiers)}, unreadable


def _held(paths: BoxPaths) -> dict[str, Any]:
    """Breaker-held quarantines as a list, so a project named "error" cannot
    collide with the error field."""
    try:
        held = read_held(paths)
    except BreakerError as e:
        return {"projects": [], "error": str(e)}
    return {
        "projects": [{"project": name, "cves": sorted(cves)}
                     for name, cves in sorted(held.items())],
        "error": None,
    }


def _security_project(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    name = params["project"]
    deployed_project(ctx.paths, name)
    try:
        view = load_project_security(name, ctx.paths)
    except SecurityViewError as e:
        raise ActionError(ErrorCode.FAILED, str(e)) from e
    scan = view.scan_state or {}
    try:
        findings = [_finding_view(finding, decision.get("image_ref"))
                    for decision in scan.get("decisions", [])
                    for finding in decision.get("findings") or []]
    except StateError as e:
        raise StateError(f"{ctx.paths.project_scan_state(name)}: {e}") from e
    return {
        "project": name,
        "posture": view.posture,
        "dangerously_disable_quarantine": view.dangerously_disable_quarantine,
        "status": project_cve_status(
            quarantined=view.quarantined, quarantine_state=view.quarantine_state,
            scan_state=view.scan_state,
            dangerously_disable=view.dangerously_disable_quarantine).lower(),
        "last_scan": utc_timestamp(scan.get("scanned_at"),
                                   f"{ctx.paths.project_scan_state(name)} scanned_at"),
        "unscanned": list(scan.get("unscanned", [])),
        "findings": findings,
        "quarantine": quarantine_view(
            view.quarantine_state, ctx.paths.project_quarantine_state(name),
        ) if view.quarantined else None,
        "active_suppressions": [
            {"cve_id": s.cve_id, "until": s.until.isoformat(), "reason": s.reason,
             "reviewed_by": s.reviewed_by, "added": s.added.isoformat(), "scope": s.scope}
            for s in view.active_suppressions
        ],
        "off_services": [{"service": service, "reason": reason}
                         for service, reason in services_with_off_profile(view.manifest)],
        **autofix_view(ctx.paths, name, view.patches, view.autofixing),
        "supply_chain": None if view.supply_chain is None else view.supply_chain["services"],
        "supply_chain_error": view.supply_chain_error,
    }


def _finding_view(finding: dict[str, Any], image_ref: str | None) -> dict[str, Any]:
    base, effective = stored_severities(finding)
    return {
        "image_ref": image_ref,
        "cve_id": finding["cve_id"],
        "disposition": finding["disposition"],
        "base_severity": machine_value(base),
        "effective_severity": machine_value(effective),
        **{key: finding.get(key) for key in _OPTIONAL_FINDING_KEYS},
        **{key: _machine(finding, key, cls) for key, cls in _ENUM_FINDING_KEYS.items()},
    }


# Optional finding keys holding a stored enum, read as the platform reads them.
_ENUM_FINDING_KEYS = {
    "attack_vector": AttackVector,
    "status": VulnStatus,
    "pkg_class": PkgClass,
}


def _machine(finding: dict[str, Any], key: str, cls: Any) -> str | None:
    """A null key stays null (no CVSS vector); otherwise its machine value."""
    if finding.get(key) is None:
        return None
    return machine_value(stored_enum(cls, finding[key], key))


ACTIONS = (
    Action(
        name="security.summary", tier=Tier.OBSERVE, scope=SCOPE_FILTERED,
        summary="Fleet CVE view: postures, quarantines, at-risk projects, suppressions, KEV catalog.",
        params=NO_PARAMS, result=SUMMARY, handler=_security_summary,
        cli="security", mcp=True,
    ),
    Action(
        name="security.project", tier=Tier.OBSERVE, scope=SCOPE_PROJECT,
        summary="One project's CVE findings, dispositions, quarantine, suppressions and "
                "autofix patches.",
        params=obj({"project": PROJECT_PARAM}), result=PROJECT_SECURITY,
        handler=_security_project, cli="security", mcp=True,
    ),
)
