# SPDX-License-Identifier: Apache-2.0
"""The supply-chain views: each target's services with their protection
tier (supply_chain.tiers), approved digest and soak state.

A target is a deployed project, or `caddy`. A project's services are its
manifest's, plus any its ledger or autofix records name; Caddy's is
`caddy`. A service the ledger has no record of is shown, as "not yet
identified", never left out.

The JSON objects here are the action results (api.actions.
supply_chain_views) and the `--json` output alike, so the two cannot
differ. Times are ISO 8601 UTC with a Z.

Digest drift is not recorded yet: every service is derived with
`drift=False` until the drift record exists (S3 Task 12 wires it here).
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any

from boxmunge.config import load_config
from boxmunge.cve.autofix_record import read_records
from boxmunge.fleet import PROJECT_INPUT_ERRORS
from boxmunge.manifest import load_manifest
from boxmunge.project_registry import read_registry
from boxmunge.state import StateError
from boxmunge.supply_chain.decisions import pinned_services
from boxmunge.supply_chain.ledger import Entry, Ledger, read_ledger
from boxmunge.supply_chain.settings import cooldown_hours
from boxmunge.supply_chain.tiers import ServiceTier, Tier, derive
from boxmunge.supply_chain.timestamps import to_z

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

CADDY = "caddy"
TIERS: tuple[str, ...] = tuple(t.value for t in Tier)
_CONFIG_READS = ("security.cooldown_hours", "container_updates")


@dataclass(frozen=True)
class Row:
    """One service of one target."""

    target: str
    entry: Entry | None
    tier: ServiceTier


def _config(paths: BoxPaths) -> dict[str, Any]:
    return load_config(paths, reads=_CONFIG_READS)


def _host_updates(config: dict[str, Any]) -> bool:
    return config["container_updates"].get("enabled", True) is not False


def _rows(paths: BoxPaths, ledger: Ledger, services: Iterable[str], *, patched: set[str],
          held: frozenset[str], hours: int, updates_enabled: bool,
          now: datetime) -> tuple[Row, ...]:
    rows = []
    for service in sorted(set(services) | set(ledger.services) | set(ledger.bases) | patched):
        entry = ledger.services.get(service)
        try:
            tier = derive(service, entry, build=service in ledger.bases,
                          patched=service in patched, hours=hours, held=service in held,
                          updates_enabled=updates_enabled, drift=False, now=now,
                          bases=ledger.bases.get(service, {}))
        except ValueError as e:
            raise StateError(f"{paths.supply_chain_ledger(ledger.target)}: {service}: "
                             f"{e}") from e
        rows.append(Row(ledger.target, entry, tier))
    return tuple(rows)


def project_rows(paths: BoxPaths, project: str, now: datetime,
                 config: dict[str, Any] | None = None) -> tuple[Row, ...]:
    """A deployed project's rows. Raises ConfigError, ManifestError or
    StateError (naming the file) when one of its records is unusable."""
    config = _config(paths) if config is None else config
    manifest = load_manifest(paths.project_manifest(project))
    own_updates = (manifest.get("container_updates") or {}).get("enabled") is not False
    return _rows(paths, read_ledger(paths, project), manifest.get("services") or {},
                 patched={r.service for r in read_records(paths, project)},
                 held=pinned_services(paths, project),
                 hours=cooldown_hours(manifest, config),
                 updates_enabled=_host_updates(config) and own_updates, now=now)


def caddy_rows(paths: BoxPaths, now: datetime,
               config: dict[str, Any] | None = None) -> tuple[Row, ...]:
    """Caddy's rows: the platform's own stack, updated with the host's settings."""
    config = _config(paths) if config is None else config
    return _rows(paths, read_ledger(paths, CADDY), [CADDY], patched=set(),
                 held=frozenset(), hours=config["security"]["cooldown_hours"],
                 updates_enabled=_host_updates(config), now=now)


def service_json(row: Row) -> dict[str, Any]:
    t, e = row.tier, row.entry
    approved = e.approved if e is not None else None
    return {
        "service": t.service,
        "ref": e.ref if e is not None else None,
        "tier": t.tier.value,
        "why": t.why,
        "soak": t.soak,
        "clears_at": to_z(t.clears_at) if t.clears_at is not None else None,
        "floating_tag": t.floating_tag,
        "approved_digest": approved.digest if approved is not None else None,
        "approved_how": approved.how if approved is not None else None,
        "base_tiers": [{"ref": ref, "tier": tier.value} for ref, tier in t.base_tiers.items()],
    }


def target_json(target: str, rows: Iterable[Row]) -> dict[str, Any]:
    return {"target": target, "services": [service_json(r) for r in rows]}


def tier_counts(targets: Iterable[dict[str, Any]]) -> dict[str, int]:
    counts = dict.fromkeys(TIERS, 0)
    for target in targets:
        for service in target["services"]:
            counts[service["tier"]] += 1
    return counts


def project_view(paths: BoxPaths, project: str, now: datetime) -> dict[str, Any]:
    return target_json(project, project_rows(paths, project, now))


def fleet_view(paths: BoxPaths, now: datetime) -> dict[str, Any]:
    """Caddy and every deployed project. A project whose records cannot be
    read is listed under `unreadable` with the reason, never left out."""
    config = _config(paths)
    registry = read_registry(paths)
    targets = [target_json(CADDY, caddy_rows(paths, now, config))]
    unreadable = [{"target": None, "error": p} for p in registry.problems]
    for name in sorted(registry.names):
        try:
            if not paths.project_manifest(name).exists():
                continue
            targets.append(target_json(name, project_rows(paths, name, now, config)))
        except PROJECT_INPUT_ERRORS as e:
            unreadable.append({"target": name, "error": str(e)})
    return {"targets": targets, "counts": tier_counts(targets), "unreadable": unreadable}


# ---------- text ----------


def short_digest(service: dict[str, Any]) -> str:
    return service["approved_digest"][:19] if service["approved_digest"] else "-"


def soak_text(service: dict[str, Any], now: datetime) -> str:
    if service["soak"] == "pending":
        return "pending approval"
    if service["soak"] == "soaking":
        clears = datetime.fromisoformat(service["clears_at"].replace("Z", "+00:00"))
        when = clears.strftime("%Y-%m-%d %H:%M UTC")
        return f"soaked {when}" if clears <= now else f"soaking until {when}"
    return "-"


def why_text(service: dict[str, Any]) -> str:
    why = service["why"]
    if service["base_tiers"]:
        why += "; bases: " + ", ".join(f"{b['ref']} {b['tier']}" for b in service["base_tiers"])
    if service["floating_tag"]:
        why += " (floating tag)"
    return why


def format_text(targets: Iterable[dict[str, Any]], now: datetime) -> str:
    """One row per target per service: tier, approved digest, soak, why."""
    lines = [f"{'TARGET':<16} {'SERVICE':<16} {'TIER':<10} {'APPROVED':<19} "
             f"{'SOAK':<32} WHY"]
    for target in targets:
        for s in target["services"]:
            lines.append(f"{target['target']:<16} {s['service']:<16} {s['tier']:<10} "
                         f"{short_digest(s):<19} {soak_text(s, now):<32} {why_text(s)}")
    return "\n".join(lines)


def tier_line(counts: dict[str, int]) -> str:
    """`2 cooldown, 1 built`: the tiers present, in the stable order."""
    return ", ".join(f"{n} {tier}" for tier, n in counts.items() if n) or "no services"


def target_lines(target: dict[str, Any], now: datetime) -> list[str]:
    """A target's services as an indented block (`security <project>`)."""
    lines = []
    for s in target["services"]:
        soak = soak_text(s, now)
        lines.append(f"  {s['service'] + ':':<18} {s['tier']:<10} {short_digest(s):<19}"
                     f"{'' if soak == '-' else '  ' + soak}".rstrip())
        lines.append(f"    {why_text(s)}")
    return lines
