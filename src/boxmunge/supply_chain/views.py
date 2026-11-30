# SPDX-License-Identifier: Apache-2.0
"""The supply-chain views: each target's services with their protection
tier (supply_chain.tiers), approved digest and soak state.

A target is a deployed project, or `caddy`. A project's declared services
are its manifest's and its compose files' (a compose-only service is
supported and runs like any other); Caddy's is `caddy`. Each declared
service is shown, and one the ledger has no record of is "not yet
identified", never left out. A service the compose files build (`build:`,
its own or one it extends) is `built` from the start: a box upgraded in
place has no ledger record of a build until its next deploy, and a build
is never a registry image to identify. A service only the ledger or autofix records
name is shown with `declared: false` ("no longer declared") and left out
of the counts.

The JSON objects here are the action results (api.actions.
supply_chain_views) and the `--json` output alike, so the two cannot
differ. Times are ISO 8601 UTC with a Z. Text rendering is in
supply_chain.views_text.

A supply-chain fault (an unreadable ledger, decisions file or host config)
never hides anything else: the fleet view lists the target under
`unreadable`, and the callers that show other state (status, security)
report it beside that state.

Digest drift is read live (supply_chain.drift, every container of the
target, a stopped one too): a drifted service is untrusted. Docker that
cannot be asked is a supply-chain fault like an unreadable ledger
(StateError naming the target), never "no drift".
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from boxmunge import docker_containers
from boxmunge.compose_references import ComposeSources, compose_sources
from boxmunge.config import ConfigError, load_config
from boxmunge.cve.autofix_record import PatchRecord, read_records
from boxmunge.docker_run import DockerError
from boxmunge.fleet import PROJECT_INPUT_ERRORS
from boxmunge.image_pins import ImagePin, read_pins
from boxmunge.manifest import ManifestError, load_manifest
from boxmunge.project_registry import read_registry
from boxmunge.state import StateError
from boxmunge.supply_chain.drift import find_digest_drift, fleet_lookup
from boxmunge.supply_chain.ledger import Entry, Ledger, Untracked, read_ledger
from boxmunge.supply_chain.settings import (
    cooldown_hours, cooldown_problem, ignored_cooldown_warning, update_stance,
)
from boxmunge.supply_chain.stance import NOT_HELD, Held, held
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
    declared: bool
    # The bases its last release could not pin: each shown untrusted.
    untracked: tuple[Untracked, ...] = ()


def load_supply_chain_config(paths: BoxPaths) -> dict[str, Any]:
    """The host config, refusing a wrong cooldown or container-update
    setting (ConfigError naming boxmunge.yml)."""
    return load_config(paths, reads=_CONFIG_READS)


def cooldown_warning(paths: BoxPaths, project: str, config: dict[str, Any]) -> str | None:
    """`<project>: <why>` when the project's installed manifest sets a
    cooldown below the host's, which is ignored; else None. A view prints
    it once per project. Raises ManifestError as project_rows does."""
    why = ignored_cooldown_warning(load_manifest(paths.project_manifest(project)), config,
                                   paths.config_file)
    return None if why is None else f"{project}: {why}"


def _host_updates(config: dict[str, Any]) -> bool:
    return config["container_updates"].get("enabled", True) is not False


@dataclass(frozen=True)
class _Settings:
    hours: int
    held: Held
    updates_enabled: bool
    drifted: frozenset[str]


class FleetDrift:
    """Digest drift over the whole box from one read of every container
    (docker_containers.fleet_containers), made when a target first needs
    it: a view costs the same few docker calls however many targets it
    shows. A failed read is kept, so it is not retried per target."""

    def __init__(self) -> None:
        self._fleet: docker_containers.FleetContainers | None = None
        self._lookup: Callable[[str], str | None] | None = None
        self._error: str | None = None

    def services(self, ledger: Ledger, pins: Iterable[ImagePin]) -> frozenset[str]:
        """The target's services with digest drift. Raises StateError naming
        the target when Docker cannot be asked, or a container of it has an
        image the local image store no longer has."""
        if not any(e.approved is not None for e in ledger.services.values()):
            return frozenset()
        try:
            fleet, lookup = self._read()
            found = find_digest_drift(ledger, fleet.of(ledger.target), pins=pins, local=lookup)
        except DockerError as e:
            raise StateError(f"cannot check {ledger.target} for digest drift: {e}") from e
        return frozenset(d.service for d in found)

    def _read(self) -> tuple[docker_containers.FleetContainers, Callable[[str], str | None]]:
        if self._error is not None:
            raise DockerError(self._error)
        if self._fleet is None or self._lookup is None:
            try:
                fleet = docker_containers.fleet_containers()
                self._lookup = fleet_lookup(c for cs in fleet.by_project.values() for c in cs)
            except DockerError as e:
                self._error = str(e)
                raise
            self._fleet = fleet
        return self._fleet, self._lookup


def _rows(paths: BoxPaths, ledger: Ledger, declared: Iterable[str], builds: Iterable[str],
          patched: Mapping[str, PatchRecord], settings: _Settings,
          now: datetime) -> tuple[Row, ...]:
    """`builds`: the services the deployed compose files build. Only one
    the ledger has no record of is taken as built from them: the compose
    files are deploy-writable, and an edit on disk must not hide a recorded
    registry service's tier before a deploy re-records it."""
    declared, builds = set(declared), set(builds)
    rows = []
    for service in sorted(declared | set(ledger.services) | set(ledger.bases)
                          | set(ledger.untracked) | set(patched)):
        entry = ledger.services.get(service)
        if service in patched:
            bases: Mapping[str, Entry | None] = (
                {entry.ref: entry} if entry is not None else {patched[service].base_ref: None})
        else:
            bases = ledger.bases.get(service, {})
        recorded = service in ledger.bases or service in ledger.untracked
        try:
            tier = derive(service, entry, build=recorded or (service in builds and entry is None),
                          bases_recorded=recorded,
                          patched=service in patched, hours=settings.hours,
                          held=settings.held.why(service),
                          updates_enabled=settings.updates_enabled,
                          drift=service in settings.drifted, now=now,
                          bases=bases)
        except ValueError as e:
            raise StateError(f"{paths.supply_chain_ledger(ledger.target)}: {service}: "
                             f"{e}") from e
        rows.append(Row(ledger.target, entry, tier, service in declared,
                        ledger.untracked.get(service, ())))
    return tuple(rows)


def _hours(paths: BoxPaths, project: str, manifest: dict[str, Any],
           config: dict[str, Any]) -> int:
    """The cooldown in force, any fault named by the file it comes from."""
    if problem := cooldown_problem(config["security"]["cooldown_hours"]):
        raise ConfigError(f"{paths.config_file}: {problem}")
    own = (manifest.get("security") or {}).get("cooldown_hours")
    if own is not None and (problem := cooldown_problem(own)):
        raise ManifestError(f"{paths.project_manifest(project)}: {problem}")
    return cooldown_hours(manifest, config)


def _compose_services(paths: BoxPaths, project: str) -> dict[str, bool]:
    """The services the project's compose files declare (the top file and
    its includes, as written), each with whether it is built: it, or a
    service it extends, has `build:`. Raises StateError naming the file
    when they cannot be read."""
    compose = paths.project_compose(project)
    try:
        sources = compose_sources(compose, (paths.project_dir(project),))
    except ValueError as e:
        raise StateError(f"cannot list the compose services: {e}") from e
    names: dict[str, bool] = {}
    for path in sources.project_files:
        for name in sources.services(path):
            if not isinstance(name, str):
                raise StateError(f"{path}: service name {name!r} is not text; quote it")
            names[name] = names.get(name, False) or _builds(sources, path, name)
    return names


def _builds(sources: ComposeSources, path: Path, name: str) -> bool:
    """Whether the service, or a service its `extends` chain names, has
    `build:`. Raises StateError for a chain that loops or names a service
    its file does not have (Compose refuses either)."""
    seen: set[tuple[Path, str]] = set()
    at = (path, name)
    while True:
        if at in seen:
            raise StateError(f"{at[0]}: {at[1]}: its extends chain loops")
        seen.add(at)
        svc = sources.services(at[0]).get(at[1])
        if not isinstance(svc, dict):
            raise StateError(f"{at[0]}: {at[1]}: extended, but the file has no such service")
        if svc.get("build") is not None:
            return True
        if at not in sources.extends:
            return False
        at = sources.extends[at]


def project_rows(paths: BoxPaths, project: str, now: datetime, config: dict[str, Any],
                 records: Sequence[PatchRecord], drift: FleetDrift) -> tuple[Row, ...]:
    """A deployed project's rows, given the host `config`
    (load_supply_chain_config), the project's autofix `records` and the
    view's one FleetDrift.
    Raises ManifestError or StateError (naming the file) when one of its
    records is unusable."""
    manifest = load_manifest(paths.project_manifest(project))
    own_updates = (manifest.get("container_updates") or {}).get("enabled") is not False
    ledger = read_ledger(paths, project)
    settings = _Settings(_hours(paths, project, manifest, config),
                         held(paths, project, update_stance(manifest)),
                         _host_updates(config) and own_updates,
                         drift.services(ledger, read_pins(paths, project)))
    compose = _compose_services(paths, project)
    declared = set(manifest.get("services") or {}) | set(compose)
    return _rows(paths, ledger, declared, {n for n, built in compose.items() if built},
                 {r.service: r for r in records}, settings, now)


def caddy_rows(paths: BoxPaths, now: datetime, config: dict[str, Any],
               drift: FleetDrift) -> tuple[Row, ...]:
    """Caddy's rows: the platform's own stack, updated with the host's settings."""
    hours = config["security"]["cooldown_hours"]
    if cooldown_problem(hours) is not None:
        raise ConfigError(f"{paths.config_file}: {cooldown_problem(hours)}")
    ledger = read_ledger(paths, CADDY)
    return _rows(paths, ledger, [CADDY], (), {},
                 _Settings(hours, NOT_HELD, _host_updates(config),
                           drift.services(ledger, ())), now)


def service_json(row: Row) -> dict[str, Any]:
    t, e = row.tier, row.entry
    approved = e.approved if e is not None else None
    return {
        "service": t.service,
        "declared": row.declared,
        "ref": e.ref if e is not None else None,
        "tier": t.tier.value,
        "why": t.why,
        "soak": t.soak,
        "clears_at": to_z(t.clears_at) if t.clears_at is not None else None,
        "floating_tag": t.floating_tag,
        "approved_digest": approved.digest if approved is not None else None,
        "approved_how": approved.how if approved is not None else None,
        "last_failed": e.last_failed if e is not None else None,
        "base_tiers": _base_tiers(row),
    }


def _base_tiers(row: Row) -> list[dict[str, Any]]:
    """Each base's tier; a base the release could not pin is untrusted,
    "base not tracked", in place of any entry its ref still has."""
    untracked = {u.from_ref for u in row.untracked}
    return ([{"ref": ref, "tier": tier.value, "why": None}
             for ref, tier in row.tier.base_tiers.items() if ref not in untracked]
            + [{"ref": u.from_ref, "tier": Tier.UNTRUSTED.value,
                "why": f"base not tracked: {u.why}"} for u in row.untracked])


def target_json(target: str, rows: Iterable[Row]) -> dict[str, Any]:
    return {"target": target, "services": [service_json(r) for r in rows]}


def tier_counts(targets: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Services per tier, and the bases of built services per tier under
    `bases`. A service no longer declared is not counted."""
    counts: dict[str, Any] = dict.fromkeys(TIERS, 0)
    bases = dict.fromkeys(TIERS, 0)
    for target in targets:
        for service in target["services"]:
            if not service["declared"]:
                continue
            counts[service["tier"]] += 1
            for base in service["base_tiers"]:
                bases[base["tier"]] += 1
    counts["bases"] = bases
    return counts


def project_view(paths: BoxPaths, project: str, now: datetime) -> dict[str, Any]:
    """One project's target object. Raises ConfigError, ManifestError or
    StateError naming the file that cannot be used."""
    return target_json(project, project_rows(paths, project, now,
                                             load_supply_chain_config(paths),
                                             read_records(paths, project), FleetDrift()))


def fleet_view(paths: BoxPaths, now: datetime) -> dict[str, Any]:
    """Caddy and every deployed project. A target whose records cannot be
    read is listed under `unreadable` with the reason, never left out. A
    host config that cannot be used leaves no target to show: `counts` is
    null and the config's fault is the one `unreadable` entry (target
    null)."""
    try:
        config = load_supply_chain_config(paths)
    except ConfigError as e:
        return {"targets": [], "counts": None, "unreadable": [{"target": None, "error": str(e)}]}
    registry = read_registry(paths)
    targets: list[dict[str, Any]] = []
    unreadable: list[dict[str, Any]] = [{"target": None, "error": p} for p in registry.problems]
    drift = FleetDrift()
    try:
        targets.append(target_json(CADDY, caddy_rows(paths, now, config, drift)))
    except PROJECT_INPUT_ERRORS as e:
        unreadable.append({"target": CADDY, "error": str(e)})
    for name in sorted(registry.names):
        try:
            if not paths.project_manifest(name).exists():
                continue
            targets.append(target_json(name, project_rows(
                paths, name, now, config, read_records(paths, name), drift)))
        except PROJECT_INPUT_ERRORS as e:
            unreadable.append({"target": name, "error": str(e)})
    return {"targets": targets, "counts": tier_counts(targets), "unreadable": unreadable}
