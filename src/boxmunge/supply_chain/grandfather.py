# SPDX-License-Identifier: Apache-2.0
"""Grandfather at install: the digests a box already runs become its approvals.

A box upgraded to 0.12 runs images no ledger records. install.sh runs
`_supply-chain-grandfather` (as root, with this release's code) after the
package install and before the Caddy seed and any restart: for each running
container of a registry service (Caddy's stack, and every deployed or
damaged project's production) it records what the container runs. Nothing
is pulled or restarted, and no network is used but for Caddy below: the box keeps
running what it ran, and the Caddy seed then finds Caddy's digest approved
and keeps it.

- A repo digest the running image carries for its repository is recorded
  as approved, `how=grandfather`, on Docker's classic image store only
  (supply_chain.identity): on the containerd store a locally built or
  loaded image records a local index digest too, which only a registry
  probe could tell apart. There, and for an image with no repo digest (or
  several and nothing to choose between them), the entry is `approved:
  null` with the running image ID, "not yet identified", until that
  night's container-update identifies it.
- Caddy is the one exception to "no network": on the containerd store its
  repo digest is confirmed by one registry probe of
  `docker.io/library/caddy@<digest>` (identity.registry_identified), so an
  upgraded box keeps the Caddy it runs when Docker Hub serves that digest.
  A probe that fails or answers another digest leaves Caddy not yet
  identified, and the reason in `unconfirmed`: the seed then approves the
  release floor, and the install notes it.
- A container created from a reference that writes a digest runs that
  digest by the compose file's choice: it is recorded `how=compose`, as a
  deploy records it. Caddy's compose.yml names a tag, so a Caddy created
  from a digest runs the override (the release floor, on a fresh install):
  the seed approves it, and grandfathering leaves Caddy alone.
- Not recorded, each reported with its reason (a redeploy identifies it):
  replicas of a service running different images (the ledger holds one
  image per service), a container reference that does not parse, and a
  build running under the name Compose gives it by default
  (`<project>-<service>`, from before the platform named its builds),
  which no registry serves.
- Build services and autofix-patched images run platform names
  (`boxmunge.invalid/...`), and a source-built plugin runs a bare local
  image ID: no registry serves either, so they are not registry
  containers. Build bases are the release path's to record.

An entry grandfathering wrote (`how=grandfather`) is refreshed when the
service runs another image since (a rollback to a release whose nightly
moved it, then the upgrade again): it was never an operator's or a
deploy's decision. Other approvals are kept; matching registry digests
refresh only the store's image ID, which can change across a migration.
An entry that disagrees with what runs is reported as a warning. A target
with nothing to add or refresh is not written, and one with no running
registry container takes no ledger lock. A project's ledger is changed
under its project lock and then the ledger lock, the order every ledger writer keeps; Caddy has no
project lock. A held project lock is waited for, up to the upgrade apply's
budget in all (upgrade_exclusions.BUSY_WAIT_SECONDS); a project still busy
after it is no failure: it is listed in `Grandfathered.busy`, runs on
unchanged, and is recorded by tonight's container-update, a redeploy or the
next run. A target that cannot be read or locked otherwise fails alone: the
others are still recorded, and GrandfatherFailed names each failure after all
have run.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import TYPE_CHECKING

from boxmunge import docker_containers
from boxmunge.compose_images import is_local_image_id, is_platform_image
from boxmunge.docker_run import DockerError
from boxmunge.fileutil import LockError, LockWaitTimeout
from boxmunge.paths import InvalidProjectName
from boxmunge.project_inventory import project_dir_names
from boxmunge.state import StateError
from boxmunge.supply_chain.identity import Probe, Unconfirmed, registry_identified
from boxmunge.supply_chain.image_ids import log_refresh
from boxmunge.supply_chain.ledger import (
    Entry, How, Ledger, approve, observe, read_ledger, update_ledger,
)
from boxmunge.supply_chain.refs import parse_image_ref
from boxmunge.supply_chain.registry_probe import probe_digest
from boxmunge.supply_chain.timestamps import utc_aware
from boxmunge.upgrade_exclusions import _WaitBudget

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

CADDY = "caddy"
REPLICAS = "its replicas run different images"
UNPARSABLE = "its container names an image reference that does not parse"
BUILD_NAME = "it runs a build under Compose's default name, which no registry serves"


@dataclass
class TargetResult:
    """What grandfathering did for one target. `unidentified`: running
    services the ledger records as not yet identified; `skipped`: service
    -> why it was not recorded; `warnings`: entries that disagree with what
    runs, left as they are; `unconfirmed`: service -> why the registry did
    not confirm its repo digest (Caddy, on the containerd store)."""
    changed: bool = False
    unidentified: list[str] = field(default_factory=list)
    skipped: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    unconfirmed: dict[str, str] = field(default_factory=dict)


@dataclass
class Grandfathered:
    targets: dict[str, TargetResult] = field(default_factory=dict)
    # project -> its lock holder's description, for projects whose lock stayed
    # held through the wait: not recorded, not a failure.
    busy: dict[str, str] = field(default_factory=dict)

    @property
    def changed(self) -> list[str]:
        """The targets whose ledger was written."""
        return sorted(t for t, r in self.targets.items() if r.changed)

    @property
    def unconfirmed(self) -> dict[str, dict[str, str]]:
        return {t: r.unconfirmed for t, r in sorted(self.targets.items()) if r.unconfirmed}

    @property
    def unidentified(self) -> dict[str, list[str]]:
        return {t: r.unidentified for t, r in sorted(self.targets.items()) if r.unidentified}


class GrandfatherFailed(Exception):
    """Some targets could not be grandfathered. `failures`: target -> why;
    `result`: what the others did."""

    def __init__(self, failures: dict[str, str], result: Grandfathered) -> None:
        self.failures = failures
        self.result = result
        super().__init__("; ".join(f"{t}: {why}" for t, why in sorted(failures.items())))


@dataclass(frozen=True)
class _Running:
    """A service's running containers: the reference they were created
    from (`ref`), and the image they run."""
    ref: str
    image_id: str
    repo_digests: tuple[str, ...]


def grandfather(paths: BoxPaths, now: datetime) -> Grandfathered:
    """Record what each target runs, for every service its ledger lacks or
    grandfathered differently. Raises GrandfatherFailed, after every target
    has run, naming each that failed."""
    utc_aware(now, "now")
    result = Grandfathered()
    failures: dict[str, str] = {}
    budget = _WaitBudget()
    for target in [CADDY, *project_dir_names(paths)]:
        try:
            result.targets[target] = _target(paths, target, now, budget)
        except LockWaitTimeout as e:
            result.busy[target] = str(e)
        except (DockerError, StateError, LockError, InvalidProjectName, OSError) as e:
            failures[target] = str(e)
    if failures:
        raise GrandfatherFailed(failures, result)
    return result


def _target(paths: BoxPaths, target: str, now: datetime, budget: _WaitBudget) -> TargetResult:
    if target == CADDY:
        return _record(paths, target, now)
    with budget.lock(target, paths):
        return _record(paths, target, now)


class _Unchanged(Exception):
    """Nothing to add or refresh: the ledger is left as it is, unwritten."""


_Identified = tuple[str | None, How, str | None]


def _record(paths: BoxPaths, target: str, now: datetime) -> TargetResult:
    """Identify outside the ledger lock (Caddy's probe is network), then
    write under it only what still holds: an entry that changed since it
    was read is left as it is (compare-and-set)."""
    running, skipped = _running(target)
    result = TargetResult(skipped=skipped)
    if not running:
        return result
    before = read_ledger(paths, target).services
    identified = {s: _identify(r, probe_digest if target == CADDY
                               and _writes(before.get(s), r) else None, before.get(s))
                  for s, r in running.items()}

    def change(ledger: Ledger) -> Ledger:
        services = dict(ledger.services)
        result.warnings.clear()
        result.unconfirmed.clear()
        for service, r in sorted(running.items()):
            entry = ledger.services.get(service)
            if entry != before.get(service):
                result.warnings.append(f"{target}/{service}: its ledger entry changed while "
                                       f"grandfathering ran; left as it is")
                continue
            new = _updated(paths, target, service, entry, r, now, identified[service], result)
            if new is not None:
                services[service] = new
        result.unidentified = sorted(s for s in running if services[s].approved is None)
        if services == dict(ledger.services):
            raise _Unchanged
        return replace(ledger, services=services)

    try:
        update_ledger(paths, target, change)
        result.changed = True
    except _Unchanged:
        pass
    return result


def _writes(entry: Entry | None, r: _Running) -> bool:
    """Whether grandfathering writes this entry for what runs: none yet, or
    one it wrote itself for another image. One still on the image it was
    grandfathered on is left as it is, so a later install whose probe
    fails does not take its approval away."""
    if entry is None:
        return True
    ours = entry.approved is not None and entry.approved.how == "grandfather"
    return ours and (entry.image_id != r.image_id or entry.ref != r.ref)


def _updated(paths: BoxPaths, target: str, service: str, entry: Entry | None,
             r: _Running, now: datetime,
             identified: _Identified, result: TargetResult) -> Entry | None:
    """The entry to write for a running service, or None to leave it."""
    digest, how, unconfirmed = identified
    a = entry.approved if entry is not None else None
    if a is not None and digest == a.digest:
        log_refresh(paths, target, service, digest, entry.image_id, r.image_id)
        return replace(entry, image_id=r.image_id) if entry.image_id != r.image_id else None
    if _writes(entry, r):
        if unconfirmed is not None:
            result.unconfirmed[service] = unconfirmed
        return _fresh(entry, r, digest, how, now)
    if a is not None and a.how != "grandfather":
        ids_differ = entry.image_id is not None and entry.image_id != r.image_id
        if digest is not None:
            running, recorded = digest, a.digest
            if ids_differ:
                running += f" (image ID {r.image_id})"
                recorded += f" (image ID {entry.image_id})"
            mismatch = f"runs {running}, but its ledger approves {recorded}"
        elif ids_differ:
            mismatch = (f"runs image ID {r.image_id}, but its ledger records image ID "
                        f"{entry.image_id} (approved digest {a.digest})")
        else:
            return None
        result.warnings.append(f"{target}/{service} {mismatch} (how={a.how}); left as it is: "
                               f"{_next_start(paths, target)}")
    return None


def _next_start(paths: BoxPaths, target: str) -> str:
    """What a disagreeing entry comes to. A project's overlay pins the
    approved digest; a plugin's compose.yml pins its release, which heal and
    a reboot keep, and the nightly brings the plugin's approval to it."""
    from boxmunge.plugin_store import installed
    try:
        plugin = target in installed(paths)
    except (OSError, ValueError, StateError) as e:
        return f"root's plugins.yml cannot be read ({e}), so what the next start runs is unknown"
    if plugin:
        return ("the plugin keeps running its pinned release, and tonight's container-update "
                "brings its approval to that release")
    return "the next start runs the approved digest"


def _identify(r: _Running, probe: Probe | None,
              entry: Entry | None = None) -> tuple[str | None, How, str | None]:
    """(the registry digest the service runs, or None; how it is known; why
    the registry did not confirm it, when `probe` was asked and did not)."""
    name = parse_image_ref(r.ref)
    if name.digest is not None:
        return name.digest, "compose", None
    approved = (entry.approved.digest if entry is not None and entry.approved is not None
                and entry.repository == name.repository else None)
    try:
        return (registry_identified(name.repository, r.repo_digests, approved=approved,
                                    known=approved, probe=probe),
                "grandfather", None)
    except ValueError:  # several digests and nothing to choose: not guessed
        return None, "grandfather", None
    except Unconfirmed as e:
        return None, "grandfather", str(e)


def _fresh(entry: Entry | None, r: _Running, digest: str | None, how: How,
           now: datetime) -> Entry:
    name = parse_image_ref(r.ref)
    if entry is None or entry.ref != r.ref or entry.repository != name.repository:
        entry = Entry(ref=r.ref, repository=name.repository, approved=None, image_id=None,
                      seen=(), last_failed=None, verified=None)
    if digest is None:
        return replace(entry, approved=None, image_id=r.image_id)
    return approve(observe(entry, digest, now), digest, how, now, r.image_id)


def _running(target: str) -> tuple[dict[str, _Running], dict[str, str]]:
    """({service: what its running containers run}, {service: why it is not
    recorded}) for the target's registry services. A Docker-paused
    container still runs its image, so it counts."""
    by_service: dict[str, list[docker_containers.ProjectContainer]] = {}
    for c in docker_containers.project_containers(target):
        if c.running and not c.oneoff:
            if c.created_from is None:
                raise DockerError(f"container {c.name}: Docker did not say which image "
                                  f"reference it was created from")
            by_service.setdefault(c.service, []).append(c)
    running: dict[str, _Running] = {}
    skipped: dict[str, str] = {}
    for service, containers in sorted(by_service.items()):
        created = {c.created_from for c in containers}
        if any(is_platform_image(ref) or is_local_image_id(ref) for ref in created):
            continue
        if len(created) != 1 or len({c.image_id for c in containers}) != 1:
            skipped[service] = REPLICAS
            continue
        (ref,) = created
        why = _not_registry(target, service, ref)
        if why is not None:
            skipped[service] = why
            continue
        if target == CADDY and parse_image_ref(ref).digest is not None:
            continue
        running[service] = _Running(ref, containers[0].image_id, containers[0].repo_digests)
    return running, skipped


def _not_registry(target: str, service: str, ref: str) -> str | None:
    """Why `ref` cannot name a registry image, or None."""
    try:
        parse_image_ref(ref)
    except ValueError:
        return UNPARSABLE
    bare = ref.split("@", 1)[0].split(":", 1)[0]
    if bare in (f"{target}-{service}", f"{target}_{service}"):
        return BUILD_NAME
    return None
