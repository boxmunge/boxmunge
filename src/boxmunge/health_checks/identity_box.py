# SPDX-License-Identifier: Apache-2.0
"""Identity health: is the service running what this release pinned, and is Caddy gating?

Findings from the box itself (containers, Caddy's adapted site files, the
auth hosts' certificates and DNS, projects naming a retired realm). Root's
tick runs them; everything outside the box is passed in, so tests need
neither Docker nor the network.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from boxmunge import safe_text
from boxmunge.health_checks.identity_findings import Findings, as_root, logs
from boxmunge.health_checks.identity_start_up import NOT_READ_IN_TIME, UNREADABLE
from boxmunge.identity import host_paths
from boxmunge.identity.idp_starting import ADMIN_STARTING

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

UNIT = host_paths.UNIT
STORE_UNSETTLED = "store_unsettled"   # a realm's warning: why it is `starting` by itself
UNSETTLED_TEXT = "could not be checked just now"   # a realm's line in a run; the next run looks for it
START_UP_SLOW_AFTER = timedelta(minutes=10)   # past any wait for it (idp_starting), and normally it takes seconds
PROBE_TIMEOUT = 10   # seconds for each systemctl and docker inspect of the health tick
ROLLBACK = ("roll the box back to the previous release, whose identity service still reads the data, "
            "with `upgrade --target <previous version>` (if that is refused, "
            + as_root("boxmunge-upgrade force-target <previous version>")
            + "), or upgrade again with `upgrade --target <version>` once a fixed release is out")
ENABLE = as_root(f"systemctl enable --now {UNIT}")
RESTART = as_root(f"systemctl restart {UNIT}")
DOCKER_FIX = "check that Docker and systemd answer; the next check tries again"


def _digest(reference: str) -> str:
    return reference.rpartition("@")[2]


# ---- the service's containers against this release's pin -------------------------------------

def container_image(docker, name: str) -> str | None:
    """The image reference a container was created from; None when there is no such container.
    Raises ServiceError when Docker does not answer, so a dead daemon is never "missing"."""
    from boxmunge.identity.service import ServiceError
    result = docker.run("container", "inspect", "--format", "{{.Config.Image}}", name, timeout=PROBE_TIMEOUT)
    if result.returncode == 0:
        return result.stdout.strip()
    if "no such" in (result.stderr or "").lower():
        return None
    raise ServiceError(f"docker could not inspect {name}: {(result.stderr or '').strip()[-300:]}")


def container_status(docker, name: str) -> str | None:
    """The container's state (running, exited, ...); None when there is no such container.
    Raises ServiceError when Docker does not answer."""
    from boxmunge.identity.service import ServiceError
    result = docker.run("container", "inspect", "--format", "{{.State.Status}}", name, timeout=PROBE_TIMEOUT)
    if result.returncode == 0:
        return result.stdout.strip()
    if "no such" in (result.stderr or "").lower():
        return None
    raise ServiceError(f"docker could not inspect {name}: {(result.stderr or '').strip()[-300:]}")


def container_started(docker, name: str) -> datetime:
    """When the container last started. Raises ServiceError when Docker doesn't say."""
    from boxmunge.identity.service import ServiceError
    result = docker.run("container", "inspect", "--format", "{{.State.StartedAt}}", name, timeout=PROBE_TIMEOUT)
    if result.returncode != 0:
        raise ServiceError(f"docker could not inspect {name}: {(result.stderr or '').strip()[-300:]}")
    return datetime.fromisoformat(result.stdout.strip())


# Visitors are answered on their own during that work, except for a realm whose store still
# has an older schema. The service refuses everything that would change a realm.
START_UP_WAITS = ("Sign-in goes on for realms whose data is already up to date; a realm whose data still has to be "
                  "updated is unavailable until then. Deploys, restores and every other change wait until it is done.")


def start_up_text(warnings: list[dict]) -> tuple[str, str]:
    """What start-up work that takes long means, with what the service says about it, and the
    fix. Its last try may have failed, so this never says that it ends by itself."""
    said = "".join(f" It says: {safe_text.line(w['message'])}" for w in warnings if w["code"] == ADMIN_STARTING)
    return (f"{START_UP_WAITS} A member or realm removal that was interrupted when the service last stopped may not "
            f"take effect until then.{said}",
            f"{as_root(f'docker logs {host_paths.CONTAINERS[1]}')} shows what it is doing; if it makes no "
            f"progress, {RESTART}")


def starting_findings(started_at: datetime, now: datetime, warnings: list[dict], found: Findings) -> None:
    """The start-up work after a start: normally seconds, so a note, and a warning once it
    has taken START_UP_SLOW_AFTER, with what the service says about it (why its last try
    failed, say: it tries again by itself). Never an error: a rollback in probation would
    only start it over."""
    if now - started_at < START_UP_SLOW_AFTER:
        found.notes.append(f"The identity service is finishing its start-up work. {START_UP_WAITS}")
        return
    text, fix = start_up_text(warnings)
    found.add("warn", f"The identity service has been at its start-up work for "
                      f"{int((now - started_at).total_seconds() // 60)} minutes, normally seconds. {text}", fix)


def unsettled_text(row: dict) -> tuple[str, str]:
    """What it means that a realm stays `starting` by itself, and what the owner does about it."""
    name = row["realm"]
    said = "".join(f" It says: {safe_text.line(w['message'])}" for w in row["warnings"]
                   if w["code"] in (STORE_UNSETTLED, UNREADABLE))
    if not said and any(w["code"] == NOT_READ_IN_TIME for w in row["warnings"]):
        return ("The identity service ran out of time before it got to it, which says nothing about the data. "
                "Sign-ins, deploys and admin changes most likely go on.",
                "check what else uses the disk that holds the identity data")
    return (f"Until it can, deploys and admin changes in this realm are refused and it gets no new snapshot. "
            f"Sign-ins go on for now, but may stop with a maintenance page.{said}",
            f"check the disk that holds the identity data ({as_root('dmesg')} shows disk errors) and "
            f"{as_root(f'docker logs {host_paths.CONTAINERS[1]}')}; if the data is damaged, "
            f"{as_root(f'boxmunge-server identity restore {name}')}")


def unsettled_findings(row: dict, before: str | None, found: Findings) -> None:
    """A realm `starting` by itself: the service could not check its data and tries again at
    every op. Normally that passes at once, so a note, and a warning when the last health run
    (`before`, its detail) said it too. Never an error, as for starting_findings. A file the
    service can't read has its own warning (identity_start_up), and one it didn't get through
    in time stays a note: it is large or the disk is busy, and the next look goes on."""
    name = row["realm"]
    codes = {w["code"] for w in row["warnings"]}
    if UNREADABLE in codes:
        return
    text = f"Realm {name}'s data {UNSETTLED_TEXT}"
    if before is None or text not in before or (NOT_READ_IN_TIME in codes and STORE_UNSETTLED not in codes):
        found.notes.append(f"{text}; the identity service tries again by itself.")
        return
    meaning, fix = unsettled_text(row)
    found.add("warn", f"{text}, and could not at the last check either. {meaning}", fix)


def health_state(paths: BoxPaths, docker, unit_state, unit_enabled, heal_tries=None) -> dict:
    """active, starting, stopping and enabled, this release's pinned digest, its version once checked on this box
    (else None), each container's image and state, the heal's tries in a row (idp_heal), and
    whether a restore or switch holds the service or left it stopped (maintenance).
    Raises ImageRefused for an unreadable pin or record."""
    from boxmunge.identity import idp_heal, maintenance
    from boxmunge.identity.image_check import box_pin
    from boxmunge.identity.service import pinned
    record = pinned(paths)
    unit = unit_state()
    return {"active": unit == "active", "starting": unit == "activating", "stopping": unit == "deactivating",
            "enabled": unit_enabled(), "digest": box_pin().digest,
            "version": None if record is None else record.version,
            "containers": {n: container_image(docker, n) for n in host_paths.CONTAINERS},
            "states": {n: container_status(docker, n) for n in host_paths.CONTAINERS},
            "heal_tries": (heal_tries or idp_heal.failures)(paths),
            "maintenance": maintenance.busy(paths), "left_stopped": maintenance.left_stopped(paths)}


def heal_fix(state: dict, names: str) -> str:
    """A restore writes its left-stopped marker before it replaces a store, so while one still runs
    (maintenance) the marker says nothing yet.
    While root's tick is still restarting it (idp_heal), the owner only waits. A unit
    that is not enabled is never started by the heal (it is off on purpose, or by hand)."""
    from boxmunge.heal_tries import MAX_TRIES
    stopped = state["left_stopped"]
    if state["maintenance"]:
        return ("Nothing to run: a realm restore or an image switch has the identity service stopped while it "
                "works, and starts it when it is done. Check boxmunge health again in a few minutes")
    if stopped is not None:
        return f"It was left stopped on purpose, and nothing restarts it on its own: {stopped['why']} {stopped['fix']}"
    if not state["enabled"]:
        return f"It is not enabled, so nothing starts it on its own: {ENABLE}; if it fails, {logs(UNIT)}"
    tries = state["heal_tries"]
    if tries < MAX_TRIES:
        done = f"it has tried {tries} of {MAX_TRIES} times" if tries else "it tries up to " + str(MAX_TRIES) + " times"
        return (f"Nothing to run yet: root's health check restarts the identity service on its own ({done}). "
                f"Check boxmunge health again in a few minutes")
    return (f"Automatic restarts stopped after {MAX_TRIES} tries. To see why, read journalctl -u {UNIT} and "
            f"the docker logs of {names} (both may need root). Once the cause is fixed, {RESTART}")


def _restore_stopped_it(state: dict) -> bool:
    """The owner's restore was interrupted (a power cut, say) or could not finish, so the service
    waits for the owner to run it again. A warning, not an error: an error in probation rolls the
    upgrade back, and no release starts the service while the marker stands."""
    stopped = state["left_stopped"]
    return stopped is not None and stopped["by"] == "restore" and not state["maintenance"]


def _down_level(state: dict) -> str:
    return "warn" if _restore_stopped_it(state) else "error"


def _all_running(state: dict) -> bool:
    return all(state["states"][n] == "running" for n in host_paths.CONTAINERS)


def _unit_down_containers_up(state: dict, found: Findings) -> bool:
    """The unit is not active, yet all three containers run (an image switch that stopped before
    the swap leaves the unit failed with the old containers running). Says only that they run:
    whether people can sign in is for the later checks, which ask the service. Promises no
    restart: root's heal restarts only when a container is down.
    True when the later checks can go on."""
    running = "The identity service's containers are running"
    stopped = state["left_stopped"]
    if state["maintenance"]:
        found.add("error", f"{running}, but a restore or an image switch holds the service while it works.",
                  "Nothing to run: it finishes by itself. Check boxmunge health again in a few minutes")
        return False
    if stopped is not None:
        found.add(_down_level(state), f"{running}, but it was marked as left stopped on purpose.",
                  f"{stopped['why']} {stopped['fix']}")
        return False
    if state["stopping"] and state["heal_tries"] == 0:
        # A stop or a restart in progress; the unit's own timeout ends it. A restart by the heal
        # follows a failure, so it stays an error.
        found.add("warn", "The identity service is stopping or restarting.",
                  f"Nothing to run yet: check boxmunge health again in a few minutes. If it is still stopping "
                  f"then, {logs(UNIT)}")
        return False
    if not state["enabled"]:
        found.add("error", f"{running}, but its unit is not enabled, so it will not start when the box boots.",
                  f"{ENABLE}; if it fails, {logs(UNIT)}")
        return True
    found.add("error", f"{running}, but its last start did not finish, so a step such as an image switch "
                       f"may not have happened.",
              f"{logs(UNIT)}; fix what it names, then {RESTART}")
    return True


def service_findings(state: dict, found: Findings) -> bool:
    """Containers against this release's pin. False when the service can't be asked."""
    if state["starting"] and state["heal_tries"] == 0:
        # A first start (a boot, an upgrade's image fetch) is not a fault, and its unit's own
        # timeout ends it. A restart by the heal follows a failure, so it stays an error.
        found.add("warn", "The identity service is still starting, so nobody can sign in through it yet.",
                  f"Nothing to run yet: check boxmunge health again in a few minutes. If it is still starting "
                  f"then, {logs(UNIT)}")
        return False
    if not state["active"]:
        if state["starting"] or not _all_running(state):
            found.add(_down_level(state), "The identity service is not running, so nobody can sign in through it.",
                      heal_fix(state, "its containers"))
            return False
        if not _unit_down_containers_up(state, found):
            return False
    down = [n for n in host_paths.CONTAINERS
            if state["containers"][n] is not None and state["states"][n] != "running"]
    if down:
        what = ", ".join(f"{n} ({state['states'][n]})" for n in down)
        found.add(_down_level(state), f"The identity service's {what} is not running, so sign-in is down until it is.",
                  heal_fix(state, ", ".join(down)))
    if state["version"] is None and (state["active"] or not state["enabled"]):   # a failed start's row covers it
        found.add("warn", "This release's identity service image has not been checked on this box yet.",
                  f"{RESTART}; it checks the image before it starts")
    pin = state["digest"]
    for name, reference in sorted(state["containers"].items()):
        if reference is None:
            found.add("error", f"The identity service's {name} container is missing.", RESTART)
        elif _digest(reference) != pin:
            found.add("error", f"The identity service's {name} container runs another image than this "
                               f"release's ({_digest(reference)[:19]}, not {pin[:19]}).",
                      f"{RESTART}; it switches images after taking snapshots")
    return not (down and _restore_stopped_it(state))   # it can't answer until the restore has run again


def release_findings(health: dict, state: dict, found: Findings) -> None:
    """The service's own report of its version and contract against the pin."""
    from boxmunge.identity.image_pin import IDP_CONTRACT_LABEL
    if health["contract"] != int(IDP_CONTRACT_LABEL):
        found.add("error", f"The identity service speaks contract {health['contract']}, not "
                           f"{IDP_CONTRACT_LABEL} as this release expects.",
                  f"{RESTART}; if it persists, upgrade or roll back the box")
    if state["version"] is not None and health["version"] != state["version"]:
        found.add("error", f"The identity service reports version {health['version']}, not the "
                           f"{state['version']} this release pins.", RESTART)


def refused_finding(error: Exception, found: Findings) -> None:
    """The pinned image record or pin file was refused (ImageRefused): a row, never a traceback."""
    found.add("error", f"The identity service's image cannot be checked: {error}",
              f"{RESTART}, which checks the image again; if it is refused again, upgrade the box")


# ---- Caddy's gates: one `caddy adapt` per tick for every gated site -------------------------

@dataclass(frozen=True)
class GateSite:
    project: str
    realm: str
    staging: bool
    site: str                   # the site file's name in caddy/sites
    hosts: tuple[str, ...]
    wanted: dict[str, str]      # route id -> route path
    override: Path

    @property
    def label(self) -> str:
        return f"{self.project} (staging)" if self.staging else self.project


def production_site(paths: BoxPaths, project: str, realm: str, block: dict) -> GateSite:
    return GateSite(project, realm, False, paths.project_caddy_site(project).name, tuple(block["hosts"]),
                    {g["route_id"]: g["path"] for g in block["gated"]}, paths.project_caddy_override(project))


def staging_site(paths: BoxPaths, project: str) -> GateSite | None:
    """The staged release's gated routes on its staging. hosts, when staging is up and gates any.
    Raises ManifestError when staging is up but its release's manifest cannot be read."""
    from boxmunge.identity.manifest import parse
    from boxmunge.identity.membership import gate_route_id
    from boxmunge.manifest import ManifestError, load_manifest
    from boxmunge.staged_release import release_dir, slot_dir
    site = paths.project_staging_caddy_site(project)
    if not os.path.lexists(site):
        return None
    manifest = load_manifest(release_dir(slot_dir(paths, project)) / "manifest.yml")
    spec, errors = parse(manifest)
    if errors:
        raise ManifestError(f"{project}'s staged manifest: {' '.join(errors)}")
    if spec is None or not spec.gated:
        return None
    return GateSite(project, spec.realm, True, site.name, tuple(f"staging.{h}" for h in manifest["hosts"]),
                    {gate_route_id(g.service, g.path): g.path for g in spec.gated},
                    paths.project_staging_caddy_override(project))


def _host_routes(node: Any, host: str) -> list[str]:
    """Every route (as JSON) whose host matcher names `host`, at any depth of the adapted config."""
    if isinstance(node, dict):
        match = node.get("match")
        if isinstance(match, list) and any(isinstance(m, dict) and host in (m.get("host") or [])
                                           for m in match):
            return [json.dumps(node)]
        return [r for v in node.values() for r in _host_routes(v, host)]
    if isinstance(node, list):
        return [r for v in node for r in _host_routes(v, host)]
    return []


def gate_findings(paths: BoxPaths, sites: list[GateSite], found: Findings, adapt) -> None:
    """Every gated route of every site must be gated, on each of its hosts, in what Caddy reads."""
    from boxmunge.caddy_site_guard import Unchecked
    sites = [s for s in sites if s.wanted]
    if not sites:
        return
    try:
        adapted = adapt(paths, sorted({s.site for s in sites}))
    except Unchecked as e:
        names = ", ".join(sorted({s.label for s in sites}))
        found.add("error", f"Caddy could not read the site files, so the gated routes of {names} are not "
                           f"confirmed: {e}", "fix what it names (deploying the project it names again "
                                              "rewrites its site file), and check that Caddy runs")
        return
    for s in sites:
        for rid, path in sorted(s.wanted.items()):
            if all(any(f"/gate/check?route={rid}" in r for r in _host_routes(adapted, h)) for h in s.hosts):
                continue
            verb = "stage" if s.staging else "deploy"
            if os.path.lexists(s.override):
                found.add("error", f"{s.label}'s {s.override.name} replaces the generated site, so the gate on "
                                   f"{path} (realm {s.realm}) does not apply and the route is open.",
                          f"remove {s.override.name} from {s.project}, or the gate from its manifest, then {verb}")
            else:
                found.add("error", f"{s.label}'s route {path} should be behind the sign-in gate (realm {s.realm}) "
                                   f"but Caddy's config for it has no gate.", f"{verb} {s.project} again")


# ---- the sign-in hosts and retired realms -----------------------------------------------------

def auth_host_findings(paths: BoxPaths, host: str, realm: str, project: str, found: Findings,
                       probe_cert, check_dns) -> None:
    """The realm's sign-in host: a certificate that validates, and DNS that points here."""
    from boxmunge.dns_preflight import local_ca_host, problem_lines
    if local_ca_host(paths, host):
        return
    cert = probe_cert(host)
    if not cert.valid:
        found.add("warn", f"Sign-in host {host} (realm {realm}) has no valid certificate: {cert.detail}. "
                          f"Until it has one, nobody can sign in to realm {realm}.",
                  f"once its DNS points here, Caddy gets one by itself; boxmunge tls-log {project} shows why")
    elif cert.days_left is not None and cert.days_left < 14:
        found.add("warn", f"The certificate of sign-in host {host} (realm {realm}) expires in "
                          f"{cert.days_left} days, so its renewal is failing. Once it expires, nobody can "
                          f"sign in to realm {realm}.", f"boxmunge tls-log {project} shows why")
    problems = problem_lines(check_dns(paths, [host]))
    if problems:
        found.add("warn", f"DNS for sign-in host {host} (realm {realm}): {' '.join(problems)}",
                  "point its DNS record at this box; Caddy then gets the certificate by itself")


def _named_realm(manifest: dict) -> str | None:
    """The realm a manifest's identity block names (or defaults to), even when the rest has errors."""
    block = manifest.get("identity")
    if "plugin" in manifest or not isinstance(block, dict):
        return None
    realm = block["realm"] if "realm" in block else manifest.get("project")
    return realm if isinstance(realm, str) else None


def retired_findings(paths: BoxPaths, retired: set[str], found: Findings) -> None:
    """A project whose manifest names a retired realm: its deploys are refused and its routes give 503."""
    from boxmunge.manifest import ManifestError, load_manifest
    from boxmunge.project_inventory import project_dir_names
    for project in project_dir_names(paths):
        try:
            realm = _named_realm(load_manifest(paths.project_manifest(project)))
        except ManifestError:
            continue   # the project's own checks name a manifest that cannot be read
        if realm in retired:
            found.add("error", f"{project} names realm {realm}, which was retired, so its deploys are "
                               f"refused and its gated routes answer 503.",
                      f"remove identity: from {project}'s manifest and deploy, or name another realm")
