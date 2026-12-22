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
from typing import TYPE_CHECKING

from boxmunge.health_checks.identity_findings import Findings
from boxmunge.identity import host_paths

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

UNIT = host_paths.UNIT
ROLLBACK = ("roll the box back to the previous release, whose identity service still reads the data, "
            "with `upgrade --target <previous version>` (if that is refused, the operator runs "
            "sudo boxmunge-upgrade force-target <previous version>), or upgrade again with "
            "`upgrade --target <version>` once a fixed release is out")
START = f"the operator runs `sudo systemctl start {UNIT}` (it needs root)"
RESTART = f"the operator runs `sudo systemctl restart {UNIT}` (it needs root)"


def _digest(reference: str) -> str:
    return reference.rpartition("@")[2]


def service_findings(state: dict, found: Findings) -> bool:
    """Containers and image against this release's pin. False when the service is not up at all."""
    if not state["active"]:
        found.add("error", "The identity service is not running, so nobody can sign in through it.",
                  f"{START}; if it fails, journalctl -u {UNIT} says why")
        return False
    pin = state["pinned"]
    if pin is None:
        found.add("error", "The identity service is running an image this release has not checked.",
                  f"{RESTART}; it checks the image before it starts")
        return True
    for name, reference in sorted(state["containers"].items()):
        if reference is None:
            found.add("error", f"The identity service's {name} container is missing.",
                      f"{RESTART}")
        elif _digest(reference) != pin["digest"]:
            found.add("error", f"The identity service's {name} container runs another image than this "
                               f"release's ({_digest(reference)[:19]}, not {pin['digest'][:19]}).",
                      f"{RESTART}; it switches images after taking snapshots")
    return True


def release_findings(health: dict, state: dict, found: Findings) -> None:
    """The service's own report of its version and contract against the pin."""
    from boxmunge.identity.image_pin import IDP_CONTRACT_LABEL
    pin = state["pinned"]
    if health["contract"] != int(IDP_CONTRACT_LABEL):
        found.add("error", f"The identity service speaks contract {health['contract']}, not "
                           f"{IDP_CONTRACT_LABEL} as this release expects.",
                  f"{RESTART}; if it persists, upgrade or roll back the box")
    if pin is not None and health["version"] != pin["version"]:
        found.add("error", f"The identity service reports version {health['version']}, not the "
                           f"{pin['version']} this release pins.", f"{RESTART}")


def gate_findings(paths: BoxPaths, project: str, realm: str, block: dict, found: Findings, adapt) -> None:
    """Every gated route of a deployed member must be in what Caddy reads from its site file."""
    from boxmunge.caddy_site_guard import Unchecked
    wanted = {g["route_id"]: g["path"] for g in block["gated"]}
    if not wanted:
        return
    site = paths.project_caddy_site(project)
    try:
        adapted = json.dumps(adapt(paths, [site.name]))
    except Unchecked as e:
        found.add("error", f"Caddy could not read {project}'s site file, so its gated routes are not "
                           f"confirmed: {e}", f"fix what it names, then deploy {project} again")
        return
    override = paths.project_caddy_override(project)
    for rid, path in sorted(wanted.items()):
        if f"/gate/check?route={rid}" in adapted:
            continue
        if os.path.lexists(override):
            found.add("error", f"{project}'s {override.name} replaces the generated site, so the gate on "
                               f"{path} (realm {realm}) does not apply and the route is open.",
                      f"remove {override.name} from {project}, or the gate from its manifest, then deploy")
        else:
            found.add("error", f"{project}'s route {path} should be behind the sign-in gate (realm {realm}) "
                               f"but Caddy's config for it has no gate.", f"deploy {project} again")


def auth_host_findings(paths: BoxPaths, host: str, realm: str, project: str, found: Findings,
                       probe_cert, check_dns) -> None:
    """The realm's sign-in host: a certificate that validates, and DNS that points here."""
    from boxmunge.dns_preflight import local_ca_host, problem_lines
    if local_ca_host(paths, host):
        return
    cert = probe_cert(host)
    if not cert.valid:
        found.add("warn", f"Sign-in host {host} (realm {realm}) has no valid certificate: {cert.detail}.",
                  f"once its DNS points here, Caddy gets one by itself; boxmunge tls-log {project} shows why")
    elif cert.days_left is not None and cert.days_left < 14:
        found.add("warn", f"The certificate of sign-in host {host} (realm {realm}) expires in "
                          f"{cert.days_left} days, so its renewal is failing.",
                  f"boxmunge tls-log {project} shows why")
    problems = problem_lines(check_dns(paths, [host]))
    if problems:
        found.add("warn", f"DNS for sign-in host {host} (realm {realm}): {' '.join(problems)}",
                  "point its DNS record at this box; Caddy then gets the certificate by itself")


def retired_findings(paths: BoxPaths, retired: set[str], found: Findings) -> None:
    """A project whose manifest names a retired realm: its deploys are refused and its routes give 503."""
    from boxmunge.identity.manifest import parse
    from boxmunge.manifest import ManifestError, load_manifest
    from boxmunge.project_inventory import project_dir_names
    for project in project_dir_names(paths):
        try:
            spec, _ = parse(load_manifest(paths.project_manifest(project)))
        except ManifestError:
            continue   # the project's own checks name a manifest that cannot be read
        if spec is not None and spec.realm in retired:
            found.add("error", f"{project} names realm {spec.realm}, which was retired, so its deploys are "
                               f"refused and its gated routes answer 503.",
                      f"remove identity: from {project}'s manifest and deploy, or name another realm")


def refused_finding(error: Exception, found: Findings) -> None:
    """The pinned image record or pin file was refused (ImageRefused): a row, never a traceback."""
    found.add("error", f"The identity service's image cannot be checked: {error}",
              f"{RESTART}, which checks the image again; if it is refused again, upgrade the box")
