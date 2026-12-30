# SPDX-License-Identifier: Apache-2.0
"""The identity service's auth-host sites, root's alone.

Each realm's auth host serves `/r/*` (OIDC, passkey ceremonies, brand
images), proxied to front with the proxy token, one X-Forwarded-For address
and X-Forwarded-Proto https; the proxy answers everything else 404 itself.
The file lives beside the UI's sites in caddy/ui-sites (root:root 0755,
imported before the project sites), so no deploy-written site file can
change or remove it, and Caddy serves these exact sites before any project
wildcard. Every function here runs under caddy_config_lock; `sync` takes it.

`sync` is the one writer: root's identity helper runs it on every identity
ensure (commands.identity_ensure.serve_auth_hosts), before the gate probe
and again once a new realm is in realms.json, so a deploy's own probe finds
its auth host served. It derives the sites from realms.json, so a later
deploy finds them unchanged and leaves the file alone. An upgrade's apply
runs it too (`sync_after_upgrade`), so the sites take the form the applied
release writes; a rollback's re-apply does the same for its own release.
"""
from __future__ import annotations

import os
from collections.abc import Iterable

from boxmunge import ui_sites
from boxmunge.caddy import _access_log_lines
from boxmunge.docker import CaddyConfigRejected, caddy_config_lock, caddy_reload_locked
from boxmunge.fileutil import durable_unlink
from boxmunge.identity.caddy_gate import FRONT_UPSTREAM, front_headers, transport_lines
from boxmunge.ui_config import validate_host

NAME = "boxmunge-identity.conf"
NOT_FOUND = "Not found."
# Sign-in, token and passkey requests are small; front bounds them itself too.
MAX_BODY = "64KB"


def site(paths):
    return paths.caddy_ui_sites / NAME


def generate(auth_hosts: Iterable[str]) -> str:
    """The sites for these auth hosts (each once, sorted). Raises ValueError
    for a host that is not a plain name."""
    hosts = sorted(set(auth_hosts))
    if not hosts:
        raise ValueError("No auth hosts to serve: remove the identity sites instead.")
    sites = []
    for host in hosts:
        validate_host(host)
        lines = [f"{host} {{", *_access_log_lines()]
        # Authorization requests and callbacks carry state and codes in the
        # query: it stays out of the persistent access log.
        lines = ['                request>uri regexp "^([^?]{0,1000}).*$" "${1}"'
                 if "request>uri regexp" in line else line for line in lines]
        lines += ["    handle /r/* {", "        request_body {", f"            max_size {MAX_BODY}",
                  "        }", f"        reverse_proxy {FRONT_UPSTREAM} {{",
                  *front_headers("            ", gate_host=False), *transport_lines("            "),
                  "        }", "    }",
                  "    handle {", f'        respond "{NOT_FOUND}" 404', "    }"]
        sites.append("\n".join([*lines, "}", ""]))
    return "\n".join(sites)


def live_hosts(data: dict | None) -> list[str]:
    """The auth hosts of realms.json's realms that are not retired (sorted)."""
    if data is None:
        return []
    return sorted({e["auth_host"] for e in data["realms"].values() if e["state"] != "retired"})


def sync(paths) -> bool:
    """Make the sites serve exactly the live realms' auth hosts: write them
    (or remove them, with no realm left) when they differ from the file.
    True when Caddy was reloaded. An unchanged file is not reloaded: every
    deploy reloads Caddy after it, which also finishes a publish a crash cut
    short. Raises RealmsFileError, ValueError, OSError or DockerError
    (CaddyConfigRejected with the file put back)."""
    from boxmunge.identity import realms
    with caddy_config_lock(paths.state):
        hosts = live_hosts(realms.load(paths))  # under the lock: the last writer has every saved realm
        if not hosts:
            return remove(paths)
        content = generate(hosts)
        if ui_sites._read(site(paths)) == content:
            return False
        publish(paths, content)
        return True


def sync_after_upgrade(paths) -> None:
    """`sync` on the release just applied. Without realms.json there is nothing
    to do: no identity here, or a lost file, which only `identity reconcile`
    may act on. A failure leaves the sites as Caddy last accepted them, is
    printed, logged and alerted, and never fails the upgrade (as the UI's
    sites, plugin_report.republish_after_upgrade)."""
    from boxmunge.identity import realms
    try:
        if realms.load(paths) is not None and sync(paths):
            print("  Identity sign-in sites updated to this release's form.")
    except Exception as exc:  # noqa: BLE001 -- sites that still serve must never roll back an upgrade
        from boxmunge.plugin_report import report
        report(paths, [
            f"The identity sign-in sites could not be updated: {type(exc).__name__}: {str(exc).rstrip('.')}. "
            "The platform upgrade continues; fix the cause, then run sudo boxmunge-server identity "
            "reconcile <realm> over SSH, or deploy a project with an identity: block.",
        ], component="identity-sites", title="boxmunge: identity sign-in sites need attention")


def publish(paths, content: str) -> None:
    """Write the sites as root and reload Caddy; a file Caddy rejects is put
    back as Caddy last accepted it (removed, if there was none) and the
    rejection re-raised."""
    ui_sites._check_directory(paths)
    ui_sites._require_mount(paths)
    ui_sites._ensure_import(paths)
    path = site(paths)
    previous = ui_sites._read(path)
    if previous != content:
        ui_sites._write(path, content)
    try:
        caddy_reload_locked(paths.caddy, force=True)
    except CaddyConfigRejected:
        if previous is None:
            durable_unlink(path)
        else:
            ui_sites._write(path, previous)
        raise


def remove(paths) -> bool:
    """Remove the sites (the last realm retired); True when there were any."""
    path = site(paths)
    if not os.path.lexists(path):
        return False
    durable_unlink(path)
    caddy_reload_locked(paths.caddy, force=True)
    return True
