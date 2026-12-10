# SPDX-License-Identifier: Apache-2.0
"""Explicit supervisor teardown before returning to a release without the UI."""
import os
import re

from boxmunge.api.audit import AuditLog, audit_record
from boxmunge.api.passkey_audit import outcome
from boxmunge.fileutil import durable_unlink
from boxmunge.fs_tree import rmtree_nofollow
from boxmunge.fs_walk import open_dir_path
from boxmunge.plugin_artifact import docker
from boxmunge.plugin_store import installed
from boxmunge.paths import PLUGIN_PROJECT_STAGE
from boxmunge.userns.daemon_ctl import ControlError, _systemctl


def teardown(paths):
    if os.geteuid() != 0:
        raise PermissionError("UI teardown needs the supervisor account.")
    if installed(paths):
        raise ValueError("Remove every plugin with sudo boxmunge-server plugin remove NAME first.")
    try:
        fd = open_dir_path(paths.config / "app-keys")
    except FileNotFoundError:
        pass
    else:
        try:
            if os.listdir(fd):
                raise ValueError("Remove each app key with sudo boxmunge-server ui app-keys remove PROJECT first.")
        finally:
            os.close(fd)
    audit = AuditLog(paths.audit_log, create=False)
    audit.append(audit_record("operator:supervisor", "ui.teardown", "accepted", params={}))
    try:
        sockets = set()
        for verb in ("list-units", "list-unit-files"):
            # systemd 257 returns 1 for an unmatched list-unit-files pattern.
            # List the installed inventory and filter it ourselves, preserving
            # real command failures instead of treating exit 1 as success.
            patterns = () if verb == "list-unit-files" else ("boxmunge-apid@*.socket",)
            result = _systemctl(verb, "--no-legend", "--no-pager", *patterns)
            if result.returncode:
                raise ControlError("Cannot list plugin socket units. Inspect systemctl before teardown.")
            sockets.update(line.split()[0] for line in result.stdout.splitlines()
                           if line.split() and re.fullmatch(r"boxmunge-apid@[0-9]+\.socket", line.split()[0]))
        services = _systemctl("list-units", "--all", "--no-legend", "--no-pager", "boxmunge-apid@*.service")
        if services.returncode:
            raise ControlError("Cannot list plugin API services. Inspect systemctl before teardown.")
        service_names = {line.split()[0] for line in services.stdout.splitlines()
                         if line.split() and re.fullmatch(r"boxmunge-apid@[0-9]+\.service", line.split()[0])}
        service_names.update(unit.removesuffix(".socket") + ".service" for unit in sockets)
        for args in (("disable", "--now", "boxmunge-gate.service", "boxmunge-app-admin.service",
                      "boxmunge-apid-gate.socket", "boxmunge-apid-worker.socket", *sorted(sockets)),
                     ("stop", "boxmunge-apid-gate.service", "boxmunge-apid-worker.service",
                      *sorted(service_names))):
            if _systemctl(*args).returncode:
                raise ControlError("UI units did not stop. Inspect their journals before downgrading.")
        if os.path.lexists(paths.root / "gate" / "compose.yml"):
            docker("compose", "-p", "boxmunge-gate", "-f", str(paths.root / "gate" / "compose.yml"), "down")
        route = paths.caddy_sites / "boxmunge-ui.conf"
        if os.path.lexists(route):
            from boxmunge.caddy_journal import remove_site
            from boxmunge.docker import caddy_reload
            remove_site(paths.caddy, route)  # and forget its journal entry
            caddy_reload(paths.caddy, force=True)
        for directory in (paths.config / "ui-state", paths.root / "gate" / "runtime",
                          paths.projects / PLUGIN_PROJECT_STAGE):
            if os.path.lexists(directory):
                rmtree_nofollow(directory)
        for name in ("ui.json", "ui-admission.key", "ui-admission.pub", "ui-proof.key", "ui-proxy.key", "plugins.yml"):
            try:
                durable_unlink(paths.config / name)
            except FileNotFoundError:
                pass
    except BaseException:
        outcome(audit, paths, "operator:supervisor", "ui.teardown", "failed", {})
        raise
    outcome(audit, paths, "operator:supervisor", "ui.teardown", "succeeded", {})
