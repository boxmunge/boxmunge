# SPDX-License-Identifier: Apache-2.0
"""Root owns plugin registrations. Every grant change gets a new revision."""
import os

import yaml

from boxmunge.api.plugin_grants import PluginGrants
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.plugin_manifest import validate_release


class PluginStore(PluginGrants):
    def entries(self):
        return {name: {"revision": grant.revision, **grant.registration(),
            "security_view": grant.security_view, "host": grant.host, "uid": grant.uid, "release": grant.release, "phase": grant.phase,
            **({"data_limit_bytes": grant.data_limit_bytes} if grant.data_limit_bytes is not None else {})}
            for name, grant in self.read().items()}

    def write(self, entries):
        if os.geteuid() != self.owner:
            raise PermissionError("Plugin changes need the supervisor account. Run sudo boxmunge-server plugin.")
        for entry in entries.values():
            validate_release(entry.get("release"))
        body = yaml.safe_dump({"version": 1, "plugins": entries}, sort_keys=True).encode()
        if len(body) > 128 * 1024:
            raise ValueError("Plugin registrations exceed 128 KiB. Remove an unused plugin before installing another.")
        atomic_write_bytes(self.path, body, mode=0o644, owner=(self.owner, os.getgid()), refuse_link=True)

    def initialize(self):
        if not os.path.lexists(self.path):
            self.write({})


# A plugin's UID inside the remapped namespace; its host UID is the box's
# remap offset (a multiple of 65536) plus this.
PLUGIN_UIDS = range(62000, 62128)


def allocate_uid(entries):
    used = {record["uid"] for record in entries.values()}
    for uid in PLUGIN_UIDS:
        if uid not in used:
            return uid
    raise ValueError("All 128 plugin identities are in use. Remove an unused plugin first.")


def installed(paths):
    """Absent on 0.12 boxes. An unreadable existing registration fails closed."""
    if not os.path.lexists(paths.config / "plugins.yml"):
        return {}
    return PluginStore(paths).read()


def heal_installed(paths, *, republish_ui=True):
    if installed(paths):
        from boxmunge.plugin_backend import DockerPluginBackend
        from boxmunge.plugin_lifecycle import PluginManager
        PluginManager(paths, DockerPluginBackend(paths, defer_gate_restart=True)).heal(republish_ui=republish_ui)


def require_stable_platform(paths):
    """Do not enable new opt-ins while rollback can return to an older API.

    A running old shim cannot know about newly shipped socket units or app
    mounts. Units ship inert; keeping first activation out of probation
    avoids introducing those features before automatic rollback is over.
    """
    from boxmunge.userns.requirement import require_remap_committed
    require_remap_committed(paths)
    from boxmunge.upgrade_state import UpgradeStateError, read_probation
    try:
        probation = read_probation(paths)
    except UpgradeStateError as exc:
        raise ValueError("Cannot check upgrade probation. Inspect upgrade status over SSH before enabling plugins or app admin keys.") from exc
    if probation is None and os.path.lexists(paths.probation):
        raise ValueError("Cannot check upgrade probation: its record is empty. Inspect upgrade status over SSH before enabling plugins or app admin keys.")
    if probation is not None:
        ends = probation.get("expires_at")
        until = f" until {ends}" if isinstance(ends, str) and ends else ""
        # The ways probation ends (probation.clear_probation_if_active), each
        # one deploy can run: `upgrade status` is not a deploy shell command.
        raise ValueError(f"The platform upgrade is still under health checks (probation{until}). "
                         "Installing plugins and provisioning app admin keys wait for it to end. "
                         "It ends by itself then if health stays good, or now when the box's owner runs a "
                         "backup or deploy over SSH (for example `backup PROJECT`), which accepts the release.")
