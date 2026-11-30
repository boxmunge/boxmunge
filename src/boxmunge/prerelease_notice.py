# SPDX-License-Identifier: Apache-2.0
"""A box that runs a pre-release (a release candidate X.Y.Z-rc.N) gets no
automatic updates: discovery never moves a box off one
(boxmunge.upgrade_discovery). That must not be news only to the log, so the
``platform-updates`` health check (and so ``status``) warns while
config/version holds a pre-release, and auto-update alerts once per
pre-release installed.

State lives in ``state/prerelease-alert.json`` (deploy-owned, written
atomically): ``{"version": <the pre-release last alerted>}``.
"""
from __future__ import annotations

import json

from boxmunge.fileutil import atomic_write_text
from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.log import log_error, log_warning
from boxmunge.notify import notify
from boxmunge.paths import BoxPaths
from boxmunge.version import parse_version_string, read_installed_version

COMPONENT = "auto-update"
SHIM = "sudo /opt/boxmunge/bin/boxmunge-upgrade"


def running_prerelease(paths: BoxPaths) -> str | None:
    """The pre-release config/version records, or None for a release."""
    installed, _ = parse_version_string(read_installed_version(paths))
    return installed if "-" in installed else None


def warning_text(version: str) -> str:
    final = version.partition("-")[0]
    return (f"this box runs the pre-release {version}, so it gets no automatic updates "
            f"(security fixes included) until it moves to the final: `upgrade --target "
            f"{final}` once {final} is out (or a later candidate by name); to go back, "
            f"`{SHIM} force-target <release>` as supervisor")


def _alerted(paths: BoxPaths) -> str | None:
    """The pre-release last alerted; None when none was. An unreadable
    record is said in the log and costs a repeat alert, never a missed one."""
    path = paths.prerelease_alert_state
    try:
        raw = read_text_nofollow_or_none(path)
        if raw is None:
            return None
        state = json.loads(raw)
        if not isinstance(state, dict) or not isinstance(state.get("version"), str):
            raise ValueError('not {"version": "<pre-release>"}')
    except (OSError, UnicodeDecodeError, ValueError) as e:
        log_error(COMPONENT, f"{path} is unreadable ({e}); alerting again and replacing it",
                  paths)
        return None
    return state["version"]


def alert_prerelease_once(paths: BoxPaths) -> bool:
    """Alert once per pre-release installed. True while the box runs one."""
    version = running_prerelease(paths)
    if version is None:
        return False
    text = warning_text(version)
    log_warning(COMPONENT, f"No automatic updates: {text}", paths, detail={"version": version})
    if _alerted(paths) != version and notify(
            paths, f"boxmunge runs pre-release {version}: no automatic updates",
            text[0].upper() + text[1:] + ".", component=COMPONENT, priority=1):
        atomic_write_text(paths.prerelease_alert_state, json.dumps({"version": version}) + "\n",
                          refuse_link=True)
    return True
