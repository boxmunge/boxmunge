# SPDX-License-Identifier: Apache-2.0
"""Root's health tick restarts a failed dashboard worker, a few times.

A worker socket or service that is failed (or a worker that is not running
behind an active socket) is reset and started again on each tick. The tries
are counted in upgrade-root/worker-heal.json (root's alone). After MAX_TRIES
failures in a row it stops trying, until one succeeds or an upgrade installs
a different release; then the app-admin health row asks the owner to look.
A socket that is off on purpose (the UI is not enabled) is never started.
"""
from __future__ import annotations

from boxmunge.log import log_warning
from boxmunge.platform_services import WORKER_SERVICE, WORKER_SOCKET, start_worker_units
from boxmunge.root_record import read_json, write_json
from boxmunge.userns.daemon_ctl import _systemctl
from boxmunge.version import get_release_semver

MAX_TRIES = 3
_WHAT = "dashboard worker heal record"


def _path(paths):
    return paths.upgrade_root / "worker-heal.json"


def keys_provisioned(paths) -> bool:
    """App keys are provisioned, so the signing socket is wanted. Root only."""
    keys = paths.config / "app-keys"
    return keys.is_dir() and any(keys.iterdir())


def needs_heal(mid_heal: bool, keyed: bool = False) -> bool:
    """`mid_heal`: an earlier try failed. Its reset-failed left the socket
    inactive, so an inactive but still enabled socket is the same failure,
    not one that is off on purpose; so is an enabled one with app keys
    provisioned (`keyed`), which app job workers need. A socket the owner disabled (ui disable
    runs `disable --now`, which leaves a failed unit failed) is never healed."""
    if _systemctl("is-enabled", "--quiet", WORKER_SOCKET).returncode:
        return False
    if _systemctl("is-failed", "--quiet", WORKER_SOCKET).returncode == 0:
        return True
    if _systemctl("is-active", "--quiet", WORKER_SOCKET).returncode:
        return mid_heal or keyed
    # The worker does not exit when idle (no idle timeout in its unit or code,
    # Restart=on-failure), so a stopped service behind a live socket is a fault.
    return _systemctl("is-active", "--quiet", WORKER_SERVICE).returncode != 0


def failures(paths) -> int:
    """Consecutive failed heals under this release. Raises PermissionError
    for a caller that is not root."""
    doc = read_json(paths, _path(paths), _WHAT)
    return int(doc.get("failures", 0)) if doc.get("release") == get_release_semver() else 0


def gave_up(paths) -> bool:
    return failures(paths) >= MAX_TRIES


def _record(paths, count: int) -> None:
    write_json(paths, _path(paths), {"failures": count, "release": get_release_semver()}, _WHAT)


def heal(paths) -> None:
    """One tick's attempt. Run as root."""
    count = failures(paths)
    # An earlier failure under any release: the socket's inactive state is that failure's reset.
    mid_heal = int(read_json(paths, _path(paths), _WHAT).get("failures", 0)) > 0
    keyed = keys_provisioned(paths)
    if not needs_heal(mid_heal, keyed):
        if mid_heal:
            _record(paths, 0)
        return
    if count >= MAX_TRIES:
        return
    problem = start_worker_units(socket_wanted=mid_heal or keyed)
    if problem is None and not needs_heal(False, keyed):
        _record(paths, 0)
        return
    _record(paths, count + 1)
    log_warning("worker-heal", f"Dashboard worker restart {count + 1} of {MAX_TRIES} failed. "
                f"{problem or 'It is still not running after the start.'}", paths)
