# SPDX-License-Identifier: Apache-2.0
"""Health check: is the box behind a security release auto-update cannot install,
has its update discovery gone 48 hours without a usable answer, has
boxmunge.yml turned version checks off, so that it discovers nothing, or
does it run a pre-release, which auto-update never moves it off?

Also: is auto-update skipping a release because this box's blocklist lists
it? Reads what auto-update last recorded (boxmunge.blocked_update,
boxmunge.blocklisted_update and boxmunge.discovery_freshness). Warns, never
errors: a security release blocked by a breaking release needs the operator,
not a rollback, and ``health`` exiting 2 during upgrade probation would roll
the platform back. An ordinary release out of reach is
no fault: a newer track (boxmunge.release_track), or a release that needs a
manual upgrade, is added to the detail and leaves the status as it was.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from boxmunge.blocked_update import BlockedStateError, describe_reason, read_blocked_state
from boxmunge.blocklisted_update import BlocklistedStateError, blocklisted_warning
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.config import ConfigError
from boxmunge.manual_update import ManualStateError, notice_text, read_manual
from boxmunge.prerelease_notice import running_prerelease, warning_text
from boxmunge.discovery_freshness import DiscoveryStateError, stale_discovery_warning
from boxmunge.release_selection import newer
from boxmunge.release_track import TrackStateError, health_notice, read_track
from boxmunge.version import parse_version_string, read_installed_version
from boxmunge.version_check_optout import OFF, version_checks_off

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "platform-updates"


def check_platform_updates(paths: BoxPaths) -> HealthCheck:
    prerelease = running_prerelease(paths)
    if prerelease is not None:
        # Nothing auto-update recorded applies: it installs nothing here.
        return HealthCheck(NAME, "warn", warning_text(prerelease))
    try:
        if version_checks_off(paths):
            # What auto-update recorded before the opt-out is out of date.
            return HealthCheck(NAME, "warn", OFF)
    except ConfigError as e:
        return HealthCheck(NAME, "warn", f"cannot read boxmunge.yml, so auto-update cannot "
                                         f"run: {e}")
    check = _with_blocklisted(paths, _check_updates(paths))
    try:
        notice = _manual_notice(paths)
    except (ManualStateError, TrackStateError) as e:
        return HealthCheck(NAME, "warn",
                           f"{check.detail}; cannot read manual-update state: {e}")
    if notice is None:
        return check
    # The notice is information: it never changes the status.
    return HealthCheck(NAME, check.status, f"{check.detail}; {notice}")


def _with_blocklisted(paths: BoxPaths, check: HealthCheck) -> HealthCheck:
    """``check``, warning too while auto-update skips a release for this
    box's blocklist (boxmunge.blocklisted_update)."""
    installed, _ = parse_version_string(read_installed_version(paths))
    try:
        skipped = blocklisted_warning(paths, installed)
    except BlocklistedStateError as e:
        skipped = f"cannot read blocklisted-update state: {e}"
    if skipped is None:
        return check
    if check.status == "ok":
        return HealthCheck(NAME, "warn", skipped)
    return HealthCheck(NAME, "warn", f"{check.detail}; {skipped}")


def _manual_notice(paths: BoxPaths) -> str | None:
    installed, _ = parse_version_string(read_installed_version(paths))
    track = read_track(paths)
    if track is not None:
        return health_notice(track, installed)
    state = read_manual(paths)
    if state is None:
        return None
    return notice_text(state["version"]) if newer(state["version"], installed) else None


def _check_updates(paths: BoxPaths) -> HealthCheck:
    blocked = _check_blocked(paths)
    try:
        stale = stale_discovery_warning(paths)
    except DiscoveryStateError as e:
        stale = f"cannot read update-discovery state: {e}"
    if stale is None:
        return blocked
    if blocked.status == "ok":
        return HealthCheck(NAME, "warn", stale)
    return HealthCheck(NAME, "warn", f"{blocked.detail}; {stale}")


def _check_blocked(paths: BoxPaths) -> HealthCheck:
    try:
        state = read_blocked_state(paths)
    except BlockedStateError as e:
        return HealthCheck(NAME, "warn", f"cannot read auto-update state: {e}")
    if state is None:
        return HealthCheck(NAME, "ok", "auto-update has not recorded a check yet")
    blocked = state["blocked"]
    if blocked is None or blocked["class"] != "security":
        return HealthCheck(NAME, "ok", f"no security release out of reach (checked {state['checked_at']})")
    installed, _ = parse_version_string(read_installed_version(paths))
    if not newer(blocked["version"], installed):
        return HealthCheck(NAME, "ok", f"{blocked['version']} is installed")
    return HealthCheck(
        NAME, "warn",
        f"Security release {blocked['version']} cannot be installed automatically: "
        f"{describe_reason(blocked, installed)}. Read the release notes, then run `upgrade`")
