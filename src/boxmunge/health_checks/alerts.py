# SPDX-License-Identifier: Apache-2.0
"""Health checks: can this box alert its operator, and did its channels deliver?

Without a usable alert channel every alert (health failures, quarantines,
failed container updates, blocked security releases, failing OS updates)
is dropped, and ``notify`` logs that only once a day. The `alerts` row is
the persistent signal; one `alert-channel-<name>` row per channel shows
its last attempt (alert_channels.status). Warn, never error: a box
without alerting still runs, and ``health`` exiting 2 during upgrade
probation would roll it back.
"""
from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Callable

from boxmunge import alert_channels
from boxmunge.alert_channels import status
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.config import ConfigError, load_config

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "alerts"
ROW_PREFIX = "alert-channel-"
# Row names must match the upgrade shim's report check ([a-z0-9][a-z0-9-]*),
# which old shims enforce. A channel name already does; an entry with no
# usable name is labelled `alerts.channels[3]`, which becomes
# `alert-channels-3` (no channel name can produce that: the prefix ends "l-").
_INDEXED = re.compile(r"alerts\.channels\[(\d+)\]")
_DROPPED = ("health failures, CVE quarantines, failed container updates, blocked "
            "security releases and failing OS updates go unreported")


def row_name(label: str) -> str:
    """The health row name for a channel name or an entry label."""
    indexed = _INDEXED.fullmatch(label)
    return f"alert-channels-{indexed.group(1)}" if indexed else ROW_PREFIX + label


def _half_pushover(config: dict[str, Any]) -> str:
    """" (pushover.app_token missing)" when the block has one key of two."""
    block = config.get("pushover")
    if not isinstance(block, dict):
        return ""
    missing = [f"pushover.{k}" for k in ("user_key", "app_token") if not block.get(k)]
    return f" ({', '.join(missing)} missing)" if len(missing) == 1 else ""


def _when(status_: status.Status) -> str:
    return f"{status_.at:%Y-%m-%d %H:%M} UTC"


def check_alerts(paths: BoxPaths) -> HealthCheck:
    try:
        # As notify loads it: a wrong value in another setting stops no
        # alert (the `host-config` check lists those).
        config = load_config(paths)
    except ConfigError as e:
        return HealthCheck(NAME, "warn", f"no alert can be sent until this is corrected: {e}")
    usable, broken = alert_channels.channels(config)
    unusable = ""
    if broken:
        unusable = (f"; {len(broken)} channel entr{'y' if len(broken) == 1 else 'ies'} "
                    f"cannot be used: " + "; ".join(f"{label}: {why}" for label, why in broken))
    if not usable:
        return HealthCheck(
            NAME, "warn",
            f"No alert channel is configured{_half_pushover(config)}{unusable}, so nothing "
            f"on this box can alert you: {_DROPPED}. Set user_key and app_token under "
            f"`pushover:`, or add a channel under `alerts.channels`, in "
            f"{paths.config_file}, then run `test-alert`")
    names = ", ".join(c.name for c in usable)
    if broken:
        return HealthCheck(NAME, "warn", f"alerts go to {names}{unusable}. Correct or remove "
                           f"them in {paths.config_file}")
    try:
        last = [status.read(paths, c.name) for c in usable]
    except status.StatusError as e:
        return HealthCheck(NAME, "warn", f"alerts go to {names}, but {e}")
    if all(s is not None and not s.ok for s in last):
        return HealthCheck(NAME, "warn", f"the last alert reached no channel ({names}): "
                           f"see the alert-channel rows, then run `test-alert`")
    count = f"{len(usable)} alert channel{'' if len(usable) == 1 else 's'}"
    return HealthCheck(NAME, "ok", f"{count} configured ({names}; `test-alert` confirms "
                       f"delivery)")


def check_channel(paths: BoxPaths, channel: alert_channels.Channel) -> HealthCheck:
    """A usable channel's row: its last attempt."""
    name = row_name(channel.name)
    last, problem = status.last_attempt(paths, channel.name)
    if problem is not None:
        return HealthCheck(name, "warn", f"{channel.type}: {problem}")
    if last is None:
        return HealthCheck(name, "ok", f"{channel.type}: no alert sent yet (`test-alert` "
                           f"confirms delivery)")
    if last.ok:
        return HealthCheck(name, "ok", f"{channel.type}: last alert delivered {_when(last)}")
    return HealthCheck(name, "warn", f"{channel.type}: last alert not delivered "
                       f"{_when(last)} ({last.reason}); fix it, then run `test-alert`")


def _broken_row(paths: BoxPaths, label: str, problems: list[str],
                used: bool) -> HealthCheck:
    also = "; an earlier entry with this name is used" if used else ""
    return HealthCheck(row_name(label), "warn",
                       f"not used: {'; '.join(problems)}{also}. Correct it in "
                       f"{paths.config_file}")


def channel_checks(paths: BoxPaths) -> list[tuple[str, Callable[[], HealthCheck]]]:
    """(name, check) per usable or broken channel, in config order. []
    when the config cannot be loaded: the `alerts` row reports that."""
    try:
        config = load_config(paths)
    except ConfigError:
        return []
    usable, broken = alert_channels.channels(config)
    problems: dict[str, list[str]] = {}
    for label, why in broken:
        problems.setdefault(label, []).append(why)
    rows: list[tuple[str, Callable[[], HealthCheck]]] = []
    for channel in usable:
        if channel.name in problems:
            found = problems.pop(channel.name)
            rows.append((row_name(channel.name),
                         lambda n=channel.name, p=found: _broken_row(paths, n, p, True)))
        else:
            rows.append((row_name(channel.name),
                         lambda c=channel: check_channel(paths, c)))
    rows += [(row_name(label), lambda n=label, p=found: _broken_row(paths, n, p, False))
             for label, found in problems.items()]
    return rows
