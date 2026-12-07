# SPDX-License-Identifier: Apache-2.0
"""The data-retention settings in boxmunge.yml, parsed and checked.

    logging.max_age            box logs (days or weeks)
    backup_max_age             local snapshots
    backup_remote_max_age      off-site snapshots
    backup_remote_lifecycle    only "external": the bucket expires them itself

All are optional; unset (None) leaves today's behaviour. An age is a whole
number of days or weeks, "30d" or "4w", from one day to 3650 days: a bare
number is ambiguous, and hours would promise more than the daily jobs deliver.

No message holds the value: boxmunge.yml carries secrets (see config_values).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

AGE_MUST_BE = "a number of days or weeks such as 30d or 4w, from 1d to 3650d"
MAX_DAYS = 3650
LIFECYCLE_EXTERNAL = "external"
AGE_SETTINGS = ("logging.max_age", "backup_max_age", "backup_remote_max_age")

_AGE = re.compile(r"([1-9][0-9]{0,4})([dw])")


def parse_age(value: Any) -> timedelta:
    """The age `value` names. Raises ValueError for anything but days or
    weeks, from one day to MAX_DAYS (AGE_MUST_BE)."""
    match = _AGE.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ValueError(AGE_MUST_BE)
    age = timedelta(days=int(match[1]) * (7 if match[2] == "w" else 1))
    if age > timedelta(days=MAX_DAYS):
        raise ValueError(AGE_MUST_BE)
    return age


@dataclass(frozen=True)
class RetentionSettings:
    """None means unset: no age limit."""
    log_max_age: timedelta | None
    backup_max_age: timedelta | None
    remote_max_age: timedelta | None
    remote_lifecycle_external: bool


def _lookup(config: dict[str, Any], setting: str) -> Any:
    block, _, key = setting.rpartition(".")
    section = config.get(block, {}) if block else config
    return section.get(key) if isinstance(section, dict) else None


def setting_problems(config: dict[str, Any]) -> list[tuple[str, str]]:
    """(setting, what is wrong) for each retention setting that is wrong,
    including settings that contradict each other. Config has its defaults
    applied (an unset setting is None)."""
    problems: list[tuple[str, str]] = []
    for name in AGE_SETTINGS:
        value = _lookup(config, name)
        if value is None:
            continue
        try:
            parse_age(value)
        except ValueError:
            problems.append((name, f"must be {AGE_MUST_BE}"))
    lifecycle = config.get("backup_remote_lifecycle")
    if lifecycle is not None and lifecycle != LIFECYCLE_EXTERNAL:
        problems.append(("backup_remote_lifecycle",
                         f"must be '{LIFECYCLE_EXTERNAL}' (the only value), or unset"))
    if problems:
        return problems   # a contradiction is judged once each setting is itself valid
    remote = config.get("backup_remote")
    if config.get("backup_remote_max_age") is not None and lifecycle is not None:
        problems.append(("backup_remote_max_age",
                         f"cannot be set together with backup_remote_lifecycle "
                         f"'{LIFECYCLE_EXTERNAL}': boxmunge either expires off-site "
                         f"snapshots or the bucket does, not both"))
    if not remote:
        for name in ("backup_remote_max_age", "backup_remote_lifecycle"):
            if config.get(name) is not None:
                problems.append((name, "needs backup_remote to be set: there is no "
                                       "off-site archive to apply it to"))
    return problems


def retention_settings(config: dict[str, Any]) -> RetentionSettings:
    """The settings, typed. Raises ValueError naming each wrong setting."""
    problems = setting_problems(config)
    if problems:
        raise ValueError("; ".join(f"'{name}' {what}" for name, what in problems))

    def age(name: str) -> timedelta | None:
        value = _lookup(config, name)
        return None if value is None else parse_age(value)
    return RetentionSettings(
        log_max_age=age("logging.max_age"),
        backup_max_age=age("backup_max_age"),
        remote_max_age=age("backup_remote_max_age"),
        remote_lifecycle_external=config.get("backup_remote_lifecycle") == LIFECYCLE_EXTERNAL,
    )
