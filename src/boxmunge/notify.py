# SPDX-License-Identifier: Apache-2.0
"""Operator notifications with every non-delivery surfaced.

An alert goes to every configured channel (alert_channels: the
`pushover:` block and the `alerts.channels` list), in parallel. Alerts are
the operator's out-of-band signal, so one that was not delivered must
never look as if it was. ``notify`` returns True when at least one channel
delivered it, and logs why otherwise:

- config unreadable or missing: error (alerting is broken for the box);
- an entry that cannot be used (a malformed ``pushover`` block, a broken
  list entry): error naming it, on every alert; the other channels still
  send;
- no channel configured: warning, at most once a day. Callers retry an
  undelivered alert on every run (check-all every five minutes), so logging
  each one buried the log in identical lines. The persistent signal is the
  ``alerts`` health check, which warns for as long as no channel is set;
- a channel failed: error, every time, naming the channel, its type and
  the reason (built from host, HTTP status and exception class only).

Callers that track "alert sent" state record it only on True, so an
undelivered alert is retried on their next run.

Every title starts with ``[<hostname>]`` so an operator with several boxes
knows which one is talking. Callers pass the title without it.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from boxmunge import alert_channels
from boxmunge.alert_channels.send import Alert, deliver
from boxmunge.config import ConfigError, load_config
from boxmunge.fileutil import atomic_write_text
from boxmunge.log import log_error, log_warning
from boxmunge.paths import BoxPaths
from boxmunge.fs_nofollow import read_text_nofollow_or_none

UNCONFIGURED_LOG_INTERVAL = timedelta(hours=24)


def pushover_credentials(config: dict[str, Any]) -> tuple[str, str]:
    """(user_key, app_token) from a loaded config; empty when not set.

    Raises ConfigError when ``pushover`` is not a mapping.
    """
    block = config.get("pushover") or {}
    if not isinstance(block, dict):
        raise ConfigError("'pushover' in boxmunge.yml must be a mapping with "
                          "user_key and app_token")
    return str(block.get("user_key") or ""), str(block.get("app_token") or "")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _unconfigured_logged_recently(paths: BoxPaths, now: datetime) -> bool:
    path = paths.alerts_unconfigured_state
    try:
        raw = read_text_nofollow_or_none(path)
        if raw is None:
            return False
        logged_at = datetime.fromisoformat(json.loads(raw)["logged_at"])
        if logged_at.tzinfo is None:
            raise ValueError("logged_at has no timezone")
    except (OSError, UnicodeDecodeError, ValueError, KeyError, TypeError) as e:
        log_error("alerts", f"{path} is unreadable ({e}); replacing it", paths)
        return False
    return now - logged_at < UNCONFIGURED_LOG_INTERVAL


def _log_unconfigured(paths: BoxPaths, component: str, title: str,
                      project: str | None) -> None:
    now = _now()
    if _unconfigured_logged_recently(paths, now):
        return
    log_warning(
        component,
        f"Alert not sent ({title}): no alert channel is configured (set "
        f"pushover.user_key and pushover.app_token, or add an entry under "
        f"alerts.channels, in boxmunge.yml). Unsent alerts are logged once a day; "
        f"the `alerts` health check reports this until it is fixed",
        paths, project=project,
    )
    try:
        atomic_write_text(paths.alerts_unconfigured_state,
                          json.dumps({"logged_at": now.isoformat()}) + "\n")
    except OSError as e:
        log_error("alerts", f"Cannot record {paths.alerts_unconfigured_state} ({e}); "
                  f"the line above will repeat on every unsent alert", paths)


def notify(
    paths: BoxPaths,
    title: str,
    body: str,
    *,
    component: str,
    project: str | None = None,
    priority: int = 0,
) -> bool:
    """Send an alert to every channel. True if at least one delivered it."""
    try:
        # Not strict: an alert goes out whatever another setting holds,
        # and to whichever channels can be used.
        config = load_config(paths)
    except ConfigError as e:
        log_error(component, f"Alert not sent ({title}): cannot load config: {e}",
                  paths, project=project)
        return False
    usable, broken = alert_channels.channels(config)
    for label, problem in broken:
        log_error(component, f"Alert channel {label} in boxmunge.yml is not used "
                  f"({title}): {problem}", paths, project=project)
    if not usable:
        _log_unconfigured(paths, component, title, project)
        return False
    alert = Alert(box=str(config["hostname"]), title=title, message=body, priority=priority,
                  component=component, time=_now())
    outcomes = deliver(paths, usable, alert)
    for o in outcomes:
        if not o.delivered:
            log_error(component, f"Alert not sent ({title}) to {o.name} ({o.type}): {o.reason}",
                      paths, project=project)
    return any(o.delivered for o in outcomes)
