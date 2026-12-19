# SPDX-License-Identifier: Apache-2.0
"""Send one alert to channels, and say what happened on each.

`deliver` is what notify and `test-alert` use: every channel at once (a
thread each when there are several), so one alert takes about one
request's timeout however many channels there are. It keeps each
channel's record (status.py): a channel a 429 asked to wait is not called
until then and reports "rate limited until HH:MM UTC" (a failure, so the
caller retries on its next run). Within a process a channel is called no
more often than its service allows (SPACING).

`send_one` sends to one channel and keeps nothing: the settings' test of a
channel before it is saved.
"""
from __future__ import annotations

import importlib
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Sequence

from boxmunge.alert_channels import Channel, status
from boxmunge.alert_channels.http import DeliveryError, RateLimited
from boxmunge.log import log_error
from boxmunge.paths import BoxPaths

# Seconds between two calls of one channel in this process.
SPACING = {"telegram": 1.0, "discord": 2.0, "slack": 1.0}

_spacing_lock = threading.Lock()
_channel_locks: dict[str, threading.Lock] = {}
_last_call: dict[str, float] = {}


@dataclass(frozen=True)
class Alert:
    box: str            # the box's hostname
    title: str          # without the "[box]" prefix; channels add it
    message: str
    priority: int       # Pushover's -2..2
    component: str
    time: datetime      # UTC

    def __post_init__(self) -> None:
        if type(self.priority) is not int or not -2 <= self.priority <= 2:
            raise ValueError("an alert's priority must be an integer from -2 to 2")
        if self.time.tzinfo is None:
            raise ValueError("an alert's time must carry its timezone")


@dataclass(frozen=True)
class Outcome:
    name: str
    type: str
    delivered: bool
    reason: str | None  # why not; never holds a secret


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _sender(kind: str) -> Callable[[Channel, Alert], None]:
    return importlib.import_module(f"boxmunge.alert_channels.{kind}").send


def _call(channel: Channel, alert: Alert) -> None:
    """Send; raises DeliveryError."""
    _sender(channel.type)(channel, alert)


def send_one(channel: Channel, alert: Alert) -> Outcome:
    """Send `alert` to `channel` now; no record kept, no rate limit read."""
    try:
        _call(channel, alert)
    except DeliveryError as e:
        return Outcome(channel.name, channel.type, False, e.reason)
    return Outcome(channel.name, channel.type, True, None)


def _spaced(channel: Channel) -> threading.Lock:
    with _spacing_lock:
        return _channel_locks.setdefault(channel.name, threading.Lock())


def _wait_turn(channel: Channel) -> None:
    gap = SPACING.get(channel.type)
    if gap is None:
        return
    last = _last_call.get(channel.name)
    if last is not None:
        wait = last + gap - time.monotonic()
        if wait > 0:
            time.sleep(wait)
    _last_call[channel.name] = time.monotonic()


def _until(when: datetime) -> str:
    return f"rate limited until {when.astimezone(timezone.utc):%H:%M} UTC"


@dataclass
class _Attempt:
    outcome: Outcome
    unrecorded: str | None = None   # why the record could not be read or written


def _attempt(paths: BoxPaths, channel: Channel, alert: Alert) -> _Attempt:
    problems: list[str] = []
    try:
        prior = status.read(paths, channel.name)
    except status.StatusError as e:
        prior = None
        problems.append(str(e))
    now = _now()
    if prior is not None and prior.retry_after is not None and now < prior.retry_after:
        return _Attempt(Outcome(channel.name, channel.type, False, _until(prior.retry_after)),
                        "; ".join(problems) or None)
    retry_after = None
    with _spaced(channel):
        _wait_turn(channel)
        try:
            _call(channel, alert)
        except RateLimited as e:
            retry_after = _now() + timedelta(seconds=e.retry_after)
            outcome = Outcome(channel.name, channel.type, False,
                              f"{e.reason}; {_until(retry_after)}")
        except DeliveryError as e:
            outcome = Outcome(channel.name, channel.type, False, e.reason)
        else:
            outcome = Outcome(channel.name, channel.type, True, None)
    try:
        status.record(paths, channel.name, at=_now(), ok=outcome.delivered,
                      reason=outcome.reason, retry_after=retry_after)
    except OSError as e:
        problems.append(f"cannot write {status.path(paths, channel.name)} "
                        f"({type(e).__name__}: {e.strerror or 'no detail'})")
    return _Attempt(outcome, "; ".join(problems) or None)


def deliver(paths: BoxPaths, channels: Sequence[Channel], alert: Alert) -> list[Outcome]:
    """Send `alert` to every channel; one Outcome each, in channel order.
    A record that cannot be read or written is logged once for the alert."""
    if len(channels) <= 1:
        attempts = [_attempt(paths, c, alert) for c in channels]
    else:
        with ThreadPoolExecutor(max_workers=len(channels),
                                thread_name_prefix="alert-channel") as pool:
            attempts = list(pool.map(lambda c: _attempt(paths, c, alert), channels))
    unrecorded = [a.unrecorded for a in attempts if a.unrecorded]
    if unrecorded:
        log_error("alerts", "Alert channel status is not being kept, so the "
                  "alert-channel health rows and rate-limit backoff are wrong: "
                  + "; ".join(unrecorded), paths)
    return [a.outcome for a in attempts]
