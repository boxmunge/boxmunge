# SPDX-License-Identifier: Apache-2.0
"""Supply-chain record times: timezone-aware in memory, `...Z` on disk.

A record time that is not UTC with a trailing Z is corrupt: the reader
raises rather than guess a zone. The on-disk form is the one the action
API returns (api.timefmt), but this module does not import boxmunge.api:
supply_chain is not an API frontend (tests/api/test_apid.py), and unlike
api.timefmt.format_utc a naive time here is refused, not taken as UTC.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

_STORED = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z")


def utc_aware(moment: object, what: str) -> None:
    """Raise ValueError unless `moment` is a timezone-aware datetime."""
    if not isinstance(moment, datetime) or moment.utcoffset() is None:
        raise ValueError(f"{what} {moment!r} is not a timezone-aware datetime")


def to_z(moment: datetime) -> str:
    utc_aware(moment, "time")
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_z(value: object, where: str) -> datetime:
    """A stored time; ValueError naming `where` for anything but ISO 8601 UTC with Z."""
    if not isinstance(value, str) or not _STORED.fullmatch(value):
        raise ValueError(f"{where} is not an ISO 8601 UTC time ending in Z: {value!r}")
    return datetime.fromisoformat(value[:-1] + "+00:00")
