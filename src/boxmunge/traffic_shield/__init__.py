# SPDX-License-Identifier: Apache-2.0
"""Web traffic and the box's defences, at a glance.

caddy_metrics scrapes Caddy's built-in metrics over a unix socket, traffic
turns successive scrapes into 15 min and 24 h windows per host and project,
crowdsec reads CrowdSec's bans and alerts through cscli, passkey_failures
tails the audit log for failed passkey sign-ins, and watcher keeps one
thread per process that does all of it on a timer, never per request.

As in host_metrics, a source that cannot be read is a Missing, never a
zero: its stable `reason` is what plugins see, its `detail` goes only to the
operational log through DailyWarnings.
"""
from __future__ import annotations

from boxmunge.host_metrics import NO_PREVIOUS, UNREADABLE, DailyWarnings, Missing

# The reasons plugins see. Stable: a dashboard may match on them.
NOT_ENABLED = "Caddy metrics not enabled"
NO_CROWDSEC = "CrowdSec not installed"
TOO_LARGE = "source output too large"
UNEXPECTED = "unexpected source format"
PENDING = "first reading pending"
NOT_MAPPED = "hosts not mapped to projects"

__all__ = ["NOT_ENABLED", "NO_CROWDSEC", "TOO_LARGE", "UNEXPECTED", "PENDING", "NOT_MAPPED",
           "NO_PREVIOUS", "UNREADABLE", "DailyWarnings", "Missing"]
