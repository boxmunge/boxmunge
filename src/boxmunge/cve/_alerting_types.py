# SPDX-License-Identifier: Apache-2.0
"""Shared types for the CVE alerting subsystem.

Extracted into a tiny module so ``alerting.py`` and the formatter modules
can all import them without circular imports. Public consumers should keep
importing from ``boxmunge.cve.alerting``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, NamedTuple

from boxmunge.cve.policy import FindingDisposition

AlertKind = Literal[
    "quarantine",
    "still_running",
    "informational",
    "suppression_expired",
    "suppression_expiring",
    "suppression_record",
    "kev_stale",
    "kev_waiting",
    "kev_withdrawn",
    "kev_sources_disagree",
    "kev_withdrawal_held",
    "scan_failed",
    "scan_unrecorded",
    "breaker_held",
    "kev_fix_pending",
    "fix_available",
    "kev_at_risk",
    "exploited_listed",
    "hardening_upcoming",
    "awaiting_fix",
    "fix_deadline",
    "quarantine_lifted",
    "scan_digest",
    "autofix_started",
    "autofix_patched",
    "autofix_failed",
    "autofix_digest",
    "autofix_gone",
    "autofix_skipped",
    "autofix_deferred",
]


class Hit(NamedTuple):
    """One finding's disposition and the image it was found in."""

    disposition: FindingDisposition
    image_ref: str


@dataclass(frozen=True)
class Alert:
    """A single notification to send. Pure data — no I/O."""

    kind: AlertKind
    title: str
    body: str
    priority: int  # -1 = quiet (no sound), 0 = normal, 1 = high (bypasses quiet hours)
    # Set on the low-urgency per-project kinds, so the fleet digest can
    # summarise them: the project and the findings the alert lists.
    project: str = ""
    hits: tuple[Hit, ...] = ()
