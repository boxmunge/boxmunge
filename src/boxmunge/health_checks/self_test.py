# SPDX-License-Identifier: Apache-2.0
"""Report an interrupted self-test without triggering probation rollback."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.paths import SELF_TEST_PROJECT

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


def check_self_test(paths: BoxPaths, *, now: datetime | None = None) -> HealthCheck:
    marker = paths.projects / SELF_TEST_PROJECT / ".self-test-canary"
    try:
        modified = datetime.fromtimestamp(marker.stat().st_mtime, timezone.utc)
    except FileNotFoundError:
        return HealthCheck("self-test", "ok", "no marked self-test left over")
    except OSError as e:
        return HealthCheck("self-test", "warn", f"cannot inspect {marker}: {e}")
    if (now or datetime.now(timezone.utc)) - modified > timedelta(minutes=30):
        return HealthCheck("self-test", "warn",
                           "a self-test did not finish; run `boxmunge self-test` to clear it")
    return HealthCheck("self-test", "ok", "self-test started within the last 30 minutes")
