# SPDX-License-Identifier: Apache-2.0
"""Every source's row, assembled. Read-only; no network."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from boxmunge.paths import BoxPaths
from boxmunge.retention import boxlogs, crowdsec, docker_logs, journal, snapshots
from boxmunge.retention.rows import Report
from boxmunge.retention_config import retention_settings

HOLDS = "holds: none (not available yet)"
NOT_MEASURED = ("fail2ban, auditd, CrowdSec's own logs, btmp/wtmpdb: bounded by Debian "
                "packages; listed in OPERATIONS.md, not measured here yet",)


def collect_report(paths: BoxPaths, config: dict[str, Any], now: datetime | None = None) -> Report:
    """ValueError for a wrong retention setting; DockerError if docker cannot be asked."""
    settings = retention_settings(config)
    log_age = settings.log_max_age
    rows = [*docker_logs.collect(paths, log_age, docker_logs.list_containers()),
            journal.collect(log_age), crowdsec.collect(log_age), boxlogs.collect(paths, log_age),
            *snapshots.collect_local(paths, settings.backup_max_age),
            snapshots.collect_offsite(config.get("backup_remote"), settings.remote_max_age,
                                      settings.remote_lifecycle_external)]
    return Report(now or datetime.now(timezone.utc), log_age, tuple(rows), HOLDS, NOT_MEASURED)
