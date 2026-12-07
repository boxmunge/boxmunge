# SPDX-License-Identifier: Apache-2.0
"""Every source's row, assembled. Read-only; no network."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from boxmunge.docker_run import DockerError
from boxmunge.holds.report import summary_line
from boxmunge.paths import BoxPaths
from boxmunge.retention import boxlogs, crowdsec, docker_logs, journal, snapshots
from boxmunge.retention.rows import Report, Row
from boxmunge.retention_config import retention_settings

NOT_MEASURED = ("fail2ban, auditd, CrowdSec's own logs, btmp/wtmpdb: bounded by Debian "
                "packages; listed in OPERATIONS.md, not measured here yet",)


def _isolated(source: str, max_age, make):
    """The rows `make()` returns, or one row saying that source could not be read:
    an unexpected failure in one source never takes the others down."""
    try:
        rows = make()
    except Exception as e:   # noqa: BLE001  # a hostile file must not kill the report
        return [Row(source, "-", f"unreadable: {type(e).__name__}", max_age, None,
                    f"cannot read: {type(e).__name__}")]
    return rows if isinstance(rows, list) else [rows]


def _containers():
    try:
        return docker_logs.list_containers(), ""
    except (DockerError, OSError, ValueError, KeyError, TypeError) as e:
        return None, str(e)[-300:] or type(e).__name__


def collect_report(paths: BoxPaths, config: dict[str, Any], now: datetime | None = None) -> Report:
    """ValueError for a wrong retention setting. Any single source that cannot
    be read becomes a row saying so."""
    settings = retention_settings(config)
    log_age, now = settings.log_max_age, now or datetime.now(timezone.utc)
    listed, why = _containers()
    rows = [
        *_isolated("docker logs", log_age, lambda: docker_logs.collect(paths, log_age, listed, error=why)),
        *_isolated("journal", log_age, lambda: journal.collect(log_age)),
        *_isolated("crowdsec alerts", log_age, lambda: crowdsec.collect(log_age)),
        *_isolated("boxmunge.log", log_age, lambda: boxlogs.collect(paths, log_age)),
        *_isolated("local snapshots", settings.backup_max_age,
                   lambda: snapshots.collect_local(paths, settings.backup_max_age, now)),
        *_isolated("off-site snapshots", settings.remote_max_age,
                   lambda: snapshots.collect_offsite(config.get("backup_remote"),
                                                     settings.remote_max_age,
                                                     settings.remote_lifecycle_external)),
    ]
    return Report(now, log_age, tuple(rows), summary_line(paths, now), NOT_MEASURED)
