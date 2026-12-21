# SPDX-License-Identifier: Apache-2.0
"""LiveHost: the HostProbe for a real box, backed by the CLI's own probes."""
from __future__ import annotations

from typing import Any

from boxmunge.paths import BoxPaths


class LiveHost:
    def __init__(self, paths: BoxPaths) -> None:
        self._paths = paths

    def health_report(self) -> dict[str, Any]:
        from boxmunge.commands.health_cmd import collect_health
        return collect_health(self._paths).to_dict()

    def health_pass(self, tier: str, *, log=lambda name: True,
                    skip_root: bool) -> list[dict[str, Any]]:
        """One tier of the health checks (health_cmd.FAST_CHECKS or the rest);
        with `skip_root`, none of the root-only checks (root_health.ROOT_CHECKS)."""
        from boxmunge.commands.health_cmd import run_tier
        return [{"name": c.name, "status": c.status, "detail": c.detail}
                for c in run_tier(self._paths, tier, log=log, skip_root=skip_root)]

    def health_assemble(self, checks: list[dict[str, Any]], *,
                        merge_root: bool) -> list[dict[str, Any]]:
        """*checks* in report order; with `merge_root`, root's record merged
        in whatever this process's uid. Root's entries carry `root_at`, its
        record time."""
        from boxmunge.commands.health_cmd import HealthCheck, assemble
        merged = assemble(self._paths, [HealthCheck(c["name"], c["status"], c["detail"]) for c in checks],
                          merge_root=merge_root)
        return [{"name": c.name, "status": c.status, "detail": c.detail,
                 "root_at": None if at is None else at.isoformat()} for c, at in merged]

    def project_check(self, project: str) -> dict[str, Any]:
        from boxmunge.commands.check import collect_check
        return collect_check(project, self._paths)

    def container_logs(self, project: str, service: str | None, tail: int) -> str:
        """Raises DockerError when docker compose cannot read the logs."""
        from boxmunge.log_merge import compose_logs_merged, format_api
        compose_files = ["compose.yml"]
        if self._paths.project_compose_override(project).exists():
            compose_files.append("compose.boxmunge.yml")
        return format_api(compose_logs_merged(
            self._paths.project_dir(project), service=service, tail=tail,
            compose_files=compose_files, project_name=project,
        ))

    def caddy_runtime_log(self, since_minutes: int) -> str:
        """Raises DockerError when the log cannot be read."""
        from boxmunge.caddy_runtime_log import read_caddy_runtime_log
        return read_caddy_runtime_log(since_minutes)

    def metrics(self, *, after: int | None, limit: int | None) -> dict[str, Any]:
        """The process's shared sampler's buffer (host_metrics.sampler)."""
        from boxmunge.host_metrics.live import live_sampler
        return live_sampler(self._paths).snapshot(after=after, limit=limit)

    def keep_metrics(self) -> None:
        from boxmunge.host_metrics.live import live_sampler
        live_sampler(self._paths).keep_running()

    def traffic(self) -> dict[str, Any]:
        """The process's shared watcher's windows (traffic_shield.watcher)."""
        from boxmunge.traffic_shield.watcher import live_watcher
        return live_watcher(self._paths).traffic()

    def shield(self, *, detail: bool = False) -> dict[str, Any]:
        from boxmunge.traffic_shield.watcher import live_watcher
        return live_watcher(self._paths).shield(detail=detail)

    def schedule(self) -> dict[str, Any]:
        """Root's scheduled jobs record (scheduled_jobs.record); a record that
        cannot be used is logged once a day."""
        from datetime import datetime, timezone

        from boxmunge.scheduled_jobs.record import view
        return view(self._paths, datetime.now(timezone.utc), _schedule_warnings(self._paths).warn)

    def usage(self, window: str) -> dict[str, Any]:
        from boxmunge.host_metrics.usage_feed import live_usage
        return live_usage(self._paths).report(window)

    def keep_usage(self) -> None:
        from boxmunge.host_metrics.live import live_sampler
        from boxmunge.host_metrics.usage_feed import keep_recording, live_usage
        from boxmunge.traffic_shield.watcher import live_watcher
        keep_recording(live_usage(self._paths), live_sampler(self._paths), live_watcher(self._paths))

    def flush_usage(self) -> None:
        from boxmunge.host_metrics.usage_feed import live_usage
        live_usage(self._paths).flush()


def _schedule_warnings(paths: BoxPaths) -> Any:
    """The process's DailyWarnings for the schedule record, made on first use."""
    from boxmunge.host_metrics import DailyWarnings
    from boxmunge.host_metrics.sampler import shared
    from boxmunge.log import log_warning
    return shared(("schedule-warnings", str(paths.root)),
                  lambda: DailyWarnings(lambda message: log_warning("schedule", message, paths)))
