# SPDX-License-Identifier: Apache-2.0
"""HostProbe for a fixture box: canned Docker and host answers from <root>/dev/."""
from __future__ import annotations

import json
from typing import Any

from boxmunge.api.dev.fixture_projects import DEV_DIR
from boxmunge.docker import DockerError
from boxmunge.paths import BoxPaths


class FixtureHost:
    def __init__(self, paths: BoxPaths) -> None:
        self._paths = paths
        self._dev = paths.root / DEV_DIR

    def metrics(self, *, after: int | None, limit: int | None) -> dict[str, Any]:
        """Synthetic counters through the real sampler, so charts move."""
        from boxmunge.host_metrics.live import fixture_sampler
        return fixture_sampler(self._paths).snapshot(after=after, limit=limit)

    def keep_metrics(self) -> None:
        from boxmunge.host_metrics.live import fixture_sampler
        fixture_sampler(self._paths).keep_running()

    def traffic(self) -> dict[str, Any]:
        """Synthetic Caddy counters through the real watcher."""
        from boxmunge.traffic_shield.watcher import fixture_watcher
        return fixture_watcher(self._paths).traffic()

    def shield(self, *, detail: bool = False) -> dict[str, Any]:
        from boxmunge.traffic_shield.watcher import fixture_watcher
        return fixture_watcher(self._paths).shield(detail=detail)

    def schedule(self) -> dict[str, Any]:
        """Synthetic jobs around now: one running, one failed, the rest due."""
        from boxmunge.scheduled_jobs.fixture import schedule
        return schedule()

    def usage(self, window: str) -> dict[str, Any]:
        """The fixture box's own usage history. A dev apid is the fixture's
        only process, so it is the recorder even before keep_usage."""
        from boxmunge.host_metrics.usage_feed import fixture_usage
        recorder = fixture_usage(self._paths)
        recorder.start()
        return recorder.report(window)

    def keep_usage(self) -> None:
        from boxmunge.host_metrics.live import fixture_sampler
        from boxmunge.host_metrics.usage_feed import fixture_usage, keep_recording
        from boxmunge.traffic_shield.watcher import fixture_watcher
        keep_recording(fixture_usage(self._paths), fixture_sampler(self._paths), fixture_watcher(self._paths))

    def flush_usage(self) -> None:
        from boxmunge.host_metrics.usage_feed import fixture_usage
        fixture_usage(self._paths).flush()

    def health_report(self) -> dict[str, Any]:
        return json.loads((self._dev / "health.json").read_text())

    def health_pass(self, tier: str, *, log=lambda name: True,
                    skip_root: bool) -> list[dict[str, Any]]:
        """The fixture report's checks of one tier (as LiveHost.health_pass).
        A fixture has no root record, so its root checks stay whatever
        `skip_root` says: they stand in for the record's entries."""
        from boxmunge.commands.health_cmd import TIERS, check_tier
        if tier not in TIERS:
            raise ValueError(f"unknown health tier {tier!r}")
        return [check for check in self.health_report()["checks"] if check_tier(check["name"]) == tier]

    def health_assemble(self, checks: list[dict[str, Any]], *, merge_root: bool) -> list[dict[str, Any]]:
        """The fixture report's order; a fixture has no root record."""
        order = {check["name"]: index for index, check in enumerate(self.health_report()["checks"])}
        return [{**check, "root_at": None} for check in sorted(checks, key=lambda c: order.get(c["name"], len(order)))]

    def project_check(self, project: str) -> dict[str, Any]:
        return json.loads((self._dev / "checks" / f"{project}.json").read_text())

    def container_logs(self, project: str, service: str | None, tail: int) -> str:
        project_logs = self._dev / "logs" / project
        files = ([project_logs / f"{service}.log"] if service is not None
                 else sorted(project_logs.glob("*.log")))
        lines = [line for path in files for line in path.read_text().splitlines()]
        return "".join(f"{line}\n" for line in lines[-tail:])

    def caddy_runtime_log(self, since_minutes: int) -> str:
        """As LiveHost: a log that cannot be read is a DockerError."""
        try:
            return (self._dev / "caddy.log").read_text()
        except OSError as e:
            raise DockerError(f"the fixture has no Caddy log: {e}") from e
