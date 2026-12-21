# SPDX-License-Identifier: Apache-2.0
"""Test doubles and helpers shared by the action API tests."""
from __future__ import annotations

import json
from typing import Any

from boxmunge.api.audit import AuditLog
from boxmunge.api.invoke import ALL_TIERS, Invoker
from boxmunge.api.principal import Tier
from boxmunge.api.registry import Registry
from boxmunge.paths import BoxPaths


class StubHost:
    """A HostProbe with canned answers; records the log requests it gets."""

    def __init__(self, *, health: dict[str, Any] | None = None,
                 checks: dict[str, dict[str, Any]] | None = None,
                 logs: dict[str, Any] | None = None,
                 caddy_log: str | Exception = "", metrics: Any = None, watcher: Any = None,
                 usage: Any = None, schedule: dict[str, Any] | None = None) -> None:
        self.metrics_sampler = metrics  # a host_metrics Sampler, or None
        self.watcher = watcher  # a traffic_shield Watcher, or None
        self.usage_history = usage  # a host_metrics UsageHistory, or None
        self.usage_kept = self.usage_flushes = 0
        self.schedule_doc = schedule  # schedule.get's answer; the fixture box's when None
        self.health = health or {"healthy": True, "exit_code": 0, "checks": []}
        self.checks = checks or {}
        self.logs = logs or {}
        self.log_calls: list[tuple[str, str | None, int]] = []
        self.caddy_log = caddy_log
        self.caddy_log_calls: list[int] = []

    def health_report(self) -> dict[str, Any]:
        return self.health

    def project_check(self, project: str) -> dict[str, Any]:
        return self.checks[project]

    def container_logs(self, project: str, service: str | None, tail: int) -> str:
        self.log_calls.append((project, service, tail))
        answer = self.logs[project]
        if isinstance(answer, Exception):
            raise answer
        return answer

    def caddy_runtime_log(self, since_minutes: int) -> str:
        self.caddy_log_calls.append(since_minutes)
        if isinstance(self.caddy_log, Exception):
            raise self.caddy_log
        return self.caddy_log

    def metrics(self, *, after: int | None, limit: int | None) -> dict[str, Any]:
        return self.metrics_sampler.snapshot(after=after, limit=limit)

    def keep_metrics(self) -> None:
        if self.metrics_sampler is not None:
            self.metrics_sampler.keep_running()

    def traffic(self) -> dict[str, Any]:
        return self.watcher.traffic()

    def shield(self, *, detail: bool = False) -> dict[str, Any]:
        return self.watcher.shield(detail=detail)

    def schedule(self) -> dict[str, Any]:
        from boxmunge.scheduled_jobs.fixture import schedule
        return schedule() if self.schedule_doc is None else self.schedule_doc

    def usage(self, window: str) -> dict[str, Any]:
        return self.usage_history.report(window)

    def keep_usage(self) -> None:
        self.usage_kept += 1

    def flush_usage(self) -> None:
        self.usage_flushes += 1


def make_invoker(paths: BoxPaths, *, registry: Registry | None = None,
                 host: Any = None, served_tiers: frozenset[Tier] = ALL_TIERS) -> Invoker:
    """An Invoker over *paths*; the full registry unless one is given."""
    if registry is None:
        from boxmunge.api.actions import build_registry
        registry = build_registry()
    return Invoker(registry, paths, host or StubHost(), AuditLog(paths.audit_log, create=True),
                   served_tiers=served_tiers)


def read_audit(paths: BoxPaths) -> list[dict[str, Any]]:
    if not paths.audit_log.exists():
        return []
    return [json.loads(line) for line in paths.audit_log.read_text().splitlines()]


def registry_results(name: str) -> dict | None:
    """The full registry's result schema for *name*, as invoke() resolves it."""
    from boxmunge.api.actions import build_registry
    return {a.name: a.result for a in build_registry().actions()}.get(name)
