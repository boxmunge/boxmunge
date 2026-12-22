# SPDX-License-Identifier: Apache-2.0
"""What a handler receives besides its parameters.

Handlers read state files through ctx.paths. Facts that need Docker or the
host (health probes, smoke checks, container logs, Caddy's runtime log, live metrics, traffic, shield and usage history) come through ctx.host, a
HostProbe: LiveHost on a real box, FixtureHost in dev mode. ctx.emit is set
only for actions that run as jobs. ctx.after_release is set only by the job
worker: a handler passes it a callable to run once the job's locks are
released.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Protocol

from boxmunge.api.principal import Principal
from boxmunge.api.schema import ResultSchemas
from boxmunge.paths import BoxPaths


class HostProbe(Protocol):
    def health_report(self) -> dict[str, Any]:
        """The platform health report, shaped like `health --json`."""

    def health_pass(self, tier: str, *, log: Callable[[str], bool] = ...,
                    skip_root: bool) -> list[dict[str, Any]]:
        """One health tier's checks ("fast" or "slow"), for the live-state
        collector; with `skip_root`, none of the root-only checks."""

    def health_assemble(self, checks: list[dict[str, Any]], *, merge_root: bool) -> list[dict[str, Any]]:
        """Checks in report order; with `merge_root`, root's record merged in
        (root's entries carry `root_at`)."""

    def project_check(self, project: str) -> dict[str, Any]:
        """One project's smoke check, shaped like `check <project> --json`."""

    def container_logs(self, project: str, service: str | None, tail: int) -> str:
        """The last *tail* lines of the project's container logs."""

    def caddy_runtime_log(self, since_minutes: int) -> str:
        """Caddy's runtime log (JSON lines) of the last *since_minutes*."""

    def metrics(self, *, after: int | None, limit: int | None) -> dict[str, Any]:
        """Live metrics samples, shaped like metrics.get, from one shared sampler."""

    def keep_metrics(self) -> None:
        """Keep the shared sampler running for the process's life (apid)."""

    def traffic(self) -> dict[str, Any]:
        """Web traffic windows, shaped like traffic.get, from one shared watcher."""

    def shield(self, *, detail: bool = False) -> dict[str, Any]:
        """The defences' counts (shield.get), or with *detail* the security view's lists."""

    def schedule(self) -> dict[str, Any]:
        """The scheduled jobs' states (schedule.get), from root's record."""

    def usage(self, window: str) -> dict[str, Any]:
        """Per-project CPU and traffic totals over *window*, shaped like
        usage.get but listing every recorded project, from the usage history."""

    def keep_usage(self) -> None:
        """Record the usage history for the process's life (the API worker alone)."""

    def flush_usage(self) -> None:
        """Write the usage history now, if this process records it (a clean stop)."""


Emit = Callable[[dict[str, Any]], None]
AfterRelease = Callable[[Callable[[], None]], None]


@dataclass(frozen=True)
class ActionContext:
    principal: Principal
    paths: BoxPaths
    host: HostProbe
    # Resolves an action name to its result schema (None if unknown), for
    # checking the results stored in job records.
    result_schemas: ResultSchemas
    emit: Emit | None = None
    after_release: AfterRelease | None = None
    plan: dict[str, Any] | None = None
    app_relay: Any = None
    job_id: str | None = None
    approving_credential: str | None = None
