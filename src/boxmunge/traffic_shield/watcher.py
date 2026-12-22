# SPDX-License-Identifier: Apache-2.0
"""One watcher thread per process for traffic and shield, however many viewers.

The first read starts the thread. Every STEP seconds it scrapes Caddy; while
a shield read came in the last SHIELD_LINGER seconds it also reads CrowdSec
and the audit log every SHIELD_EVERY seconds (a first shield read wakes it at
once). Caddy keeps no history, so the thread lingers LINGER (24 h) after the
last read to keep the 24 h window whole; then it stops and the next read
starts afresh (`since` says when). An unexpected error (a bug, not a missing
source) is logged, stops the thread and is raised to readers as SamplerFailed
for RESTART_BACKOFF seconds, as for host_metrics. keep_running (the API
worker, for the usage history) keeps it watching for the process's life,
handing each step to a listener, and restarts it afresh after the backoff.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any, Protocol

from boxmunge.host_metrics.sampler import RESTART_BACKOFF, SamplerFailed, shared
from boxmunge.traffic_shield import PENDING, Missing, report
from boxmunge.traffic_shield.caddy_metrics import Scrape
from boxmunge.traffic_shield.traffic import TrafficHistory

STEP = 10.0
LINGER = 86400.0
SHIELD_EVERY = 60.0
SHIELD_LINGER = 900.0
HOSTS_EVERY = 60.0


Unit = tuple[str, str]   # (project, environment)


class Sources(Protocol):
    def scrape(self) -> Scrape | Missing: ...
    def projects(self) -> dict[Unit, list[str]] | Missing: ...
    def platform_hosts(self) -> frozenset[str]: ...
    def shield(self, now: float) -> dict[str, Any]: ...


class Watcher:
    def __init__(self, sources: Sources, *, step: float = STEP, linger: float = LINGER,
                 clock: Callable[[], float] = time.monotonic, wall: Callable[[], float] = time.time,
                 on_failure: Callable[[str], None] | None = None, backoff: float = RESTART_BACKOFF,
                 warn: Callable[[str, str], None] | None = None) -> None:
        self._sources, self._clock, self._wall, self._on_failure = sources, clock, wall, on_failure
        self._warn = warn
        self.step, self._linger, self._backoff = step, linger, backoff
        self._lock = threading.Lock()
        self._stop, self._wake = threading.Event(), threading.Event()
        self._thread: threading.Thread | None = None
        self._history = TrafficHistory()
        self._projects: dict[Unit, list[str]] | Missing = Missing(PENDING)
        self._platform: frozenset[str] = frozenset()
        self._projects_at = float("-inf")
        self._shield: dict[str, Any] | None = None
        self._shield_at = float("-inf")
        self._last_read = self._last_shield_read = float("-inf")
        self._failed_at: float | None = None
        self._failure: str | None = None
        self._kept = False
        self._listener: Callable[[float, dict[str, Any], dict[Unit, list[str]], frozenset[str]], None] | None = None
        self.threads_started = 0

    def traffic(self) -> dict[str, Any]:
        self._demand()
        with self._lock:
            return report.traffic(self._history, self._projects, self._wall(), round(self.step))

    def shield(self, *, detail: bool = False) -> dict[str, Any]:
        self._demand(shield=True)
        with self._lock:
            readings = self._shield
        return report.shield_detail(readings) if detail else report.shield(readings)

    def keep_running(self, listener: Callable[[float, dict[str, Any], dict[Unit, list[str]], frozenset[str]], None]) -> None:
        """Watch for the process's life, read or not, handing *listener*
        (seconds, per-host step, (project, environment) -> hosts, boxmunge's own hosts)
        every step taken while the project map is known, on the watcher thread."""
        with self._lock:
            self._kept, self._listener = True, listener
            if self._failed_at is None:
                self._start_locked()

    def _demand(self, *, shield: bool = False) -> None:
        with self._lock:
            now = self._clock()
            if self._failed_at is not None:
                if now - self._failed_at < self._backoff:
                    raise SamplerFailed(self._failure)
                self._failed_at = self._failure = None
            self._last_read = now
            if shield:
                if now - self._last_shield_read > SHIELD_LINGER:
                    self._wake.set()   # newly watched: read the shield now, not in a minute
                self._last_shield_read = now
            self._start_locked()

    def _start_locked(self) -> None:
        if self._thread is None and not self._stop.is_set():
            self._fresh_locked()
            self._thread = threading.Thread(target=self._run, name="traffic-watcher", daemon=True)
            self.threads_started += 1
            self._thread.start()

    def _fresh_locked(self) -> None:
        self._history = TrafficHistory()
        self._shield, self._shield_at = None, float("-inf")

    def _run(self) -> None:
        while True:
            started = self._clock()
            try:
                self.tick()
            except Exception as e:  # noqa: BLE001 - reported to the next reader, not swallowed
                message = f"{type(e).__name__}: {e}"
                with self._lock:
                    self._failure = message
                    self._failed_at = self._clock()
                    kept = self._kept
                    if not kept:
                        self._thread = None
                if self._on_failure is not None:
                    try:
                        self._on_failure(message)
                    except Exception:  # noqa: BLE001 - readers still get the failure itself
                        pass
                if kept and not self._stop.wait(self._backoff):
                    with self._lock:
                        self._failed_at = self._failure = None
                        self._fresh_locked()
                    continue
                if kept:
                    with self._lock:
                        self._thread = None
                return
            with self._lock:
                if not self._kept and self._clock() - self._last_read > self._linger:
                    self._thread = None
                    return
            self._wake.wait(max(0.0, self.step - (self._clock() - started)))
            self._wake.clear()
            if self._stop.is_set():
                with self._lock:
                    self._thread = None
                return

    def tick(self) -> None:
        """One pass: Caddy always; the project map and the shield when due."""
        now = self._clock()
        scrape = self._sources.scrape()
        at = self._wall()
        projects = platform = None
        if now - self._projects_at >= HOSTS_EVERY:
            projects, platform, self._projects_at = self._sources.projects(), self._sources.platform_hosts(), now
        with self._lock:
            if projects is not None:
                self._projects, self._platform = projects, platform
            mapped, ours = self._projects, self._platform
            # boxmunge's own hosts keep their own row, so they are neither folded nor warned about.
            known = None if isinstance(mapped, Missing) else {h for hosts in mapped.values() for h in hosts} | ours
            folded = self._history.add(scrape, now, at, known=known)
            step, listener = self._history.last_step, self._listener
            watched = now - self._last_shield_read <= SHIELD_LINGER
            due = watched and (self._shield is None or now - self._shield_at >= SHIELD_EVERY)
        if listener is not None and step is not None and not isinstance(mapped, Missing):
            listener(step[0], step[1], mapped, ours)
        if self._warn is not None:
            for host in sorted(folded):
                self._warn(f"traffic host {host}", "counted box-wide only: no project's manifest "
                                                    "lists it (an override's own host?)")
        if due:
            readings = {**self._sources.shield(at), "at": at}
            with self._lock:
                self._shield, self._shield_at = readings, now

    def stop(self) -> None:
        """Stop for good (tests and process shutdown)."""
        self._stop.set()
        self._wake.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=5)


class LiveSources:
    """The box: Caddy's metrics socket, the manifests' hosts, cscli, the audit log and
    root's firewall drop and detail records."""

    def __init__(self, paths: Any, *, warn: Callable[[str, str], None],
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        from boxmunge.traffic_shield.passkey_failures import PasskeyFailures
        self._paths, self._warn = paths, warn
        self._socket: Any = None
        self._located_at = float("-inf")
        self._stale = False
        self._passkeys = PasskeyFailures(paths.audit_log)

    def _checked(self, key: str, value: Any) -> Any:
        if isinstance(value, Missing):
            self._warn(key, value.detail or value.reason)
        return value

    def scrape(self) -> Scrape | Missing:
        from boxmunge.traffic_shield import caddy_metrics
        # One docker inspect to find the socket, again only after a failure
        # (Caddy recreated, say) and at most once a minute.
        now = self._clock()
        if self._socket is None or (self._stale and now - self._located_at >= HOSTS_EVERY):
            self._socket, self._located_at = caddy_metrics.locate(), now
        result = self._socket if isinstance(self._socket, Missing) else caddy_metrics.scrape(self._socket)
        self._stale = isinstance(result, Missing)
        return self._checked("caddy metrics", result)

    def projects(self) -> dict[Unit, list[str]] | Missing:
        """Each registered project's hosts per environment, as domain_index
        knows them: the manifest's, and `staging.<host>` while its staging
        site is up; a plugin's project also has its UI host (the gate, not
        its manifest, routes that). A project whose hosts cannot all be read
        keeps the known ones; the rest count box-wide only."""
        from boxmunge.domain_index import PRODUCTION, normalise, project_domains
        from boxmunge.project_registry import ProjectRegistryError, load_registered_projects
        from boxmunge.traffic_shield import NOT_MAPPED
        try:
            names = sorted(load_registered_projects(self._paths))
        except ProjectRegistryError as e:
            return self._checked("projects", Missing(NOT_MAPPED, str(e)))
        mapped: dict[Unit, list[str]] = {}
        for name in names:
            if not self._paths.project_manifest(name).exists():
                continue
            entry = project_domains(self._paths, name)
            if entry.problem is not None:
                self._warn(f"project {name}", f"hosts unknown: {entry.problem}")
            for domain in entry.domains:
                mapped.setdefault((name, domain.environment), []).append(normalise(domain.name))
        for name, host in self._plugin_hosts().items():
            if name in names:
                mapped.setdefault((name, PRODUCTION), []).append(normalise(host))
        return mapped

    def _plugin_hosts(self) -> dict[str, str]:
        from boxmunge import plugin_store
        from boxmunge.state import StateError
        try:
            return {name: g.host for name, g in plugin_store.installed(self._paths).items() if g.host}
        except StateError as e:
            self._warn("plugin hosts", f"plugin UI hosts unknown, counted box-wide only: {e}")
            return {}

    def platform_hosts(self) -> frozenset[str]:
        """boxmunge's own hosts that belong to no plugin: the sign-in (auth)
        host. Unreadable is said once a day; its traffic then counts as unmatched."""
        from boxmunge import ui_config
        from boxmunge.domain_index import normalise
        from boxmunge.state import StateError
        try:
            if ui_config.configured(self._paths):
                return frozenset({normalise(ui_config.read(self._paths)["auth_host"])})
        except StateError as e:
            self._warn("sign-in host", f"sign-in host unknown, counted box-wide only: {e}")
        return frozenset()

    def shield(self, now: float) -> dict[str, Any]:
        from datetime import datetime, timezone

        from boxmunge.firewall_drops import detail
        from boxmunge.firewall_drops.record import view
        from boxmunge.traffic_shield import crowdsec
        at = datetime.fromtimestamp(now, timezone.utc)
        return {"bans": self._checked("crowdsec decisions", crowdsec.read(crowdsec.DECISIONS)),
                "alerts": self._checked("crowdsec alerts", crowdsec.read(crowdsec.ALERTS)),
                "passkeys": self._checked("passkey failures", self._passkeys.read(now)),
                "firewall": {**view(self._paths, at, self._warn),
                             "detail": detail.view(self._paths, at, self._warn)}}


def live_watcher(paths: Any) -> Watcher:
    from boxmunge.host_metrics import DailyWarnings
    from boxmunge.log import log_error, log_warning
    warnings = DailyWarnings(lambda message: log_warning("traffic", message, paths))

    def failed(message: str) -> None:
        log_error("traffic", f"traffic watcher stopped: {message}", paths)
    return shared(("traffic", str(paths.root)), lambda: Watcher(
        LiveSources(paths, warn=warnings.warn), on_failure=failed, warn=warnings.warn))


def fixture_watcher(paths: Any) -> Watcher:
    from boxmunge.traffic_shield.fixture import FixtureSources
    return shared(("traffic-fixture", str(paths.root)), lambda: Watcher(FixtureSources(paths)))
