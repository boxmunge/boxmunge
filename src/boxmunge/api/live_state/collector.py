# SPDX-License-Identifier: Apache-2.0
"""LiveState: the one collector of status, health and jobs per served box.

Demand-driven like the metrics sampler: the first read or subscription
starts one thread; it stops LINGER seconds after the last read once no
event stream is subscribed. Each section is stored as JSON bytes, so every
reader parses its own copy and per-caller filtering (plugin_scope, applied
by invoke) can never touch another caller's view. `version` bumps when a
section's content or its stale state changes; streams wait on it.

Refresh rules (see the design note for why):
  jobs    stat token every TICK, reload on change, safety reload SAFETY
  status  stat token every STATUS_EVERY, reload on change, safety SAFETY
  health  fast tier every FAST_EVERY; slow tier every SLOW_EVERY on its own
          thread, and once EVENT_DELAY after a jobs/status change (at most
          every EVENT_GAP). Root-only results come in at every assemble.
A loader that raises keeps the last value, marked stale with the reason.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from boxmunge.api.live_state import sources
from boxmunge.api.live_state.health import HealthTiers, stale_reason
from boxmunge.paths import BoxPaths

TICK = 1.0
STATUS_EVERY = 2.0
SAFETY = 30.0
FAST_EVERY = 5.0
SLOW_EVERY = 60.0
EVENT_DELAY = 2.0
EVENT_GAP = 20.0
LINGER = 120.0
FIRST_WAIT = 30.0
# A read that restarted the idle collector waits this long for a pass, so
# it gets current data rather than the last run's, flagged stale.
RESTART_WAIT = 2.0
FRESH_REUSE = 10.0
FRESH_WAIT = 30.0
# A slow pass running longer than this is abandoned: health reads as stale
# with the reason, and no new slow pass starts until it returns.
SLOW_DEADLINE = 180.0
# A section not confirmed for this long reads as stale, even if the thread died.
STALE_AFTER = {"jobs": 3 * TICK + 5, "status": 3 * STATUS_EVERY + 5}
HEALTH_STALE_AFTER = {"fast": 3 * FAST_EVERY + 5, "slow": 3 * SLOW_EVERY + 5}
SECTIONS = ("status", "health", "jobs")


class Unavailable(Exception):
    """A section has never been collected; the message says why."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _seconds(value: float) -> str:
    return f"{int(value)} s" if value < 120 else f"{int(value // 60)} min"


class _Section:
    def __init__(self) -> None:
        self.raw: bytes | None = None
        self.digest: str | None = None
        self.confirmed: float | None = None   # monotonic: last load or unchanged token
        self.confirmed_wall: str | None = None
        self.error: str | None = None
        self.token: Any = None
        self.loaded: float | None = None


class LiveState:
    def __init__(self, paths: BoxPaths, host: Any, result_schemas: Any, *,
                 clock: Callable[[], float] = time.monotonic, wall: Callable[[], str] = _utc_now,
                 linger: float = LINGER, tick: float = TICK,
                 log: Callable[[str], None] | None = None) -> None:
        self.paths, self._host, self._schemas = paths, host, result_schemas
        self._clock, self._wall, self._linger, self._tick = clock, wall, linger, tick
        self._log = log or (lambda message: _log_error(paths, message))
        self._cond = threading.Condition()
        self._sections = {name: _Section() for name in SECTIONS}
        self._health = HealthTiers(host, paths)
        self._stopping = threading.Event()
        self._thread: threading.Thread | None = None
        self._slow: threading.Thread | None = None
        self._slow_overdue = False
        self._last_demand = float("-inf")
        self._run_started = float("-inf")   # a restarted run re-checks everything at once
        self._subscribers = 0
        self._slow_due = 0.0
        self._last_slow = float("-inf")
        self._fresh_lock = threading.Lock()
        self._fresh_at = float("-inf")
        self._logged: set[str] = set()
        self.version = 0
        self.threads_started = 0
        self.loads = {"status": 0, "jobs": 0, "fast": 0, "slow": 0}

    # --- readers -------------------------------------------------------

    def read(self, name: str, *, wait: float = FIRST_WAIT) -> dict[str, Any]:
        """The section's value (a fresh copy) with `collected_at` and `stale`.
        A section never collected waits up to *wait* for the first pass."""
        restarted = self._demand()
        section = self._sections[name]
        with self._cond:
            self._cond.wait_for(lambda: section.raw is not None or section.error is not None
                                or self._stopping.is_set(), wait)
            if restarted is not None and section.raw is not None:
                self._cond.wait_for(lambda: self._confirmed_since(name, restarted)
                                    or self._stopping.is_set(), RESTART_WAIT)
            raw, error, wall = section.raw, section.error, section.confirmed_wall
        if raw is None:
            raise Unavailable(error or f"The box's {name} is still being collected; retry in a moment.")
        value = json.loads(raw)
        value["collected_at"] = wall
        value["stale"] = self._stale(name)
        return value

    def _confirmed_since(self, name: str, moment: float) -> bool:
        if name == "health":
            return (self._health.ran_at["fast"] or float("-inf")) >= moment
        confirmed = self._sections[name].confirmed
        return confirmed is not None and confirmed >= moment

    def ready(self, name: str) -> bool:
        return self._sections[name].raw is not None

    def subscribe(self) -> "Subscription":
        with self._cond:
            self._subscribers += 1
        self._demand()
        return Subscription(self)

    def changed(self, seen: int, timeout: float) -> int:
        """The version, after waiting up to *timeout* for it to pass *seen*."""
        with self._cond:
            self._cond.wait_for(lambda: self.version != seen or self._stopping.is_set(), max(0.0, timeout))
            return self.version

    def fresh_health(self) -> dict[str, Any]:
        """A full live health run now (shared by concurrent callers, reused
        when one finished under FRESH_REUSE seconds ago), stored as current."""
        if not self._fresh_lock.acquire(timeout=FRESH_WAIT):
            answer = self.read("health")
            answer["stale"] = answer["stale"] or "A full health run is still going; this is the last collected answer."
            return answer
        try:
            if self._clock() - self._fresh_at >= FRESH_REUSE:
                for tier in ("fast", "slow"):
                    self._run_tier(tier)
                self._fresh_at = self._clock()
        finally:
            self._fresh_lock.release()
        return self.read("health")

    def _stale(self, name: str) -> str | None:
        section, now = self._sections[name], self._clock()
        if section.error is not None:
            return f"Not refreshed: {section.error}"
        if name == "health" and self._slow_overdue:
            return (f"The slow health checks have not finished in {int(SLOW_DEADLINE)} s; one of "
                    "them is stuck. Run `health` over SSH to see which.")
        if name == "health":
            return stale_reason(self._health.ran_at, HEALTH_STALE_AFTER, now, _seconds)
        if section.confirmed is not None and now - section.confirmed > STALE_AFTER[name]:
            return f"Not refreshed for {_seconds(now - section.confirmed)}."
        return None

    # --- the thread ------------------------------------------------------

    def _demand(self) -> float | None:
        """Note the demand; start the thread if it is not running and return
        when it started (None when it was already running)."""
        with self._cond:
            self._last_demand = self._clock()
            if self._thread is None and not self._stopping.is_set():
                self._thread = threading.Thread(target=self._run, name="live-state", daemon=True)
                self.threads_started += 1
                self._run_started = self._last_demand
                self._thread.start()
                return self._last_demand
            return None

    def _idle(self) -> bool:
        return self._subscribers == 0 and self._clock() - self._last_demand > self._linger

    def _run(self) -> None:
        while not self._stopping.is_set():
            with self._cond:
                if self._idle():
                    self._thread = None
                    return
            self.step()
            self._stopping.wait(self._tick)
        with self._cond:
            self._thread = None

    def step(self) -> None:
        """One tick: reload what changed, run what is due (tests call this)."""
        now = self._clock()
        jobs = self._sections["jobs"]
        jobs_moved = jobs.loaded is not None and sources.jobs_token(self.paths) != jobs.token
        changed = self._refresh("jobs", sources.jobs_token(self.paths), now)
        if jobs_moved or self._due_token("status", now):
            # A finished job may have changed any project file: re-read status now.
            changed |= self._refresh("status", sources.status_token(self.paths), now, force=jobs_moved)
        self._watch_slow(now)
        if changed and self._health.ready and not self._slow_due and now - self._last_slow >= EVENT_GAP:
            self._slow_due = now + EVENT_DELAY
        fast_at = self._health.ran_at["fast"]
        if fast_at is None or now - fast_at >= FAST_EVERY or fast_at < self._run_started:
            self._run_tier("fast")
        slow_at = self._health.ran_at["slow"]
        if slow_at is None or now - slow_at >= SLOW_EVERY or 0 < self._slow_due <= now:
            self._start_slow()

    def _due_token(self, name: str, now: float) -> bool:
        section = self._sections[name]
        return (section.confirmed is None or now - section.confirmed >= STATUS_EVERY
                or section.confirmed < self._run_started or section.error is not None)

    def _refresh(self, name: str, token: Any, now: float, *, force: bool = False) -> bool:
        """Reload *name* when forced, its token changed or SAFETY passed;
        True when its content changed (not on the first load)."""
        section = self._sections[name]
        if (not force and section.loaded is not None and token == section.token
                and now - section.loaded < SAFETY):
            self._confirm(section, now)
            return False
        try:
            value = (sources.load_jobs(self.paths, self._host, self._schemas) if name == "jobs"
                     else sources.load_status(self.paths))
        except Exception as e:  # noqa: BLE001 - shown to readers as stale, and logged
            section.token, section.loaded = token, now   # retried on a change or after SAFETY
            return self._failed(name, section, f"{type(e).__name__}: {e}")
        self.loads[name] += 1
        first = section.raw is None
        section.token, section.loaded = token, now
        return self._store(name, section, value, now) and not first

    def _confirm(self, section: _Section, now: float) -> None:
        section.confirmed, section.confirmed_wall = now, self._wall()

    def _store(self, name: str, section: _Section, value: dict[str, Any], now: float) -> bool:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        digest = hashlib.sha256(raw).hexdigest() if name != "health" else _health_digest(value)
        with self._cond:
            changed = digest != section.digest or section.error is not None
            section.raw, section.digest, section.error = raw, digest, None
            self._confirm(section, now)
            if changed:
                self.version += 1
                self._cond.notify_all()
        return changed

    def _failed(self, name: str, section: _Section, reason: str) -> bool:
        if reason not in self._logged:
            self._logged.add(reason)
            self._log(f"live state: collecting {name} failed: {reason}")
        with self._cond:
            if section.error != reason:
                section.error = reason
                self.version += 1
                self._cond.notify_all()
        return False

    def _run_tier(self, tier: str) -> None:
        section = self._sections["health"]
        try:
            self._health.run(tier, now=self._clock(), wall=self._wall())
            self.loads[tier] += 1
            if self._health.ready:
                self._store("health", section, self._health.answer(), self._clock())
        except Exception as e:  # noqa: BLE001 - shown to readers as stale, and logged
            self._failed("health", section, f"{type(e).__name__}: {e}")

    def _watch_slow(self, now: float) -> None:
        """A slow pass past SLOW_DEADLINE (a hung check): health reads stale
        with the reason until it returns; no second pass piles up behind it."""
        if self._slow is None or self._slow_overdue or now - self._last_slow <= SLOW_DEADLINE:
            return
        self._log(f"live state: the slow health checks have run over {int(SLOW_DEADLINE)} s")
        with self._cond:
            self._slow_overdue = True
            self.version += 1
            self._cond.notify_all()

    def _start_slow(self) -> None:
        with self._cond:
            if self._slow is not None or self._stopping.is_set():
                return
            self._slow_due, self._last_slow = 0.0, self._clock()
            self._slow = threading.Thread(target=self._slow_pass, name="live-state-slow", daemon=True)
            self._slow.start()

    def _slow_pass(self) -> None:
        try:
            self._run_tier("slow")
        finally:
            with self._cond:
                self._slow, self._slow_overdue = None, False

    def stop(self) -> None:
        """Stop for good (server shutdown, tests): readers stop waiting."""
        self._stopping.set()
        with self._cond:
            self._cond.notify_all()
            threads = [t for t in (self._thread, self._slow) if t is not None]
        for thread in threads:
            if thread is not threading.current_thread():
                thread.join(timeout=5)

    @property
    def running(self) -> bool:
        return self._thread is not None


class Subscription:
    """An event stream's hold on the collector: it runs while any is open."""

    def __init__(self, state: LiveState) -> None:
        self._state = state

    def close(self) -> None:
        state, self._state = self._state, None
        if state is not None:
            with state._cond:
                state._subscribers -= 1
                state._last_demand = state._clock()


def _health_digest(value: dict[str, Any]) -> str:
    """Content without ages: a re-run that finds the same pushes nothing."""
    checks = [{k: v for k, v in check.items() if k != "checked_at"} for check in value["checks"]]
    return hashlib.sha256(json.dumps({**value, "checks": checks}, sort_keys=True).encode()).hexdigest()


def _log_error(paths: BoxPaths, message: str) -> None:
    from boxmunge.log import log_error
    log_error("api", message, paths)
