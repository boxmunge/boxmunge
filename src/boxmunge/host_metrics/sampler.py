# SPDX-License-Identifier: Apache-2.0
"""One sampling thread and one ring buffer per process, however many viewers.

apid calls keep_running() as it starts: the thread then samples every
INTERVAL seconds for the process's life, viewer or not, so the buffer always
holds the last WINDOW seconds and a chart opens full. Elsewhere (a CLI or
one-shot process) the first snapshot() starts the thread and it stops LINGER
seconds after the last snapshot(). Readers never sample: they
copy from the buffer. A restarted run starts an empty buffer (`since` says
when) but keeps counting `seq`, so an `after` cursor stays valid. `seq`
starts at the process's epoch (Unix seconds at start): samples come at most
one per second, so a cursor from an earlier process is always below it. A
reading that fails outright (a bug, not a missing source) is logged, stops
the run and is raised to every reader as SamplerFailed for a backoff:
RESTART_BACKOFF seconds, doubling with each failure in a row up to
MAX_BACKOFF, back to RESTART_BACKOFF after a good reading. A kept-running
sampler then starts a fresh run itself; otherwise the next read does.
"""
from __future__ import annotations

import sys
import threading
import time
import traceback
from collections import deque
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from boxmunge.host_metrics.samples import build_sample

INTERVAL = 2.0
WINDOW = 900.0
LINGER = 900.0
RESTART_BACKOFF = 30.0
MAX_BACKOFF = 600.0


class SamplerFailed(Exception):
    """The sampling thread stopped on an unexpected error."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class Sampler:
    def __init__(self, read: Callable[[], dict[str, Any]], *, interval: float = INTERVAL,
                 window: float = WINDOW, linger: float = LINGER,
                 clock: Callable[[], float] = time.monotonic, wall: Callable[[], str] = _utc_now,
                 on_failure: Callable[[str, float | None], None] | None = None,
                 epoch: int | None = None, backoff: float = RESTART_BACKOFF,
                 max_backoff: float = MAX_BACKOFF) -> None:
        """*on_failure* (message, retry_in) hears of each failed reading:
        retry_in is the seconds until a kept-running sampler retries, or None
        when the run ended and the next read restarts it."""
        self._read, self._clock, self._wall, self._on_failure = read, clock, wall, on_failure
        self.interval, self.window, self._linger = interval, window, linger
        self._samples: deque[dict[str, Any]] = deque(maxlen=round(window / interval))
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_demand = float("-inf")
        self._prev: dict[str, Any] | None = None
        self._seq = int(time.time()) if epoch is None else epoch
        self._backoff, self._max_backoff = backoff, max_backoff
        self._failures = 0
        self._retry_in = backoff
        self._failed_at: float | None = None
        self._since: str | None = None
        self._cpus: int | None = None
        self._failure: str | None = None
        self._kept = False
        self._listener: Callable[[dict[str, Any], dict[str, Any]], None] | None = None
        self.threads_started = 0

    def snapshot(self, *, after: int | None = None, limit: int | None = None) -> dict[str, Any]:
        """The buffered samples with seq above *after*, newest *limit* of them."""
        self._demand()
        with self._lock:
            samples = [s for s in self._samples if after is None or s["seq"] > after]
            since, cpus = self._since, self._cpus
        if limit is not None:
            samples = samples[-limit:] if limit else []
        return {"interval_s": round(self.interval), "window_s": round(self.window),
                "since": since, "cpus": cpus, "samples": samples}

    def keep_running(self) -> None:
        """Sample from now on for the process's life, read or not (apid)."""
        with self._lock:
            self._kept = True
            if self._failed_at is None:
                self._start_locked()

    def listen(self, listener: Callable[[dict[str, Any], dict[str, Any]], None]) -> None:
        """Hand every pair of successive readings (prev, cur) to *listener*,
        on the sampling thread (the usage history). An error it raises fails
        the reading like any other."""
        with self._lock:
            self._listener = listener

    def _demand(self) -> None:
        with self._lock:
            now = self._clock()
            if self._failed_at is not None:
                if now - self._failed_at < self._retry_in:
                    raise SamplerFailed(self._failure)
                self._failed_at = self._failure = None
            self._last_demand = now
            self._start_locked()

    def _start_locked(self) -> None:
        if self._thread is None and not self._stop.is_set():
            self._fresh_locked()
            self._thread = threading.Thread(target=self._run, name="metrics-sampler", daemon=True)
            self.threads_started += 1
            self._thread.start()

    def _fresh_locked(self) -> None:
        self._samples.clear()
        self._prev, self._since = None, self._wall()

    def _run(self) -> None:
        while True:
            started = self._clock()
            try:
                self.tick()
            except Exception as e:  # noqa: BLE001 - reported to the next reader, not swallowed
                if self._failed(f"{type(e).__name__}: {e}"):
                    continue
                return
            with self._lock:
                self._failures = 0
                if not self._kept and self._clock() - self._last_demand > self._linger:
                    self._thread = None
                    return
            if self._stop.wait(max(0.0, self.interval - (self._clock() - started))):
                with self._lock:
                    self._thread = None
                return

    def _failed(self, message: str) -> bool:
        """Record a failed reading. A kept-running sampler waits out the
        backoff and carries on with a fresh run (True); otherwise the thread
        ends (False) and the first read after the backoff starts a new one."""
        with self._lock:
            self._failures += 1
            delay = min(self._backoff * 2 ** (self._failures - 1), self._max_backoff)
            self._failure, self._failed_at, self._retry_in = message, self._clock(), delay
            kept = self._kept
            if not kept:
                self._thread = None
        try:
            if self._on_failure is not None:
                self._on_failure(message, delay if kept else None)
        except Exception:  # noqa: BLE001 - a broken reporter must not end a kept sampler's thread
            print(f"metrics sampler: reporting a failure failed ({message}):", file=sys.stderr)
            traceback.print_exc()
        if not kept:
            return False
        if self._stop.wait(delay):
            with self._lock:
                self._thread = None
            return False
        with self._lock:
            self._failed_at = self._failure = None
            self._fresh_locked()
        return True

    def tick(self) -> None:
        """Take one reading; append a sample once there are two."""
        reading = self._read()
        reading["t"] = self._clock()
        cpu = reading.get("cpu")
        at = self._wall()
        prev, self._prev = self._prev, reading
        if prev is None:
            return
        with self._lock:
            self._seq += 1
            seq = self._seq
        sample = build_sample(prev, reading, seq, at)
        with self._lock:
            if isinstance(cpu, tuple):
                self._cpus = cpu[2]
            self._samples.append(sample)
            listener = self._listener
        if listener is not None:
            listener(prev, reading)

    def stop(self) -> None:
        """Stop the thread for good: permanent, a stopped sampler never samples
        again and snapshot() serves only what it already holds (tests and
        process shutdown)."""
        self._stop.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=5)


_SHARED: dict[Any, Sampler] = {}
_SHARED_LOCK = threading.Lock()


def shared(key: Any, factory: Callable[[], Sampler]) -> Sampler:
    """The process's one sampler for *key* (a box root), made on first use."""
    with _SHARED_LOCK:
        sampler = _SHARED.get(key)
        if sampler is None:
            sampler = _SHARED[key] = factory()
        return sampler
