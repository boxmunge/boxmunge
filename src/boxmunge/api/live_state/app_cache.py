# SPDX-License-Identifier: Apache-2.0
"""apid's cache of app data and catalog reads (serving apid only).

An app data read signs and sends a request to the app (~0.6 s, two audit
records). The cache keeps each (principal, project, name, arguments, cursor)
for TTL seconds, then serves the old value marked `stale` while one
background refresh runs. Every entry carries a validity token: jobs/ and
queue/ mtimes, the project's deploy-state mtime and its app event
generation. A finished action, a deploy or an app event changes the token
and the next read refetches synchronously, so nobody sees pre-action data.
Keys include the principal: one caller's value is never served to another.
"""
from __future__ import annotations

import copy
import os
import queue
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any, Callable

from boxmunge.api.result import ActionError
from boxmunge.api.timefmt import format_utc

DATA_TTL = 10.0
CATALOG_TTL = 60.0
MAX_STALE = 300.0
MAX_ENTRIES = 256
REFRESH_WORKERS = 2
_ATTRIBUTE = "_live_app_cache"
_CREATE_LOCK = threading.Lock()


def for_relay(relay: Any) -> "AppCache":
    """The relay's cache, made once (thread-safe)."""
    cache = getattr(relay, _ATTRIBUTE, None)
    if cache is None:
        with _CREATE_LOCK:
            cache = getattr(relay, _ATTRIBUTE, None)
            if cache is None:
                cache = AppCache()
                setattr(relay, _ATTRIBUTE, cache)
    return cache


def _mtime(path: Any) -> Any:
    try:
        return os.stat(path).st_mtime_ns
    except FileNotFoundError:
        return 0  # absent is a stable state; its creation changes the token
    except OSError:
        return object()  # unreadable: never equal, so always refetch


def token(relay: Any, project: str, paths: Any) -> tuple:
    """What must be unchanged for an entry to stay valid."""
    hub = getattr(relay, "_event_hub", None)  # never create the hub to read it
    generation = hub.generation(project) if hub is not None else 0
    return (_mtime(paths.jobs_dir), _mtime(paths.jobs_queue),
            _mtime(paths.project_deploy_state(project)), generation)


class _Entry:
    __slots__ = ("value", "mono", "wall", "token", "error", "refreshing")

    def __init__(self, value: dict, mono: float, wall: datetime, token: tuple):
        self.value, self.mono, self.wall, self.token = value, mono, wall, token
        self.error: BaseException | None = None
        self.refreshing = False


class _Flight:
    def __init__(self) -> None:
        self.done = threading.Event()
        self.entry: _Entry | None = None
        self.error: BaseException | None = None


class _Refresher:
    """At most REFRESH_WORKERS daemon threads, started on first use."""

    def __init__(self) -> None:
        self.jobs: queue.Queue = queue.Queue()
        self.started = 0
        self.lock = threading.Lock()

    def submit(self, job: Callable[[], None]) -> None:
        self.jobs.put(job)
        with self.lock:
            if self.started < REFRESH_WORKERS:
                self.started += 1
                threading.Thread(target=self._work, daemon=True, name="app-cache-refresh").start()

    def _work(self) -> None:
        while True:
            self.jobs.get()()


def _reason(error: BaseException) -> str:
    """Why a stale value is stale, within the result schema's 512 chars."""
    if isinstance(error, ActionError):
        text = error.message
    else:
        text = f"Refresh failed unexpectedly ({type(error).__name__}: {error})."
    return text if len(text) <= 512 else text[:509] + "..."


class AppCache:
    def __init__(self, *, clock: Callable[[], float] = time.monotonic,
                 wall: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
                 data_ttl: float = DATA_TTL, catalog_ttl: float = CATALOG_TTL,
                 max_stale: float = MAX_STALE, max_entries: int = MAX_ENTRIES) -> None:
        self.clock, self.wall = clock, wall
        self.data_ttl, self.catalog_ttl = data_ttl, catalog_ttl
        self.max_stale, self.max_entries = max_stale, max_entries
        self.lock = threading.Lock()
        self.entries: OrderedDict[tuple, _Entry] = OrderedDict()
        self.flights: dict[tuple, _Flight] = {}
        self.catalogs: dict[str, _Entry] = {}
        self.refresher = _Refresher()

    # -- app.data ---------------------------------------------------------

    def data(self, relay: Any, params: dict, principal: Any, paths: Any) -> dict:
        project = params["project"]
        key = (principal.id, project, params["name"], params.get("arguments"), params.get("cursor"))
        current = token(relay, project, paths)
        with self.lock:
            entry = self.entries.get(key)
            if entry is not None and entry.token == current:
                age = self.clock() - entry.mono
                if age < self.data_ttl:
                    self.entries.move_to_end(key)
                    return self._render(entry, None)
                if age < self.max_stale:
                    self.entries.move_to_end(key)
                    if not entry.refreshing:
                        entry.refreshing = True
                        self.refresher.submit(lambda: self._refresh(relay, dict(params), principal, paths, key, entry))
                    return self._render(entry, _reason(entry.error) if entry.error else "refreshing")
                # Past MAX_STALE: no more serving old data; fetch now, so a
                # failing app surfaces its current error.
            flight = self.flights.get(key)
            owner = flight is None
            if owner:
                flight = self.flights[key] = _Flight()
        if not owner:
            flight.done.wait()
            if flight.error is not None:
                raise flight.error
            return self._render(flight.entry, None)
        try:
            value = relay.data(params, principal)
            fresh = _Entry(value, self.clock(), self.wall(), current)
            flight.entry = fresh
            with self.lock:
                self.entries[key] = fresh
                self.entries.move_to_end(key)
                while len(self.entries) > self.max_entries:
                    self.entries.popitem(last=False)
            return self._render(fresh, None)
        except BaseException as exc:
            flight.error = exc  # never cached; waiters see the same error
            raise
        finally:
            with self.lock:
                self.flights.pop(key, None)
            flight.done.set()

    def _refresh(self, relay: Any, params: dict, principal: Any, paths: Any, key: tuple, entry: _Entry) -> None:
        # The token is taken before the read: a change during the read
        # leaves the entry invalid, and the next read refetches.
        try:
            before = token(relay, params["project"], paths)
            value = relay.data(params, principal)
        except Exception as exc:
            with self.lock:
                entry.error, entry.refreshing = exc, False
            return
        with self.lock:
            entry.value, entry.mono, entry.wall, entry.token = value, self.clock(), self.wall(), before
            entry.error, entry.refreshing = None, False

    @staticmethod
    def _render(entry: _Entry, stale: str | None) -> dict:
        return {**copy.deepcopy(entry.value), "fetched_at": format_utc(entry.wall), "stale": stale}

    # -- app.catalog ------------------------------------------------------

    def catalog(self, relay: Any, project: str, paths: Any) -> dict:
        current = token(relay, project, paths)
        with self.lock:
            entry = self.catalogs.get(project)
            if entry is not None and entry.token == current and self.clock() - entry.mono < self.catalog_ttl:
                return copy.deepcopy(entry.value)
        value = relay.catalog(project)  # cheap manifest read; errors are not cached
        with self.lock:
            self.catalogs[project] = _Entry(copy.deepcopy(value), self.clock(), self.wall(), current)
            if len(self.catalogs) > self.max_entries:
                self.catalogs.pop(next(iter(self.catalogs)))
        return value
