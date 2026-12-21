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

from boxmunge.api.result import ActionError, AppError, ErrorCode
from boxmunge.api.timefmt import format_utc

DATA_TTL = 10.0
CATALOG_TTL = 60.0
MAX_STALE = 300.0
MAX_ENTRIES = 256
# The data entries' app JSON, at most: the least recently used go first.
MAX_BYTES = 16 * 1024 * 1024
# A failed fetch is answered with the same error for this long, so a broken
# app is not asked again by every waiting panel.
ERROR_BACKOFF = 2.0
# A read sharing another's fetch waits at most this long (the relay's own
# timeouts end a fetch well before).
FLIGHT_WAIT = 30.0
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
    __slots__ = ("value", "mono", "wall", "token", "error", "failed", "refreshing", "size")

    def __init__(self, value: dict, mono: float, wall: datetime, token: tuple):
        self.value, self.mono, self.wall, self.token = value, mono, wall, token
        self.error: BaseException | None = None
        self.failed = float("-inf")
        self.refreshing = False
        self.size = _size(value)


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
            job = self.jobs.get()
            try:
                job()
            except BaseException:  # noqa: BLE001 - a job records its own failure; the worker lives on
                pass


def _error_fields(error: ActionError) -> tuple:
    """What a later read needs to raise the same error: never the instance."""
    base = (error.code, error.message, copy.deepcopy(error.details))
    if isinstance(error, AppError):
        return (*base, error.project, error.endpoint)
    return base


def _fresh_error(fields: tuple) -> ActionError:
    code, message, details, *app = fields
    error = AppError(code, *app, message) if app else ActionError(code, message)
    error.details = copy.deepcopy(details)
    return error


def _size(value: Any) -> int:
    return len(value.get("json", "")) if isinstance(value, dict) else 0


def _reason(error: BaseException) -> str:
    """Why a stale value is stale, within the result schema's 512 chars: an
    ActionError's message (what the plugin would see from a direct read),
    otherwise only the error's type, never its text."""
    text = (error.message if isinstance(error, ActionError)
            else f"Refresh failed unexpectedly ({type(error).__name__}).")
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
        self.failures: dict[tuple, tuple[float, tuple]] = {}
        self.bytes = 0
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
                    if not entry.refreshing and self.clock() - entry.failed >= ERROR_BACKOFF:
                        entry.refreshing = True
                        self.refresher.submit(lambda: self._refresh(relay, dict(params), principal, paths, key, entry))
                    return self._render(entry, _reason(entry.error) if entry.error else "refreshing")
                # Past MAX_STALE: no more serving old data; fetch now, so a
                # failing app surfaces its current error.
            failure = self.failures.get(key)
            if failure is not None and self.clock() - failure[0] < ERROR_BACKOFF:
                raise _fresh_error(failure[1])
            flight = self.flights.get(key)
            owner = flight is None
            if owner:
                flight = self.flights[key] = _Flight()
        if not owner:
            if not flight.done.wait(FLIGHT_WAIT):
                raise ActionError(ErrorCode.UNAVAILABLE, "The app is slow to answer this read; try again shortly.")
            if flight.error is not None:
                raise flight.error
            return self._render(flight.entry, None)
        try:
            value = relay.data(params, principal)
            fresh = _Entry(value, self.clock(), self.wall(), current)
            flight.entry = fresh
            with self.lock:
                old = self.entries.pop(key, None)
                self.bytes += fresh.size - (old.size if old is not None else 0)
                self.entries[key] = fresh
                self.failures.pop(key, None)
                while len(self.entries) > self.max_entries or self.bytes > MAX_BYTES and len(self.entries) > 1:
                    self.bytes -= self.entries.popitem(last=False)[1].size
            return self._render(fresh, None)
        except BaseException as exc:
            flight.error = exc  # waiters see the same error; later reads, for ERROR_BACKOFF
            if isinstance(exc, ActionError):   # its fields only; each later read raises its own
                with self.lock:
                    self.failures[key] = (self.clock(), _error_fields(exc))
                    if len(self.failures) > self.max_entries:
                        self.failures.pop(next(iter(self.failures)))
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
        except BaseException as exc:  # noqa: BLE001 - kept as the entry's stale reason
            with self.lock:
                entry.error, entry.failed = exc, self.clock()
            return
        finally:
            with self.lock:
                entry.refreshing = False
        with self.lock:
            size = _size(value)
            if self.entries.get(key) is entry:
                self.bytes += size - entry.size
            entry.value, entry.mono, entry.wall, entry.token = value, self.clock(), self.wall(), before
            entry.error, entry.size = None, size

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
