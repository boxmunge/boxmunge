# SPDX-License-Identifier: Apache-2.0
"""Read an HTTP response body under a size cap and a total deadline, and run
a whole HTTP exchange under one wall-clock deadline (Deadline).

A socket timeout bounds each read, not the whole body: a server that sends a
byte inside every timeout could hold the reader (as root, often with
upgrade.lock held) for days. read1 does at most one read of the socket, so
the deadline is checked between reads and overrun by one timeout at most.

The status line and headers are read inside urllib's open(), before any body
read, and each redirect repeats that; read_within cannot reach those reads.
Deadline can: every connection its opener makes is tracked from the moment
its socket exists (the TLS handshake included), and when the deadline passes
a watchdog shuts each tracked socket down, so a read blocked in it returns at
once. The exchange then raises ReadDeadline, whatever the half-read response
looked like.
"""
from __future__ import annotations

import socket
import threading
import time
import urllib.request
from typing import Any

_CHUNK = 64 * 1024


class ReadDeadline(TimeoutError):
    """The whole body, or the whole exchange, took longer than its deadline."""


def read_within(resp: Any, max_bytes: int, seconds: float) -> bytes:
    """Up to `max_bytes` of the body (stopping there: a caller that passes
    its limit plus one can tell an oversized body); raises TimeoutError when
    the body takes longer than `seconds` (ReadDeadline)."""
    deadline = time.monotonic() + seconds
    chunks: list[bytes] = []
    size = 0
    while size < max_bytes:
        if time.monotonic() > deadline:
            raise ReadDeadline(f"the response did not finish within {seconds:.0f}s")
        chunk = resp.read1(min(_CHUNK, max_bytes - size))
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks)


class Deadline:
    """One wall-clock limit over every request made through ``opener()``,
    from connect to the last body byte. Use it as a context manager: leaving
    it stops the watchdog and closes the descriptors it kept."""

    def __init__(self, seconds: float) -> None:
        self.seconds = seconds
        self._end = time.monotonic() + seconds
        self._lock = threading.Lock()
        self._socks: list[socket.socket] = []
        self.expired = False
        self._timer = threading.Timer(seconds, self._expire)
        self._timer.daemon = True
        self._timer.start()

    def __enter__(self) -> Deadline:
        return self

    def __exit__(self, *exc: object) -> None:
        # Stopped, and finished if it was running, before anything is closed:
        # it never shuts down a descriptor number reused after the close.
        self._timer.cancel()
        self._timer.join()
        with self._lock:
            socks, self._socks = self._socks, []
        for sock in socks:
            sock.close()

    def remaining(self) -> float:
        return max(0.0, self._end - time.monotonic())

    def _expire(self) -> None:
        with self._lock:
            self.expired = True
            socks = list(self._socks)
        for sock in socks:
            _shut(sock)

    def track(self, sock: socket.socket) -> None:
        """Watch the connection ``sock`` belongs to. A duplicate of it is kept:
        shutting that down ends the connection however the original is
        wrapped (TLS detaches the plain socket it wraps)."""
        dup = sock.dup()
        with self._lock:
            self._socks.append(dup)
            expired = self.expired
        if expired:
            _shut(dup)

    def opener(self, *handlers: urllib.request.BaseHandler) -> urllib.request.OpenerDirector:
        """An opener whose HTTP and HTTPS connections this deadline tracks."""
        return urllib.request.build_opener(_DeadlineHTTP(self), _DeadlineHTTPS(self), *handlers)

    def open(self, opener: urllib.request.OpenerDirector, request: Any, timeout: float) -> Any:
        """``opener.open(request)``, each read also bounded by ``timeout``;
        ReadDeadline if the deadline passed meanwhile."""
        try:
            resp = opener.open(request, timeout=max(0.001, min(timeout, self.remaining())))
        except Exception as e:
            self._raise_if_expired(e)
            raise
        # A connection shut down mid-headers can still parse as a response.
        self._raise_if_expired(None)
        return resp

    def read(self, resp: Any, max_bytes: int) -> bytes:
        """read_within over the time left; ReadDeadline if it passed."""
        try:
            body = read_within(resp, max_bytes, self.remaining())
        except Exception as e:
            self._raise_if_expired(e)
            raise
        self._raise_if_expired(None)
        return body

    def _raise_if_expired(self, cause: BaseException | None) -> None:
        if self.expired or self.remaining() <= 0:
            raise ReadDeadline(
                f"the exchange did not finish within {self.seconds:.0f}s") from cause


def _shut(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass  # already closed by its peer or by its owner: nothing left to stop


def _tracked(http_class: type, deadline: Deadline) -> type:
    class Tracked(http_class):  # type: ignore[misc, valid-type]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            create = self._create_connection

            def create_tracked(*a: Any, **kw: Any) -> socket.socket:
                sock = create(*a, **kw)
                deadline.track(sock)
                return sock
            self._create_connection = create_tracked
    return Tracked


class _DeadlineHTTP(urllib.request.HTTPHandler):
    def __init__(self, deadline: Deadline) -> None:
        super().__init__()
        self._deadline = deadline

    def do_open(self, http_class: type, req: Any, **kwargs: Any) -> Any:
        return super().do_open(_tracked(http_class, self._deadline), req, **kwargs)


class _DeadlineHTTPS(urllib.request.HTTPSHandler):
    def __init__(self, deadline: Deadline) -> None:
        super().__init__()
        self._deadline = deadline

    def do_open(self, http_class: type, req: Any, **kwargs: Any) -> Any:
        return super().do_open(_tracked(http_class, self._deadline), req, **kwargs)
