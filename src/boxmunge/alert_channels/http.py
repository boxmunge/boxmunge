# SPDX-License-Identifier: Apache-2.0
"""The one POST every alert channel sends with.

`post` judges the URL (urls.url_problem), resolves its host once, judges
every address the answer holds (urls.address_problem) and connects to the
first of them, so a second DNS answer (rebinding) cannot move the request
to an address that was never checked. TLS still verifies the certificate
against, and sends SNI for, the host name. A redirect is never followed:
a 3xx is a failed delivery. The request body is at most 16 KiB and at most
64 KiB of the answer is read.

One deadline covers the whole POST: DNS (asked in a helper thread that is
not waited for past it), connect, TLS, the headers and the body. A
watchdog shuts the socket down when it passes (through a duplicate
descriptor: the TLS wrap detaches the original socket object), so a server
that drips its handshake or headers cannot hold a channel, or the alert,
any longer.
`within(seconds)` tightens it for the sends in its block (the setup
helper's test send must finish inside the lane's budget).

A DeliveryError's reason is built from the URL's scheme://host, an HTTP
status and an exception's class name only: never a URL path or query
(webhook and bot URLs carry their token there), an answer's body or an
exception's text (which can quote the request target).
"""
from __future__ import annotations

import http.client
import ipaddress
import os
import socket
import ssl
import threading
import time
import urllib.parse
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Iterator, Mapping

from boxmunge.alert_channels.urls import Address, address_problem, host_label, url_problem

MAX_REQUEST = 16 * 1024
MAX_RESPONSE = 64 * 1024
TIMEOUT = 10
RETRY_AFTER_DEFAULT = 60
RETRY_AFTER_MAX = 3600


class DeliveryError(Exception):
    """An alert was not delivered; `reason` holds no secret."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class RateLimited(DeliveryError):
    """The service answered 429: do not call it for `retry_after` seconds."""

    def __init__(self, reason: str, retry_after: int) -> None:
        super().__init__(reason)
        self.retry_after = retry_after


@dataclass(frozen=True)
class Response:
    status: int
    headers: Mapping[str, str]   # names lower-cased
    body: bytes                  # at most MAX_RESPONSE bytes


_deadline: ContextVar[float | None] = ContextVar("alert_post_deadline", default=None)


@contextmanager
def within(seconds: float) -> Iterator[None]:
    """Every post in the block finishes within `seconds` of its start."""
    token = _deadline.set(time.monotonic() + seconds)
    try:
        yield
    finally:
        _deadline.reset(token)


def _resolve(host: str, port: int) -> list[Address]:
    """Every address `host` resolves to, in the resolver's order."""
    try:
        return [ipaddress.ip_address(host)]
    except ValueError:
        pass
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    found: list[Address] = []
    for info in infos:
        ip = ipaddress.ip_address(str(info[4][0]).split("%", 1)[0])
        if ip not in found:
            found.append(ip)
    return found


# Lookups in flight at once. A lookup given up on keeps its thread until the
# resolver answers, so a hung resolver must not pile threads up without end.
RESOLVER_THREADS = 4
_resolvers = threading.BoundedSemaphore(RESOLVER_THREADS)


def _resolve_by(host: str, port: int, deadline: float, label: str) -> list[Address]:
    """_resolve, given up on at `deadline` (getaddrinfo cannot be
    interrupted; its thread is left to finish on its own, holding one of
    RESOLVER_THREADS slots until it does)."""
    if not _resolvers.acquire(timeout=max(0.0, deadline - time.monotonic())):
        raise DeliveryError(f"{label}: the host name could not be looked up in time "
                            f"({RESOLVER_THREADS} earlier lookups still have no answer)")
    box: dict[str, object] = {}

    def run() -> None:
        try:
            box["found"] = _resolve(host, port)
        except BaseException as e:  # noqa: BLE001 -- handed to the waiting thread
            box["error"] = e
        finally:
            _resolvers.release()
    worker = threading.Thread(target=run, name="alert-dns", daemon=True)
    worker.start()
    worker.join(max(0.0, deadline - time.monotonic()))
    if worker.is_alive():
        raise DeliveryError(f"{label}: the host name did not resolve in time")
    error = box.get("error")
    if error is not None:
        raise DeliveryError(f"{label}: cannot resolve the host ({type(error).__name__})")
    return box["found"]  # type: ignore[return-value]


def _duplicate(sock: socket.socket) -> socket.socket:
    """A second socket object on a duplicate of sock's descriptor."""
    return socket.socket(fileno=os.dup(sock.fileno()))


class _Watchdog:
    """Shuts the connection's socket down at the deadline, whatever step
    the POST is blocked in. It holds a duplicate descriptor of the socket:
    for https, wrapping the socket in TLS detaches the original object, so
    a shutdown through it would reach nothing. shutdown() acts on the
    socket itself, so the duplicate stops the TLS socket's handshake and
    reads as well."""

    def __init__(self, deadline: float) -> None:
        self.fired = False
        self._sock: socket.socket | None = None
        self._lock = threading.Lock()
        self._timer = threading.Timer(max(0.0, deadline - time.monotonic()), self._fire)
        self._timer.daemon = True

    def watch(self, sock: socket.socket) -> None:
        dup = _duplicate(sock)
        with self._lock:
            self._sock = dup
            if self.fired:
                self._shut()

    def _fire(self) -> None:
        with self._lock:
            self.fired = True
            self._shut()

    def _shut(self) -> None:
        if self._sock is not None:
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def __enter__(self) -> "_Watchdog":
        self._timer.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._timer.cancel()
        with self._lock:
            if self._sock is not None:
                self._sock.close()
                self._sock = None


def _connection(https: bool, host: str, port: int, pinned: Address, deadline: float,
                dog: _Watchdog) -> http.client.HTTPConnection:
    """A connection to `host` whose socket goes to `pinned`. connect()
    opens its socket with _create_connection; HTTPSConnection then wraps it
    with server_hostname=host, so SNI and the certificate check use the name."""
    left = max(0.001, deadline - time.monotonic())
    conn: http.client.HTTPConnection
    if https:
        conn = http.client.HTTPSConnection(host, port, timeout=left,
                                           context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(host, port, timeout=left)

    def pinned_socket(_address: object, _timeout: float, source_address: object = None,
                      ) -> socket.socket:
        sock = socket.create_connection((str(pinned), port),
                                        max(0.001, deadline - time.monotonic()), source_address)
        dog.watch(sock)
        return sock
    conn._create_connection = pinned_socket  # type: ignore[attr-defined]
    return conn


def _read_body(answer: http.client.HTTPResponse, sock: socket.socket | None,
               deadline: float, late: str) -> bytes:
    """At most MAX_RESPONSE bytes of the answer, all by `deadline`: the
    socket timeout bounds each read only, and a server dripping its answer
    would otherwise hold the alert (and the job sending it) far longer."""
    chunks: list[bytes] = []
    size = 0
    while size < MAX_RESPONSE:
        left = deadline - time.monotonic()
        if left <= 0:
            raise DeliveryError(late)
        if sock is not None:
            sock.settimeout(left)
        chunk = answer.read1(min(8192, MAX_RESPONSE - size))
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks)


def post(url: str, body: bytes, headers: Mapping[str, str], *, allow_private: bool,
         timeout: float = TIMEOUT) -> Response:
    """POST `body` to `url` (see the module doc). Raises DeliveryError."""
    label = host_label(url)
    if len(body) > MAX_REQUEST:
        raise DeliveryError(f"{label}: the message is over {MAX_REQUEST} bytes, not sent")
    problem = url_problem(url, allow_private=allow_private)
    if problem:
        raise DeliveryError(f"{label}: the channel URL {problem}")
    parts = urllib.parse.urlsplit(url)
    https = parts.scheme == "https"
    host = parts.hostname
    assert host, "url_problem accepted a URL without a host"
    port = parts.port or (443 if https else 80)
    started = time.monotonic()
    deadline = started + timeout
    limit = _deadline.get()
    allowed = timeout
    if limit is not None and limit < deadline:
        # The caller's shorter limit is the real one: say that, not the call timeout.
        deadline, allowed = limit, round(max(0.0, limit - started), 1)
    late = f"{label}: no whole answer within {allowed:g} s"
    addresses = _resolve_by(host, port, deadline, label)
    if not addresses:
        raise DeliveryError(f"{label}: the host resolves to no address")
    for ip in addresses:
        wrong = address_problem(ip, allow_private=allow_private, https=https)
        if wrong:
            raise DeliveryError(f"{label}: refused, the host resolves to an address "
                                f"this box does not send to ({wrong})")
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    with _Watchdog(deadline) as dog:
        conn = _connection(https, host, port, addresses[0], deadline, dog)
        try:
            conn.request("POST", target, body=body, headers=dict(headers))
            sock = conn.sock
            answer = conn.getresponse()
            status = answer.status
            got = {k.lower(): v for k, v in answer.getheaders()}
            data = _read_body(answer, sock, deadline, late)
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as e:
            # Every socket timeout is set to the time left, so a TimeoutError is
            # the deadline too, even when it beats the watchdog's timer.
            if dog.fired or isinstance(e, TimeoutError):
                raise DeliveryError(late) from None
            raise DeliveryError(f"{label}: {type(e).__name__}") from None
        finally:
            conn.close()
    if 300 <= status < 400:
        raise DeliveryError(f"{label}: HTTP {status} (a redirect, never followed)")
    return Response(status, got, data)


def retry_after(headers: Mapping[str, str]) -> int:
    """Seconds a 429 asks to wait: Retry-After in seconds, else 60; at most 1 h."""
    raw = headers.get("retry-after", "").strip()
    seconds = (int(raw) if raw.isascii() and raw.isdecimal() and len(raw) <= 9
               else RETRY_AFTER_DEFAULT)
    return max(1, min(seconds, RETRY_AFTER_MAX))


def post_accepted(url: str, body: bytes, headers: Mapping[str, str], *,
                  allow_private: bool) -> Response:
    """post, and a 2xx answer, or DeliveryError (RateLimited for a 429)."""
    answer = post(url, body, headers, allow_private=allow_private)
    if answer.status == 429:
        raise RateLimited(f"{host_label(url)}: HTTP 429", retry_after(answer.headers))
    if not 200 <= answer.status < 300:
        raise DeliveryError(f"{host_label(url)}: HTTP {answer.status}")
    return answer
