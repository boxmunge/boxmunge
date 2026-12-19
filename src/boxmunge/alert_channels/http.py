# SPDX-License-Identifier: Apache-2.0
"""The one POST every alert channel sends with.

`post` judges the URL (urls.url_problem), resolves its host once, judges
every address the answer holds (urls.address_problem) and connects to the
first of them, so a second DNS answer (rebinding) cannot move the request
to an address that was never checked. TLS still verifies the certificate
against, and sends SNI for, the host name. A redirect is never followed:
a 3xx is a failed delivery. The request body is at most 16 KiB and at most
64 KiB of the answer is read, all within the timeout.

A DeliveryError's reason is built from the URL's scheme://host, an HTTP
status and an exception's class name only: never a URL path or query
(webhook and bot URLs carry their token there), an answer's body or an
exception's text (which can quote the request target).
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import time
import urllib.parse
from dataclasses import dataclass
from typing import Mapping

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


def _connection(https: bool, host: str, port: int, pinned: Address,
                timeout: float) -> http.client.HTTPConnection:
    """A connection to `host` whose socket goes to `pinned`. connect()
    opens its socket with _create_connection; HTTPSConnection then wraps it
    with server_hostname=host, so SNI and the certificate check use the name."""
    conn: http.client.HTTPConnection
    if https:
        conn = http.client.HTTPSConnection(host, port, timeout=timeout,
                                           context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)

    def pinned_socket(_address: object, timeout: float, source_address: object = None,
                      ) -> socket.socket:
        return socket.create_connection((str(pinned), port), timeout, source_address)
    conn._create_connection = pinned_socket  # type: ignore[attr-defined]
    return conn


def _read_body(answer: http.client.HTTPResponse, sock: socket.socket | None,
               deadline: float, label: str) -> bytes:
    """At most MAX_RESPONSE bytes of the answer, all by `deadline`: the
    socket timeout bounds each read only, and a server dripping its answer
    would otherwise hold the alert (and the job sending it) far longer."""
    chunks: list[bytes] = []
    size = 0
    while size < MAX_RESPONSE:
        left = deadline - time.monotonic()
        if left <= 0:
            raise DeliveryError(f"{label}: no whole answer within {TIMEOUT} s")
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
    try:
        addresses = _resolve(host, port)
    except (OSError, UnicodeError) as e:
        raise DeliveryError(f"{label}: cannot resolve the host ({type(e).__name__})") from None
    if not addresses:
        raise DeliveryError(f"{label}: the host resolves to no address")
    for ip in addresses:
        wrong = address_problem(ip, allow_private=allow_private, https=https)
        if wrong:
            raise DeliveryError(f"{label}: refused, the host resolves to an address "
                                f"this box does not send to ({wrong})")
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    deadline = time.monotonic() + timeout
    conn = _connection(https, host, port, addresses[0], timeout)
    try:
        conn.request("POST", target, body=body, headers=dict(headers))
        sock = conn.sock
        answer = conn.getresponse()
        status = answer.status
        got = {k.lower(): v for k, v in answer.getheaders()}
        data = _read_body(answer, sock, deadline, label)
    except (OSError, http.client.HTTPException, ssl.SSLError) as e:
        raise DeliveryError(f"{label}: {type(e).__name__}") from None
    finally:
        conn.close()
    if 300 <= status < 400:
        raise DeliveryError(f"{label}: HTTP {status} (a redirect, never followed)")
    return Response(status, got, data)


def retry_after(headers: Mapping[str, str]) -> int:
    """Seconds a 429 asks to wait: Retry-After in seconds, else 60; at most 1 h."""
    raw = headers.get("retry-after", "").strip()
    seconds = int(raw) if raw.isdigit() else RETRY_AFTER_DEFAULT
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
