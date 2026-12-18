# SPDX-License-Identifier: Apache-2.0
"""Caddy's built-in HTTP metrics, read from its metrics-only unix socket.

boxmunge.caddy_metrics_config turns them on (`metrics { per_host }`) and
serves them on a site bound to a unix socket in Caddy's `caddy_metrics`
volume, never on a TCP port. The volume is the (remapped) Caddy's to write,
so the socket is opened O_PATH|O_NOFOLLOW, must be a socket, and is reached
through /proc/self/fd: a link Caddy left there is never followed.

Only three families are parsed (request durations' buckets and counts by
host and code, response bytes by host); Go's and the process's are skipped
by prefix. Caddy resets every counter on a config reload, and says when it
last reloaded: Scrape.reload carries that, so a reader restarts its baselines.
"""
from __future__ import annotations

import json
import math
import os
import re
import socket
import stat
from dataclasses import dataclass, field
from pathlib import Path

from boxmunge.traffic_shield import NOT_ENABLED, TOO_LARGE, UNEXPECTED, UNREADABLE, Missing

CADDY_CONTAINER = "boxmunge-caddy"            # caddy/compose.yml's container_name
SOCKET_DIR = "/run/boxmunge-metrics"         # the caddy_metrics volume, inside Caddy
SOCKET_NAME = "metrics.sock"
METRICS_HOST = "boxmunge-metrics"             # the metrics site's own name: not traffic
OTHER_HOST = "_other"                         # Caddy's label for a host it does not serve
MAX_BYTES = 4 << 20
TIMEOUT = 2.0
# Caddy's default duration buckets, in seconds; a bucket Caddy adds later is ignored.
BOUNDS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
CLASSES = ("2xx", "3xx", "4xx", "5xx")

_DURATION = "caddy_http_request_duration_seconds_"
_BYTES = "caddy_http_response_size_bytes_sum{"
_RELOAD = "caddy_config_last_reload_success_timestamp_seconds"
_LABEL = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"')


@dataclass
class HostCounters:
    """Cumulative counters of one host since Caddy's last reload."""

    requests: int = 0
    classes: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    bytes_out: int = 0
    buckets: list[int] = field(default_factory=lambda: [0] * len(BOUNDS))


@dataclass
class Scrape:
    reload: float | None
    hosts: dict[str, HostCounters]


def _sample(line: str) -> tuple[str, dict[str, str], float]:
    brace = line.find("{")
    end = line.rfind("}")
    if brace < 0 or end < brace:
        name, _, value = line.partition(" ")
        return name, {}, float(value.split()[0])
    labels = dict(_LABEL.findall(line[brace + 1:end]))
    return line[:brace], labels, float(line[end + 1:].split()[0])


def parse_metrics(text: str) -> Scrape:
    """The per-host counters in Caddy's Prometheus text. ValueError when a
    line of the families read here cannot be parsed."""
    hosts: dict[str, HostCounters] = {}
    reload = None
    for line in text.splitlines():
        if line.startswith(_RELOAD):
            reload = _sample(line)[2]
            continue
        if not (line.startswith(_DURATION) or line.startswith(_BYTES)):
            continue
        name, labels, value = _sample(line)
        host = labels.get("host")
        if host is None:
            raise ValueError(f"no host label (is per_host on?): {line[:120]!r}")
        if host == METRICS_HOST:
            continue
        counters = hosts.setdefault(host, HostCounters())
        if name == "caddy_http_response_size_bytes_sum":
            counters.bytes_out += int(value)
        elif name == _DURATION + "count":
            counters.requests += int(value)
            code = labels.get("code", "")
            if len(code) == 3 and code[0] in "2345":
                counters.classes[int(code[0]) - 2] += int(value)
        elif name == _DURATION + "bucket":
            le = labels.get("le", "")
            bound = math.inf if le == "+Inf" else float(le)
            if bound in BOUNDS:
                counters.buckets[BOUNDS.index(bound)] += int(value)
    return Scrape(reload, hosts)


def socket_path(mounts_json: str) -> Path:
    """The metrics socket's path on the host, from `docker inspect`'s .Mounts.
    LookupError when Caddy has no caddy_metrics volume mounted."""
    for mount in json.loads(mounts_json) or []:
        if mount.get("Destination") == SOCKET_DIR and mount.get("Source"):
            return Path(mount["Source"]) / SOCKET_NAME
    raise LookupError(f"{CADDY_CONTAINER} has nothing mounted at {SOCKET_DIR}")


def locate() -> Path | Missing:
    """One docker inspect of Caddy's mounts."""
    from boxmunge.docker_run import DockerError, run
    try:
        result = run(["docker", "inspect", "--format", "{{json .Mounts}}", CADDY_CONTAINER],
                     capture=True, timeout=15)
        return socket_path(result.stdout)
    except LookupError as e:
        return Missing(NOT_ENABLED, str(e))
    except (DockerError, ValueError) as e:
        return Missing(UNREADABLE, f"docker inspect {CADDY_CONTAINER}: {e}")


def _http_body(raw: bytes) -> str:
    head, sep, body = raw.partition(b"\r\n\r\n")
    status = head.split(b"\r\n", 1)[0].split()
    if not sep or len(status) < 2 or status[1] != b"200":
        raise ValueError(f"metrics site answered {head[:80]!r}")
    if b"transfer-encoding: chunked" in head.lower():
        raise ValueError("metrics site sent a chunked answer to an HTTP/1.0 request")
    return body.decode("utf-8", "replace")


def fetch(path: Path, *, timeout: float = TIMEOUT, limit: int = MAX_BYTES) -> str | Missing:
    """The metrics text, or a Missing saying why not."""
    try:
        fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return Missing(NOT_ENABLED, f"{path} does not exist (Caddyfile without the metrics site?)")
    except OSError as e:
        return Missing(UNREADABLE, f"{path}: {e}")
    try:
        if not stat.S_ISSOCK(os.fstat(fd).st_mode):
            return Missing(UNREADABLE, f"{path} is not a socket")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout)
            conn.connect(f"/proc/self/fd/{fd}")
            conn.sendall(f"GET /metrics HTTP/1.0\r\nHost: {METRICS_HOST}\r\n\r\n".encode())
            chunks, size = [], 0
            while chunk := conn.recv(65536):
                size += len(chunk)
                if size > limit:
                    return Missing(TOO_LARGE, f"{path} answered more than {limit} bytes")
                chunks.append(chunk)
        return _http_body(b"".join(chunks))
    except (OSError, ValueError) as e:
        return Missing(UNREADABLE, f"{path}: {e}")
    finally:
        os.close(fd)


def scrape(path: Path) -> Scrape | Missing:
    text = fetch(path)
    if isinstance(text, Missing):
        return text
    try:
        return parse_metrics(text)
    except ValueError as e:
        return Missing(UNEXPECTED, f"Caddy metrics: {e}")
