# SPDX-License-Identifier: Apache-2.0
"""Docker json-file fixtures: lines as dockerd writes them, and a container
directory under the fake root as `docker inspect` would point at it."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from boxmunge.retention.docker_logs import ContainerLog

CID = "a" * 64
OTHER = "b" * 64
CADDY_ID = "c" * 64
OPTIONS = {"max-size": "50m", "max-file": "5"}


def jline(when: float, msg: str = "GET / from 192.0.2.10", stream: str = "stdout") -> bytes:
    stamp = datetime.fromtimestamp(when, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")
    doc = {"log": msg + "\n", "stream": stream, "time": stamp + "123Z"}
    return json.dumps(doc, separators=(",", ":")).encode() + b"\n"


def caddy_line(when: float, host: str, stream: str = "stdout") -> bytes:
    access = {"level": "info", "msg": "handled request",
              "request": {"remote_ip": "192.0.2.10", "host": host, "uri": "/"}}
    return jline(when, json.dumps(access), stream)


def log_dir(root: Path, cid: str = CID) -> Path:
    return root / "var/lib/docker/containers" / cid


def container(root: Path, segments: dict[str, bytes], *, cid: str = CID, name: str = "web-1",
              project: str | None = "myapp", options: dict | None = None,
              driver: str = "json-file") -> ContainerLog:
    d = log_dir(root, cid)
    d.mkdir(parents=True, exist_ok=True)
    for suffix, data in segments.items():
        (d / f"{cid}-json.log{suffix}").write_bytes(data)
    return ContainerLog(name, driver, f"/var/lib/docker/containers/{cid}/{cid}-json.log", cid,
                        project, dict(OPTIONS if options is None else options))


def seg(root: Path, suffix: str = "", cid: str = CID) -> Path:
    return log_dir(root, cid) / f"{cid}-json.log{suffix}"


def blanked(data: bytes) -> bytes:
    return b"".join(b" " * (len(line) - 1) + b"\n" for line in data.splitlines(keepends=True))
