# SPDX-License-Identifier: Apache-2.0
"""boxmunge-setupd: serve the setup lane's operations to the apid worker.

systemd hands over the listening socket (boxmunge-setupd.socket, Accept=no)
and starts this as root on the first connection. Connections are served one
at a time: a peer that is not the apid worker is refused; the request is one
JSON object, read to EOF (at most MAX_MESSAGE bytes):

    {"operation": "<name>", "params": {...},
     "binding": {"approval": "<sha256>", "config_version": "<sha256>"}}

and the answer one JSON object: {"ok": true, "result": {...}} or
{"ok": false, "code": "refused|stale|busy|failed", "message": "..."}. An
unknown operation, a schema violation or a binding that does not match the
parameters is refused before anything is read or written. After IDLE
seconds without a connection the helper exits; the socket starts it again,
on the release then active.
"""
from __future__ import annotations

import json
import os
import socket
import struct
import sys
import traceback
from pathlib import Path
from typing import Any, Callable

from boxmunge.api.schema import obj, validate
from boxmunge.config import ConfigError
from boxmunge.log import log_error
from boxmunge.offsite_remote import RemoteError
from boxmunge.paths import BoxPaths
from boxmunge.settings_files import Busy, Refused, Stale
from boxmunge.setup_lane import MAX_MESSAGE, WORKER_UNIT
from boxmunge.setup_lane.binding import BindingError, bound, digest
from boxmunge.setup_lane.operations import OPERATIONS

COMPONENT = "setupd"
IDLE = 10
READ_TIMEOUT = 5
_HEX = {"type": "string", "pattern": "[0-9a-f]{64}"}
REQUEST = obj({"operation": {"type": "string", "maxLength": 64},
               "params": {"type": "object"},
               "binding": obj({"approval": _HEX, "config_version": _HEX})})


class Refusal(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code, self.message = code, message


def dispatch(paths: BoxPaths, doc: Any) -> dict[str, Any]:
    """Run one request; raises Refusal. Nothing is touched before every
    check passes, and no message holds a parameter value."""
    if validate(REQUEST, doc):
        raise Refusal("refused", "a setup request is one object with operation, params and "
                                 "binding only")
    operation = OPERATIONS.get(doc["operation"])
    if operation is None:
        raise Refusal("refused", "unknown setup operation; the helper serves only "
                                 + ", ".join(sorted(OPERATIONS)))
    problems = validate(operation.params, doc["params"])
    if problems:
        raise Refusal("refused", f"the parameters of {operation.name} do not match its "
                                 f"schema: {'; '.join(problems[:10])}")
    params, binding = doc["params"], doc["binding"]
    try:
        approved = digest(operation.name, bound(paths, params)) == binding["approval"]
    except BindingError as e:
        raise Refusal("refused", str(e)) from e
    if not approved:
        raise Refusal("refused", "the parameters are not the ones the passkey approved; "
                                 "nothing was changed. Request a fresh approval")
    try:
        result = operation.run(paths, params, binding["config_version"])
    except Stale as e:
        raise Refusal("stale", str(e)) from e
    except Busy as e:
        raise Refusal("busy", str(e)) from e
    except (Refused, RemoteError, ConfigError, ValueError, OSError) as e:
        raise Refusal("failed", str(e)) from e
    return result


def answer(paths: BoxPaths, doc: Any) -> dict[str, Any]:
    try:
        return {"ok": True, "result": dispatch(paths, doc)}
    except Refusal as e:
        if e.code != "refused":
            log_error(COMPONENT, f"{doc.get('operation')} did not run: {e.message}", paths)
        return {"ok": False, "code": e.code, "message": e.message}


def peer_is_worker(conn: socket.socket) -> bool:
    """The peer is root in the apid worker's own systemd unit (cgroup)."""
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    pid, uid, _gid = struct.unpack("3i", creds)
    if uid != 0:
        return False
    try:
        lines = Path(f"/proc/{pid}/cgroup").read_text().splitlines()
    except OSError:
        return False
    return any(line.rsplit("/", 1)[-1] == WORKER_UNIT for line in lines)


def _read(conn: socket.socket) -> Any:
    chunks, size = [], 0
    while True:
        chunk = conn.recv(65536)
        if not chunk:
            break
        size += len(chunk)
        if size > MAX_MESSAGE:
            raise Refusal("refused", "the setup request is too large")
        chunks.append(chunk)
    try:
        return json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise Refusal("refused", "the setup request is not one JSON object") from e


def serve_one(paths: BoxPaths, conn: socket.socket,
              peer_check: Callable[[socket.socket], bool] = peer_is_worker) -> None:
    conn.settimeout(READ_TIMEOUT)
    try:
        if not peer_check(conn):
            reply = {"ok": False, "code": "forbidden",
                     "message": f"only {WORKER_UNIT} may use the setup helper"}
        else:
            try:
                reply = answer(paths, _read(conn))
            except Refusal as e:
                reply = {"ok": False, "code": e.code, "message": e.message}
    except Exception as e:   # a bug: said in the journal, never a parameter value
        traceback.print_exc(file=sys.stderr)
        reply = {"ok": False, "code": "failed",
                 "message": f"the setup helper failed ({type(e).__name__}); see its journal: "
                            f"journalctl -u boxmunge-setupd"}
    try:
        conn.sendall(json.dumps(reply).encode())
    except OSError:
        pass   # the worker gave up waiting; what ran is in the oplog


def serve(paths: BoxPaths, listener: socket.socket, *, idle: float = IDLE,
          peer_check: Callable[[socket.socket], bool] = peer_is_worker) -> None:
    listener.settimeout(idle)
    while True:
        try:
            conn, _ = listener.accept()
        except TimeoutError:
            return
        with conn:
            serve_one(paths, conn, peer_check)


def main() -> None:
    if os.geteuid() != 0:
        sys.exit("ERROR: boxmunge-setupd runs as root, started by boxmunge-setupd.socket")
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        sys.exit("ERROR: boxmunge-setupd needs exactly one socket passed by systemd "
                 "(boxmunge-setupd.socket)")
    serve(BoxPaths(), socket.socket(fileno=3))
