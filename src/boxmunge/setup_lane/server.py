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
import sys
import time
import traceback
from typing import Any, Callable

from boxmunge.api.schema import obj, validate
from boxmunge.config import ConfigError
from boxmunge.log import log_error
from boxmunge.offsite_remote import RemoteError
from boxmunge.paths import BoxPaths
from boxmunge.settings_files import Busy, Refused, Stale
from boxmunge.setup_lane import MAX_MESSAGE, WORKER_UNIT
from boxmunge.setup_lane.binding import BindingError, bound, digest, strike
from boxmunge.setup_lane.operations import OPERATIONS
from boxmunge.setup_lane.peer import peer_is_worker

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
    why = operation.check(params) if operation.check else None
    if why:
        raise Refusal("refused", f"{operation.name} refused: {why}. Nothing was changed")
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
        # Handlers never put a secret in a message; strike any all the same
        # (an OSError or a library's text could quote one), before the log too.
        params = doc.get("params") if isinstance(doc, dict) else None
        message = strike(e.message, params) if isinstance(params, dict) else e.message
        if e.code != "refused":
            log_error(COMPONENT, f"{doc.get('operation')} did not run: {message}", paths)
        return {"ok": False, "code": e.code, "message": message}


def _read(conn: socket.socket) -> Any:
    """The whole request, within READ_TIMEOUT overall (not per recv)."""
    deadline = time.monotonic() + READ_TIMEOUT
    chunks, size = [], 0
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise Refusal("refused", "the setup request did not arrive in time")
        conn.settimeout(left)
        try:
            chunk = conn.recv(65536)
        except TimeoutError as e:
            raise Refusal("refused", "the setup request did not arrive in time") from e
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
    doc: Any = None
    try:
        if not peer_check(conn):
            reply = {"ok": False, "code": "forbidden",
                     "message": f"only {WORKER_UNIT} may use the setup helper"}
        else:
            try:
                doc = _read(conn)
                reply = answer(paths, doc)
            except Refusal as e:
                reply = {"ok": False, "code": e.code, "message": e.message}
    except Exception as e:   # a bug: said in the journal, with the request's secrets struck
        text = traceback.format_exc()
        params = doc.get("params") if isinstance(doc, dict) else None
        print(strike(text, params) if isinstance(params, dict) else text,
              file=sys.stderr, end="")
        reply = {"ok": False, "code": "failed",
                 "message": f"the setup helper failed ({type(e).__name__}); see its journal: "
                            f"journalctl -u boxmunge-setupd"}
    try:
        conn.settimeout(READ_TIMEOUT)
        conn.sendall(json.dumps(reply).encode())
        conn.shutdown(socket.SHUT_WR)
        _drain(conn)
    except OSError:
        pass   # the worker gave up waiting; what ran is in the oplog


def _drain(conn: socket.socket) -> None:
    """Read and drop what the peer still sends (a request refused unread),
    up to MAX_MESSAGE and READ_TIMEOUT: closing with unread data makes
    Linux reset the connection, and the peer would lose the reply."""
    deadline, size = time.monotonic() + READ_TIMEOUT, 0
    while size <= MAX_MESSAGE and (left := deadline - time.monotonic()) > 0:
        conn.settimeout(left)
        chunk = conn.recv(65536)
        if not chunk:
            return
        size += len(chunk)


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
