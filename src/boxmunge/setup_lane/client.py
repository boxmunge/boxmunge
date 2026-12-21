# SPDX-License-Identifier: Apache-2.0
"""The apid worker's side of the setup lane: one request, one answer."""
from __future__ import annotations

import json
import socket
from typing import Any

from boxmunge.setup_lane import CALL_TIMEOUT, MAX_MESSAGE, SOCKET


class LaneError(Exception):
    """The helper refused or failed; `code` is its code, or "unavailable"."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code, self.message = code, message


UNAVAILABLE = ("The setup helper did not answer, so the change may not have been made. Look "
               "at the settings again before retrying. Over SSH: systemctl status "
               "boxmunge-setupd.socket boxmunge-setupd.service")


def call(operation: str, params: dict[str, Any], binding: dict[str, str], *,
         path: str = SOCKET, timeout: float = CALL_TIMEOUT) -> dict[str, Any]:
    body = json.dumps({"operation": operation, "params": params, "binding": binding}).encode()
    peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        peer.settimeout(timeout)
        peer.connect(path)
        peer.sendall(body)
        peer.shutdown(socket.SHUT_WR)
        chunks, size = [], 0
        while chunk := peer.recv(65536):
            size += len(chunk)
            if size > MAX_MESSAGE:
                raise LaneError("unavailable", "The setup helper's answer is too large.")
            chunks.append(chunk)
        doc = json.loads(b"".join(chunks).decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as e:
        raise LaneError("unavailable", f"{UNAVAILABLE} ({type(e).__name__})") from e
    finally:
        peer.close()
    if not isinstance(doc, dict) or not isinstance(doc.get("ok"), bool):
        raise LaneError("unavailable", UNAVAILABLE)
    if not doc["ok"]:
        raise LaneError(str(doc.get("code", "failed")), str(doc.get("message", "")))
    result = doc.get("result")
    if not isinstance(result, dict):
        raise LaneError("unavailable", UNAVAILABLE)
    return result
