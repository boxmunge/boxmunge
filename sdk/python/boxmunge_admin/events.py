# SPDX-License-Identifier: Apache-2.0
"""Encode one JSON event for a verified private admin SSE response."""
import json
import re

SSE_HEADERS = (("Content-Type", "text/event-stream"), ("Cache-Control", "no-store"), ("X-Accel-Buffering", "no"))


def event_bytes(name, value):
    """Yield bytes from WSGI/ASGI; the relay also caps JSON at max_event_bytes (4096 default)."""
    if name in ("dropped", "snapshot") or not isinstance(name, str) or re.fullmatch(r"[a-z][a-z0-9_]{0,62}", name) is None:
        raise ValueError("Event names use lowercase letters, digits and underscores, at most 63 characters.")
    body = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    if len(body) > 16384:
        raise ValueError("Event JSON exceeds 16 KiB. Send a smaller event or fetch paged data.")
    return b"event: " + name.encode("ascii") + b"\ndata: " + body + b"\n\n"
