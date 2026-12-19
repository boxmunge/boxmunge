# SPDX-License-Identifier: Apache-2.0
"""What every channel shows: the cleaned, bounded text of an alert.

What an alert quotes (a container's message, a remote answer) is cleaned
with safe_text, as boxmunge.pushover cleans it: a forged line or a control
character in it would pass for boxmunge's own.
"""
from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from boxmunge.safe_text import MIN_LIMIT, clean, line

if TYPE_CHECKING:
    from boxmunge.alert_channels.send import Alert

TITLE_LIMIT = 250
MESSAGE_BYTES = 12 * 1024
HIGH = "[high] "


def title(alert: Alert, *, mark_high: bool = False) -> str:
    """"[box] title" on one line, "[high] " first when asked and p >= 1."""
    prefix = HIGH if mark_high and alert.priority >= 1 else ""
    return line(f"{prefix}[{alert.box}] {alert.title}", TITLE_LIMIT)


def message(alert: Alert, limit: int) -> str:
    """The alert's body, cleaned and cut to `limit` characters and to
    MESSAGE_BYTES of UTF-8, so a request stays within http.MAX_REQUEST."""
    text = clean(alert.message, limit)
    while len(text.encode("utf-8")) > MESSAGE_BYTES and limit > MIN_LIMIT:
        limit = max(MIN_LIMIT, limit * 3 // 4)
        text = clean(alert.message, limit)
    return text


def headed(alert: Alert, limit: int, *, mark_high: bool) -> str:
    """Title, a blank line, then the message, together at most `limit`."""
    head = title(alert, mark_high=mark_high)
    return f"{head}\n\n{message(alert, limit - len(head) - 2)}"


def json_body(doc: dict[str, Any]) -> bytes:
    return json.dumps(doc, ensure_ascii=False).encode("utf-8")
