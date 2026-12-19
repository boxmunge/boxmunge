# SPDX-License-Identifier: Apache-2.0
"""ntfy: a JSON publish to the server's root (https://docs.ntfy.sh/publish/).

The topic travels in the body, not the URL, and the title as JSON (a
header could not carry non-Latin-1 text). Priority is ntfy's 1..5
(Pushover's -2..2 plus 3). A token, when set, is a Bearer token.
"""
from __future__ import annotations

import urllib.parse
from typing import TYPE_CHECKING

from boxmunge.alert_channels import text
from boxmunge.alert_channels.http import post_accepted

if TYPE_CHECKING:
    from boxmunge.alert_channels import Channel
    from boxmunge.alert_channels.send import Alert

MESSAGE_LIMIT = 4096


def publish_url(server: str) -> str:
    """The server URL's root for a JSON publish: its path with one trailing
    slash, without query or fragment."""
    parts = urllib.parse.urlsplit(server)
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path.rstrip("/") + "/", "", ""))


def send(channel: Channel, alert: Alert) -> None:
    fields = channel.fields
    body = text.json_body({
        "topic": fields["topic"],
        "title": text.title(alert),
        "message": text.message(alert, MESSAGE_LIMIT),
        "priority": alert.priority + 3,
    })
    headers = {"Content-Type": "application/json"}
    if "token" in fields:
        headers["Authorization"] = f"Bearer {fields['token']}"
    post_accepted(publish_url(fields["server"]), body, headers,
                  allow_private=fields.get("allow_private") is True)
