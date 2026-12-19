# SPDX-License-Identifier: Apache-2.0
"""A generic webhook: JSON {box, title, message, priority, component, time}.

With hmac_secret the request is signed exactly as boxmunge's event
webhooks are (webhooks.signed_headers: Boxmunge-Webhook-Timestamp and
Boxmunge-Webhook-Signature, v1=HMAC-SHA256 over "<timestamp>.<body>").
"""
from __future__ import annotations

import time
from datetime import timezone
from typing import TYPE_CHECKING

from boxmunge.alert_channels import text
from boxmunge.alert_channels.http import post_accepted
from boxmunge.safe_text import line
from boxmunge.webhooks import signed_headers

if TYPE_CHECKING:
    from boxmunge.alert_channels import Channel
    from boxmunge.alert_channels.send import Alert

MESSAGE_LIMIT = 4096


def send(channel: Channel, alert: Alert) -> None:
    fields = channel.fields
    body = text.json_body({
        "box": alert.box,
        "title": line(alert.title, text.TITLE_LIMIT),
        "message": text.message(alert, MESSAGE_LIMIT),
        "priority": alert.priority,
        "component": alert.component,
        "time": alert.time.astimezone(timezone.utc).isoformat(),
    })
    headers = {"Content-Type": "application/json"}
    if "hmac_secret" in fields:
        headers.update(signed_headers(body, fields["hmac_secret"], int(time.time())))
    post_accepted(fields["webhook_url"], body, headers,
                  allow_private=fields.get("allow_private") is True)
