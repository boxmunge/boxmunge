# SPDX-License-Identifier: Apache-2.0
"""Discord: an execute-webhook POST. Mentions are never parsed (an alert
quoting "@everyone" pings no one); below normal priority is a silent
message (flags 4096); high priority starts "[high]"."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from boxmunge.alert_channels import text
from boxmunge.alert_channels.http import post_accepted

if TYPE_CHECKING:
    from boxmunge.alert_channels import Channel
    from boxmunge.alert_channels.send import Alert

CONTENT_LIMIT = 2000
SUPPRESS_NOTIFICATIONS = 4096


def send(channel: Channel, alert: Alert) -> None:
    doc: dict[str, Any] = {"content": text.headed(alert, CONTENT_LIMIT, mark_high=True),
                           "allowed_mentions": {"parse": []}}
    if alert.priority < 0:
        doc["flags"] = SUPPRESS_NOTIFICATIONS
    post_accepted(channel.fields["webhook_url"], text.json_body(doc),
                  {"Content-Type": "application/json"}, allow_private=False)
