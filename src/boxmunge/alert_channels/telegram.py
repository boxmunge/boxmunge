# SPDX-License-Identifier: Apache-2.0
"""Telegram: Bot API sendMessage, plain text (no parse_mode, so nothing in
the alert is read as markup). Below normal priority sends silently; high
priority starts "[high]"."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from boxmunge.alert_channels import text
from boxmunge.alert_channels.http import post_accepted

if TYPE_CHECKING:
    from boxmunge.alert_channels import Channel
    from boxmunge.alert_channels.send import Alert

API = "https://api.telegram.org"
TEXT_LIMIT = 4096


def send(channel: Channel, alert: Alert) -> None:
    doc: dict[str, Any] = {"chat_id": channel.fields["chat_id"],
                           "text": text.headed(alert, TEXT_LIMIT, mark_high=True)}
    if alert.priority < 0:
        doc["disable_notification"] = True
    post_accepted(f"{API}/bot{channel.fields['bot_token']}/sendMessage", text.json_body(doc),
                  {"Content-Type": "application/json"}, allow_private=False)
