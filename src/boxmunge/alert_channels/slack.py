# SPDX-License-Identifier: Apache-2.0
"""Slack: an incoming-webhook POST. &, < and > are escaped as Slack asks,
so nothing in an alert becomes a link or a <!channel> mention; high
priority starts "[high]"."""
from __future__ import annotations

from typing import TYPE_CHECKING

from boxmunge.alert_channels import text
from boxmunge.alert_channels.http import post_accepted

if TYPE_CHECKING:
    from boxmunge.alert_channels import Channel
    from boxmunge.alert_channels.send import Alert

TEXT_LIMIT = 3000


def escape(value: str) -> str:
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def send(channel: Channel, alert: Alert) -> None:
    doc = {"text": escape(text.headed(alert, TEXT_LIMIT, mark_high=True))}
    post_accepted(channel.fields["webhook_url"], text.json_body(doc),
                  {"Content-Type": "application/json"}, allow_private=False)
