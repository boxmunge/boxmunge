# SPDX-License-Identifier: Apache-2.0
"""The `pushover:` block's channel: boxmunge.pushover, called as notify always called it."""
from __future__ import annotations

from typing import TYPE_CHECKING

from boxmunge.alert_channels.http import DeliveryError
from boxmunge.pushover import send_notification

if TYPE_CHECKING:
    from boxmunge.alert_channels import Channel
    from boxmunge.alert_channels.send import Alert


def send(channel: Channel, alert: Alert) -> None:
    """Raises DeliveryError when Pushover did not accept the alert
    (boxmunge.pushover logs why; its reason is not passed on here)."""
    if not send_notification(channel.fields["user_key"], channel.fields["app_token"],
                             f"[{alert.box}] {alert.title}", alert.message,
                             priority=alert.priority):
        raise DeliveryError("https://api.pushover.net: Pushover request failed")
