# SPDX-License-Identifier: Apache-2.0
"""Empty app subscriptions use the fleet wait, not the 20 ms delivery wait."""
import threading
from types import SimpleNamespace

import pytest

from boxmunge.api import sse


@pytest.mark.parametrize("watch", [False, True])
def test_empty_app_subscription_does_not_use_short_delivery_wait(monkeypatch, watch):
    waits, polls = [], []
    stopping = threading.Event()
    def stop_after_wait(delay):
        waits.append(delay)
        stopping.set()
        return False
    monkeypatch.setattr(stopping, "wait", stop_after_wait)
    monkeypatch.setattr(sse, "FLEET_POLL_INTERVAL", 5)
    app = SimpleNamespace(projects=set(), ready=SimpleNamespace(wait=stop_after_wait),
                          poll=lambda: polls.append(True) or [], refresh=lambda: None, close=lambda: None)
    approval_watch = SimpleNamespace(changed=stop_after_wait, close=lambda: None) if watch else None
    stream = sse.EventStream("/v1/events", None, lambda *a: {}, app_events=app, approval_watch=approval_watch)
    list(stream.frames(stopping))
    assert len(waits) == 1
    assert waits[0] >= (.19 if watch else 4.9)
    assert len(polls) <= 2
