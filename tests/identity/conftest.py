# SPDX-License-Identifier: Apache-2.0
"""Identity tests talk to the fake IdP, never to systemd: the identity service's
start hook (first ensure) and its stop (last retire) are stubbed here. The tests
of those two (test_service.py) put the real ones back."""
from __future__ import annotations

import pytest

from boxmunge.commands import identity_admin_cmd, identity_ensure

REAL_START_SERVICE = identity_ensure.start_service
REAL_STOP_SERVICE = identity_admin_cmd.stop_service


@pytest.fixture(autouse=True)
def _no_identity_service_units(monkeypatch):
    monkeypatch.setattr(identity_ensure, "start_service", lambda paths: [])
    monkeypatch.setattr(identity_admin_cmd, "stop_service", lambda paths: [])
