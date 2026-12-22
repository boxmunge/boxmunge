# SPDX-License-Identifier: Apache-2.0
"""Identity tests talk to the fake IdP, never to systemd or Caddy: the identity
service's start hook (first ensure), its stop (last retire) and the auth-host
sites' sync are stubbed here. The tests of those (test_service.py,
test_first_identity_deploy.py) put the real ones back."""
from __future__ import annotations

import pytest

from boxmunge.commands import identity_admin_cmd, identity_ensure

REAL_START_SERVICE = identity_ensure.start_service
REAL_STOP_SERVICE = identity_admin_cmd.stop_service
REAL_SERVE_AUTH_HOSTS = identity_ensure.serve_auth_hosts


@pytest.fixture(autouse=True)
def _no_identity_service_units(monkeypatch):
    monkeypatch.setattr(identity_ensure, "start_service", lambda paths: [])
    monkeypatch.setattr(identity_admin_cmd, "stop_service", lambda paths: [])
    monkeypatch.setattr(identity_ensure, "serve_auth_hosts", lambda paths, retry="deploy again": None)
