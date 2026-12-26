# SPDX-License-Identifier: Apache-2.0
"""Identity tests talk to the fake IdP, never to systemd or Caddy: the identity
service's start hook (first ensure), its stop (last retire), a retire's journal copy and the auth-host
sites' sync are stubbed here. The tests of those (test_service.py,
test_first_identity_deploy.py) put the real ones back."""
from __future__ import annotations

import pytest

from boxmunge.commands import identity_admin_cmd, identity_ensure
from boxmunge.identity import image_check
from boxmunge.identity.image_pin import IdpPin, load_source

from tests.identity import contract_next

REAL_START_SERVICE = identity_ensure.start_service
REAL_STOP_SERVICE = identity_admin_cmd.stop_service
REAL_SHIP_RETIREMENT = identity_admin_cmd.ship_retirement
REAL_SERVE_AUTH_HOSTS = identity_ensure.serve_auth_hosts
REAL_BOX_PIN = image_check.box_pin


@pytest.fixture(autouse=True)
def _no_identity_service_units(monkeypatch):
    monkeypatch.setattr(identity_ensure, "start_service", lambda paths: [])
    monkeypatch.setattr(identity_admin_cmd, "stop_service", lambda paths: [])
    monkeypatch.setattr(identity_admin_cmd, "ship_retirement", lambda paths: [])
    monkeypatch.setattr(identity_ensure, "serve_auth_hosts", lambda paths, retry="deploy again": None)


@pytest.fixture(autouse=True)
def _release_image_pin(monkeypatch):
    """The release build writes image_pin.json, so a source tree has none: a rendered compose
    file finds the pin a release would carry (its source is image_source.json)."""
    monkeypatch.setattr(image_check, "box_pin",
                        lambda: IdpPin("sha256:" + "4" * 64, load_source(), False))


@pytest.fixture
def contract_28(monkeypatch, tmp_path_factory):
    """The names contract 2.8 adds (contract_next), for as long as the vendored schemas lack them."""
    contract_next.install(monkeypatch, tmp_path_factory.mktemp("schemas"))
    yield
    monkeypatch.undo()
    contract_next.clear()
