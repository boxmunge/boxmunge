# SPDX-License-Identifier: Apache-2.0
"""Plugin and app consumers refuse host identities without a finished remap."""
import re
from types import SimpleNamespace

import pytest

from boxmunge import app_health
from boxmunge.api import root_requests
from boxmunge.app_bridge import AppRelay
from boxmunge.userns import offset
from boxmunge.userns.journal import FORWARD, Journal, save_journal
from tests.userns_helpers import S, ready_box, remap_box


@pytest.fixture(params=["absent", "invalid", "unfinished", "journal_missing"])
def unusable_remap(paths, monkeypatch, request):
    if request.param == "invalid":
        paths.config_file.write_text("userns: {name: boxmunge-remap, offset: 0}\n")
        return "userns must be"
    if request.param == "unfinished":
        ready_box(paths, monkeypatch)
        save_journal(paths, Journal(FORWARD, "switched", S))
        return "forward switched.*userns-migrate"
    if request.param == "journal_missing":
        remap_box(paths, monkeypatch)
        return "completed forward userns migration"
    return "This box is not remapped.*userns-migrate"


def test_root_plugin_requests_refuse_before_reading_grants(paths, monkeypatch, unusable_remap):
    grants = SimpleNamespace(read=lambda: pytest.fail("read plugin grants without a remap"))
    invoker = SimpleNamespace(paths=paths, _authorization=SimpleNamespace(grants=grants))
    service = SimpleNamespace(invoker=invoker)
    with pytest.raises(offset.RemapError, match=unusable_remap):
        root_requests.RootRequests(service).app((123, 62000, 62000))
    assert not paths.audit_log.exists()


def test_admin_health_warns_without_connecting_when_remap_is_unusable(paths, monkeypatch, unusable_remap):
    monkeypatch.setattr(app_health, "os", SimpleNamespace(geteuid=lambda: 0))
    monkeypatch.setattr(app_health, "AppKeys", lambda paths: SimpleNamespace(
        binding=lambda project: {"uid": 1000, "gid": 1000}))
    monkeypatch.setattr(app_health, "connect", lambda *args, **kwargs: pytest.fail("connected without a remap"))
    manifest = {"services": {"web": {"port": 8000}}, "admin": {"service": "web",
        "data": {"stats": {"path": "/admin/stats"}}}}
    result = app_health.listener(paths, "myapp", manifest)
    assert result["status"] == "warning"
    assert re.search(unusable_remap, result["message"])
    assert not paths.audit_log.exists()


def test_app_relay_lazy_offset_refuses_an_unusable_remap(paths, unusable_remap):
    relay = AppRelay(paths, None)
    with pytest.raises(offset.RemapError, match=unusable_remap):
        _ = relay.offset
    assert relay._offset is None
    assert not paths.audit_log.exists()


def test_app_relay_lazy_offset_accepts_a_finished_remap(paths, monkeypatch):
    ready_box(paths, monkeypatch)
    assert AppRelay(paths, None).offset == S

