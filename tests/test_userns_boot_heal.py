# SPDX-License-Identifier: Apache-2.0
"""Boot healing requires durable remapping without consulting Docker."""
from types import SimpleNamespace

import pytest

from boxmunge.commands import ui_app_keys
from boxmunge.userns import offset
from tests.userns_helpers import S, ready_box


@pytest.fixture
def boot_heal(paths, monkeypatch):
    monkeypatch.setattr(ui_app_keys, "os", SimpleNamespace(geteuid=lambda: 0))
    monkeypatch.setattr(ui_app_keys, "ETC", offset.ETC)
    monkeypatch.setattr(offset, "docker_info", lambda: pytest.fail("boot asked Docker"))
    paths.audit_log.touch()
    restored = []
    monkeypatch.setattr(ui_app_keys, "heal", lambda paths, value: restored.append(value))
    return restored


def test_boot_heal_without_a_record_refuses_before_restoring_or_writing(paths, boot_heal):
    before = set(paths.root.rglob("*"))
    with pytest.raises(offset.RemapError, match="This box is not remapped.*userns-migrate"):
        ui_app_keys.run_app_keys(["heal"], paths)
    assert boot_heal == []
    assert set(paths.root.rglob("*")) == before
    assert paths.audit_log.read_bytes() == b""


def test_boot_heal_uses_durable_remap_sources_without_asking_the_daemon(paths, monkeypatch, boot_heal):
    ready_box(paths, monkeypatch)
    monkeypatch.setattr(offset, "docker_info", lambda: pytest.fail("boot asked Docker"))
    ui_app_keys.run_app_keys(["heal"], paths)
    assert boot_heal == [S]


@pytest.mark.parametrize("configured", [None, "default", "another:another"])
def test_boot_heal_refuses_disagreeing_durable_sources(paths, monkeypatch, boot_heal, configured):
    ready_box(paths, monkeypatch)
    monkeypatch.setattr(offset, "docker_info", lambda: pytest.fail("boot asked Docker"))
    monkeypatch.setattr(ui_app_keys, "daemon_json_userns", lambda etc: configured)
    with pytest.raises(offset.RemapError, match="disagrees with its record.*userns check"):
        ui_app_keys.run_app_keys(["heal"], paths)
    assert boot_heal == []
    assert paths.audit_log.read_bytes() == b""



def test_boot_heal_keeps_working_during_remapping_soak(paths, monkeypatch, boot_heal):
    from boxmunge.userns.journal import FORWARD, Journal, save_journal
    ready_box(paths, monkeypatch)
    save_journal(paths, Journal(FORWARD, "applied", S, applied_at="2026-12-10T00:00:00+00:00"))
    monkeypatch.setattr(offset, "docker_info", lambda: pytest.fail("boot asked Docker"))
    ui_app_keys.run_app_keys(["heal"], paths)
    assert boot_heal == [S]
