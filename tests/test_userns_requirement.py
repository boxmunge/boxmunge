# SPDX-License-Identifier: Apache-2.0
"""The shared setup gate preserves the soak before any lock or mutation."""
import os
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from boxmunge import app_keys, plugin_store, ui_config, ui_enable
from boxmunge.commands import plugin_cmd, ui_app_keys, ui_cmd
from boxmunge.userns import requirement
from boxmunge.userns.journal import COMMIT_STARTED, FORWARD, Journal, save_journal
from boxmunge.userns.offset import RemapError
from tests.userns_helpers import S, remap_box


def snapshot(paths):
    return {str(path.relative_to(paths.root)): path.read_bytes()
            for path in paths.root.rglob("*") if path.is_file()}


def invoke(operation, paths):
    if operation == "PluginManager.install":
        from boxmunge.plugin_lifecycle import PluginManager
        PluginManager(paths, SimpleNamespace()).install("ghcr.io/example/dashboard", "1.0.0", SimpleNamespace())
    elif operation.startswith("plugin"):
        args = ["install", "ghcr.io/example/dashboard", "--version", "1.0.0",
                "--publisher-issuer", "https://issuer.example.com", "--publisher-subject", "publisher"]
        plugin_cmd.run(args + (["--auth-host", "auth.example.com"] if operation.endswith("auth-host") else []), paths)
    elif operation == "ui setup":
        ui_cmd.run(["setup", "--auth-host", "auth.example.com"], paths)
    elif operation == "ui enable":
        ui_enable.enable(paths, "auth.example.com")
    elif operation == "AppKeys.provision":
        app_keys.AppKeys(paths).provision("myapp", 1000, 1000, S)
    else:
        ui_app_keys.run_app_keys([operation, "myapp", "--uid", "1000", "--gid", "1000"], paths)


@pytest.fixture
def setup_callers(monkeypatch):
    for module in (plugin_cmd, ui_cmd, ui_config, ui_enable, ui_app_keys, app_keys):
        monkeypatch.setattr(module, "os", SimpleNamespace(**{**vars(os), "geteuid": lambda: 0}))
    monkeypatch.setattr(ui_enable, "DASHBOARD_STARTER_PIN", object())
    monkeypatch.setattr(ui_enable, "_auth_host", lambda *a: None)
    monkeypatch.setattr(ui_enable, "_dns", lambda *a: None)
    monkeypatch.setattr(ui_enable, "existing_starter", lambda *a: None)


@pytest.mark.parametrize("operation", ["plugin install", "plugin install --auth-host", "ui setup",
                                       "ui enable", "provision", "rotate", "AppKeys.provision", "PluginManager.install"])
@pytest.mark.parametrize("remapped", [False, True], ids=["unremapped", "soaking"])
def test_new_setup_refuses_before_locks_or_writes(paths, monkeypatch, setup_callers, operation, remapped):
    if remapped:
        remap_box(paths, monkeypatch)
        save_journal(paths, Journal(FORWARD, "applied", S, applied_at="2026-12-10T03:04:05+00:00"))
        monkeypatch.setattr(requirement, "_now", lambda: datetime(2026, 12, 11, tzinfo=timezone.utc))
    paths.audit_log.touch()
    before = snapshot(paths)
    def no_lock(*args, **kwargs):
        pytest.fail("setup reached a lock before refusing")
    for module in (plugin_cmd, ui_enable, ui_app_keys):
        monkeypatch.setattr(module, "root_lock", no_lock)
    monkeypatch.setattr(ui_config, "exclusive_lock", no_lock)
    monkeypatch.setattr("boxmunge.lock_file.root_lock", no_lock)
    monkeypatch.setattr("boxmunge.fileutil.exclusive_lock", no_lock)
    monkeypatch.setattr(app_keys, "project_lock", no_lock)
    with pytest.raises(RemapError) as refused:
        invoke(operation, paths)
    assert ("after 2026-12-12T03:04:05+00:00, automatic" if remapped else "userns-migrate") in str(refused.value)
    assert snapshot(paths) == before


@pytest.mark.parametrize("journal", [None, Journal(FORWARD, "committed", S),
                                     Journal(FORWARD, "committed", S, fresh_install=True)])
def test_shared_gate_accepts_committed_fresh_or_recorded_remap(paths, monkeypatch, journal):
    remap_box(paths, monkeypatch)
    if journal is not None:
        save_journal(paths, journal)
    plugin_store.require_stable_platform(paths)


def test_commit_in_progress_refuses_new_setup(paths, monkeypatch):
    remap_box(paths, monkeypatch)
    save_journal(paths, Journal(FORWARD, "applied", S, items={COMMIT_STARTED: "1"}))
    with pytest.raises(RemapError, match="userns-commit stopped part-way"):
        plugin_store.require_stable_platform(paths)


def test_committed_remap_still_obeys_probation(paths, monkeypatch):
    from boxmunge.upgrade_state import write_probation
    remap_box(paths, monkeypatch)
    save_journal(paths, Journal(FORWARD, "committed", S))
    write_probation(paths, "0.13.0", "blue")
    with pytest.raises(ValueError, match="probation"):
        plugin_store.require_stable_platform(paths)


def test_soak_past_its_deadline_names_the_commit_not_a_past_time(paths, monkeypatch):
    remap_box(paths, monkeypatch)
    save_journal(paths, Journal(FORWARD, "applied", S, applied_at="2026-12-10T03:04:05+00:00"))
    monkeypatch.setattr(requirement, "_now", lambda: datetime(2026, 12, 13, tzinfo=timezone.utc))
    with pytest.raises(RemapError) as refused:
        requirement.require_remap_committed(paths)
    message = str(refused.value)
    assert "after 2026-12-12" not in message
    assert "soak ended at 2026-12-12T03:04:05+00:00" in message
    assert "boxmunge-upgrade userns-commit" in message


def test_refusal_after_a_coverage_restart_names_the_time_health_shows(paths, monkeypatch):
    from datetime import timedelta
    from boxmunge.userns import soak_ledger as ledger
    remap_box(paths, monkeypatch)
    applied = datetime(2026, 12, 10, 3, tzinfo=timezone.utc)
    restarted = applied + timedelta(hours=20)
    save_journal(paths, Journal(FORWARD, "applied", S, applied_at=applied.isoformat()))
    ledger.write_private(paths, ledger.LEDGER, {
        "version": 1, "applied_at": applied.isoformat(), "first_tick": restarted.isoformat(),
        "last_tick": restarted.isoformat(), "max_gap_s": 0, "last_bad": None})
    monkeypatch.setattr(requirement, "_now", lambda: applied + timedelta(hours=30))
    with pytest.raises(RemapError) as refused:
        requirement.require_remap_committed(paths)
    assert f"after {(restarted + timedelta(hours=48)).isoformat()}" in str(refused.value)
