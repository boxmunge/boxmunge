# SPDX-License-Identifier: Apache-2.0
"""`upgrade --apply` (an upgrade's, or a rollback's re-apply) brings the
auth-host sites to the applied release's form, and never fails over them."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from boxmunge import platform_services
from boxmunge.commands import upgrade_cmd
from boxmunge.commands.upgrade_steps import ManifestMigration, Regeneration, Restart
from boxmunge.docker import CaddyConfigRejected
from boxmunge.identity import auth_sites, realms
from boxmunge.paths import BoxPaths
from boxmunge.platform_services import restart as restart_services
from boxmunge.upgrade_exclusions import Exclusions
from tests.identity.test_first_identity_deploy import caddy  # noqa: F401 (fixture)

HOST = "auth.example.com"
CURRENT = auth_sites.generate([HOST])
# The form before front's requests were filtered to its own cookies.
OLD = "".join(line for line in CURRENT.splitlines(keepends=True) if "header_up Cookie" not in line)


@pytest.fixture
def alerts(monkeypatch):
    sent = []
    monkeypatch.setattr("boxmunge.notify.notify", lambda paths, title, text, **kw: sent.append((title, text)))
    return sent


@pytest.fixture
def box(tmp_path, monkeypatch, caddy, alerts):  # noqa: F811
    paths = BoxPaths(tmp_path)
    paths.state.mkdir(parents=True, exist_ok=True)
    paths.config.mkdir(parents=True, exist_ok=True)
    for name, result in (("_migrate_regenerate_reload", (ManifestMigration(), Regeneration(), Exclusions())),
                         ("_restart", Restart()), ("_finish", 0), ("_adopt_snapshots", None),
                         ("_apply_log_bounds", None), ("_update_dashboard", None)):
        monkeypatch.setattr(upgrade_cmd, name, lambda *a, result=result: result)
    monkeypatch.setattr("boxmunge.plugin_grant_migration.upgrade_access", lambda *a: None)
    monkeypatch.setattr("boxmunge.plugin_store.heal_installed", lambda *a, **kw: None)
    monkeypatch.setattr(platform_services, "restart", restart_services)
    monkeypatch.setattr(platform_services, "_systemctl", lambda *a: SimpleNamespace(returncode=0, stdout=""))
    monkeypatch.setattr(platform_services.gate_start, "recreate", lambda paths: None)
    monkeypatch.setattr(platform_services, "_apply_identity_pin", lambda p: None)
    return paths


def _realm(paths, state="ready"):
    data = realms.empty()
    data["realms"]["shop"] = {**realms.new_entry(f"01hz{0:022d}", HOST, 1), "state": state}
    realms.save(paths, data)


def _apply(paths) -> int:
    return upgrade_cmd._run_apply(paths, "0.14.0", "0.14.1")


def test_an_old_form_file_is_rewritten_and_caddy_reloaded_once(box, caddy, alerts, fake_timers):  # noqa: F811
    assert OLD != CURRENT
    _realm(box)
    auth_sites.site(box).write_text(OLD)
    assert _apply(box) == 0
    assert auth_sites.site(box).read_text() == CURRENT
    assert caddy == [CURRENT] and alerts == []
    assert fake_timers.events == ["timers restarted"]


def test_an_unchanged_file_is_left_alone(box, caddy, alerts):  # noqa: F811
    _realm(box)
    auth_sites.site(box).write_text(CURRENT)
    before = auth_sites.site(box).stat()
    assert _apply(box) == 0
    after = auth_sites.site(box).stat()
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    assert caddy == [] and alerts == []


def test_a_box_without_identity_does_nothing(box, monkeypatch, caddy, alerts):  # noqa: F811
    monkeypatch.setattr(auth_sites, "sync", lambda p: pytest.fail("synced without identity"))
    assert _apply(box) == 0
    assert not auth_sites.site(box).exists() and not realms.identity_dir(box).exists()
    assert caddy == [] and alerts == []


def test_a_lost_realms_file_does_not_remove_the_sites(box, caddy):  # noqa: F811
    auth_sites.site(box).write_text(OLD)
    assert _apply(box) == 0
    assert auth_sites.site(box).read_text() == OLD and caddy == []


def test_only_retired_realms_remove_the_sites(box, caddy):  # noqa: F811
    _realm(box, state="retired")
    auth_sites.site(box).write_text(OLD)
    assert _apply(box) == 0
    assert not auth_sites.site(box).exists() and caddy == [None]


def test_a_rejected_config_keeps_the_old_file_and_is_reported(
        box, monkeypatch, capsys, alerts, fake_timers):
    def reject(*a, **kw):
        raise CaddyConfigRejected("unknown directive", [], "")

    logged = []
    monkeypatch.setattr("boxmunge.log.log_error", lambda *a: logged.append(a))
    monkeypatch.setattr(auth_sites, "caddy_reload_locked", reject)
    _realm(box)
    auth_sites.site(box).write_text(OLD)
    assert _apply(box) == 0
    assert auth_sites.site(box).read_text() == OLD
    error = capsys.readouterr().err
    assert "WARNING: The identity sign-in sites could not be updated" in error and "unknown directive" in error
    assert "identity reconcile <realm>" in error
    assert logged[0][0] == "identity-sites" and "unknown directive" in alerts[0][1]
    assert fake_timers.events == ["timers restarted"]


def test_an_unreadable_realms_file_is_reported_and_changes_nothing(box, capsys, caddy, alerts):  # noqa: F811
    _realm(box)
    realms.realms_path(box).write_text("{")
    auth_sites.site(box).write_text(OLD)
    assert _apply(box) == 0
    assert auth_sites.site(box).read_text() == OLD and caddy == []
    assert "is not valid JSON" in capsys.readouterr().err and len(alerts) == 1


def test_the_full_upgrade_flow_updates_the_sites_too(box, monkeypatch, caddy):  # noqa: F811
    monkeypatch.setattr(upgrade_cmd, "create_stash", lambda p: SimpleNamespace(path=p.root / "stash"))
    monkeypatch.setattr(upgrade_cmd, "prune_stashes", lambda *a, **kw: None)
    monkeypatch.setattr(upgrade_cmd, "run_health", lambda *a: 0)
    _realm(box)
    auth_sites.site(box).write_text(OLD)
    assert upgrade_cmd._run_full(box, "0.14.0", "0.14.1", True) == 0
    assert auth_sites.site(box).read_text() == CURRENT and caddy == [CURRENT]
