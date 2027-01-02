# SPDX-License-Identifier: Apache-2.0
"""The hold alerts read root's records (upgrade-root), so only root's tick runs
them; so too the self-test's tidy-up and its time-limit alert, and the approvals
that were cut short. A failure of those last does not fail the tick."""
from __future__ import annotations

import pytest

from boxmunge.commands import check_all
from boxmunge.commands.health_cmd import HealthCheck


@pytest.mark.parametrize("root", [True, False])
def test_root_s_own_steps_run_only_in_its_tick(paths, monkeypatch, root):
    calls = []
    monkeypatch.setattr(check_all, "running_as_root", lambda: root)
    monkeypatch.setattr(check_all, "_host_config_usable", lambda paths: True)
    monkeypatch.setattr(check_all, "_watch_certificates", lambda paths: True)
    monkeypatch.setattr("boxmunge.health_checks.userns.alert_docker_userns",
                        lambda paths: HealthCheck("docker-userns", "ok", "remapped"))
    monkeypatch.setattr("boxmunge.backup_alerts.alert_backups", lambda paths: None)
    monkeypatch.setattr("boxmunge.health_checks.retention_holds.alert_retention_holds",
                        lambda paths: calls.append("holds"))
    monkeypatch.setattr("boxmunge.backup_adopt.retry_pending", lambda paths: None)
    for step in ("tick", "alert_time_limit"):
        monkeypatch.setattr(f"boxmunge.self_test_schedule.{step}",
                            lambda paths, step=step: calls.append(step))
    for heal in ("worker_heal", "app_admin_heal", "caddy_ingress_heal", "gate_socket_heal"):
        monkeypatch.setattr(f"boxmunge.{heal}.heal", lambda paths: None)
    monkeypatch.setattr("boxmunge.identity.idp_heal.heal", lambda paths: None)
    monkeypatch.setattr("boxmunge.identity.signin_alert.tick", lambda paths: calls.append("signin"))
    monkeypatch.setattr("boxmunge.access.approving.tick", lambda paths: calls.append("approvals") or 1 / 0)
    monkeypatch.setattr(check_all, "project_dir_names", lambda paths: [])
    paths.projects.mkdir(parents=True, exist_ok=True)
    assert check_all.run_check_all(paths, read_only=False) == 0
    assert calls == (["holds", "tick", "alert_time_limit", "approvals", "signin"] if root else [])


def test_gate_heal_and_the_sign_in_alert_run_after_the_project_checks_and_before_root_s_record(paths, monkeypatch):
    calls = []
    monkeypatch.setattr(check_all, "running_as_root", lambda: True)
    monkeypatch.setattr(check_all, "_host_config_usable", lambda paths: True)
    monkeypatch.setattr(check_all, "_watch_certificates", lambda paths: True)
    monkeypatch.setattr("boxmunge.health_checks.userns.alert_docker_userns",
                        lambda paths: HealthCheck("docker-userns", "ok", "remapped"))
    for target in ("boxmunge.backup_alerts.alert_backups", "boxmunge.health_checks.retention_holds.alert_retention_holds",
                   "boxmunge.backup_adopt.retry_pending", "boxmunge.self_test_schedule.tick",
                   "boxmunge.self_test_schedule.alert_time_limit", "boxmunge.worker_heal.heal",
                   "boxmunge.app_admin_heal.heal", "boxmunge.caddy_ingress_heal.heal",
                   "boxmunge.gate_socket_heal.heal", "boxmunge.access.approving.tick", "boxmunge.recovery.schedule.tick",
                   "boxmunge.ui_claim.expire", "boxmunge.userns.soak_ledger.finish_tick"):
        monkeypatch.setattr(target, lambda *a, **k: None)
    for step in ("_record_firewall_drops", "_record_firewall_detail", "_record_scheduled_jobs", "_update_dashboard"):
        monkeypatch.setattr(check_all, step, lambda paths: None)
    monkeypatch.setattr("boxmunge.identity.idp_heal.heal", lambda paths: calls.append("identity heal"))
    monkeypatch.setattr("boxmunge.identity.signin_alert.tick", lambda paths: calls.append("sign-in alert"))
    monkeypatch.setattr("boxmunge.gate_heal.heal", lambda paths: calls.append("gate heal"))
    monkeypatch.setattr(check_all, "_write_root_health", lambda paths: calls.append("root record") or True)
    monkeypatch.setattr(check_all, "project_dir_names", lambda paths: ["site"])
    monkeypatch.setattr(check_all, "_check_project", lambda *a: calls.append("project") or 0)
    paths.projects.mkdir(parents=True, exist_ok=True)
    check_all.run_check_all(paths, read_only=False)
    assert calls == ["identity heal", "project", "gate heal", "sign-in alert", "root record"]


def test_a_read_only_tick_never_runs_the_sign_in_alert(paths, monkeypatch):
    monkeypatch.setattr(check_all, "running_as_root", lambda: True)
    monkeypatch.setattr(check_all, "project_dir_names", lambda paths: [])
    monkeypatch.setattr("boxmunge.identity.signin_alert.tick", lambda paths: 1 / 0)
    paths.projects.mkdir(parents=True, exist_ok=True)
    assert check_all.run_check_all(paths, read_only=True) == 0
