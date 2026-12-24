# SPDX-License-Identifier: Apache-2.0
"""The hold alerts read root's records (upgrade-root), so only root's tick runs them.
The same goes for the approvals that were cut short, and a failure there does not fail the tick."""
from __future__ import annotations

import pytest

from boxmunge.commands import check_all
from boxmunge.commands.health_cmd import HealthCheck


@pytest.mark.parametrize("root", [True, False])
def test_hold_alerts_run_only_in_root_s_tick(paths, monkeypatch, root):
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
    for heal in ("worker_heal", "app_admin_heal", "caddy_ingress_heal", "gate_socket_heal"):
        monkeypatch.setattr(f"boxmunge.{heal}.heal", lambda paths: None)
    monkeypatch.setattr("boxmunge.identity.idp_heal.heal", lambda paths: None)
    monkeypatch.setattr("boxmunge.access.approving.tick", lambda paths: calls.append("approvals") or 1 / 0)
    monkeypatch.setattr(check_all, "project_dir_names", lambda paths: [])
    paths.projects.mkdir(parents=True, exist_ok=True)
    assert check_all.run_check_all(paths, read_only=False) == 0
    assert calls == (["holds", "approvals"] if root else [])
