# SPDX-License-Identifier: Apache-2.0
"""A project whose stored manifest was written for a newer boxmunge
(ManifestTooNew) never stops a loop over every project: each loop still
processes the other projects and names the too-new one with the reason."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
import yaml

from boxmunge.manifest import MAX_SCHEMA_VERSION
from boxmunge.paths import BoxPaths
from tests.test_commands.cve_helpers import make_box, scan_result

GOOD, NEW = "good", "future"
REASON = "newer than this boxmunge supports"


@pytest.fixture
def box(tmp_path) -> BoxPaths:
    paths = make_box(tmp_path, projects=(GOOD, NEW))
    path = paths.project_manifest(NEW)
    manifest = yaml.safe_load(path.read_text())
    path.write_text(yaml.safe_dump({**manifest, "schema_version": MAX_SCHEMA_VERSION + 1}))
    paths.config_file.write_text("hostname: box.example.com\n")
    return paths


def _names_new(text: str) -> None:
    assert NEW in text and REASON in text, text


def test_backup_all(box, capsys) -> None:
    from boxmunge.commands.backup_cmd import run_backup_all
    assert run_backup_all(box) == 1
    err = capsys.readouterr().err
    _names_new(err)
    assert GOOD not in err


def test_check_all(box, capsys) -> None:
    from boxmunge.commands import check, check_all
    with patch.object(check, "check_with_reason", return_value=(0, "")) as smoke:
        assert check_all.run_check_all(box, read_only=True) == 1
    assert [c.args[0] for c in smoke.call_args_list] == [GOOD]
    _names_new(capsys.readouterr().err)


def test_status_error_row(box) -> None:
    from boxmunge.commands.status import collect_status
    rows = {r["project"]: r for r in collect_status(box).rows}
    assert rows[NEW]["state"] == "error"
    _names_new(rows[NEW]["error"])
    assert rows[GOOD]["state"] == "unknown" and rows[GOOD]["supply_chain_error"] is None


@pytest.mark.parametrize("check", [
    "boxmunge.health_checks.projects:check_config_drift",
    "boxmunge.health_checks.security:check_security_profiles",
    "boxmunge.health_checks.security:check_cve_hardening_upcoming",
])
def test_health_names_the_too_new_project(box, check) -> None:
    import importlib

    from boxmunge.manifest import ManifestTooNew
    module, func = check.split(":")
    result = getattr(importlib.import_module(module), func)(box)
    assert result.status == "warn"   # never "error": that would roll back an upgrade's probation
    _names_new(result.detail)
    assert GOOD not in result.detail
    assert "Upgrade boxmunge" in result.detail
    if func == "check_config_drift":   # its fix names the action, not `validate`
        assert f"fix: {ManifestTooNew.ACTION}" in result.detail


def test_cve_scan(box, monkeypatch, capsys) -> None:
    from boxmunge.commands import security_actions, security_scan_core
    from boxmunge.commands.security_actions import cmd_security_scan
    seen: list[str] = []
    monkeypatch.setattr(security_actions, "refresh_db", lambda: None)
    monkeypatch.setattr(security_scan_core, "scan_image",
                        lambda ref, timeout: seen.append(ref) or scan_result(ref))
    assert cmd_security_scan([], box) == 1
    assert seen == [f"{GOOD}-web:1"]
    _names_new(capsys.readouterr().out)


def test_cve_autofix_nightly(box) -> None:
    from boxmunge.commands.autofix_nightly import autofix_the_rest
    until = datetime.now(timezone.utc) + timedelta(hours=2)
    attempts = autofix_the_rest(box, (), only=None, until=until)
    [attempt] = attempts
    assert attempt.project == NEW
    _names_new(attempt.outcome.reason)


def test_security_fleet_summary(box) -> None:
    from boxmunge.commands.security_cmd import fleet_summary
    summary = fleet_summary(box)
    [bad] = summary["unreadable"]
    assert bad["project"] == NEW
    _names_new(bad["error"])
    assert sum(summary["posture_distribution"].values()) == 1


def test_container_update_targets(box, capsys) -> None:
    from boxmunge.container_update_targets import build_targets
    targets = build_targets(box, {"security": {"cooldown_hours": 24}})
    assert [t.name for t in targets if not t.is_caddy] == [GOOD]
    _names_new(capsys.readouterr().err)


def test_supply_chain_fleet_view(box) -> None:
    from boxmunge.supply_chain.views import fleet_view
    view = fleet_view(box, datetime.now(timezone.utc))
    assert [t["target"] for t in view["targets"] if t["target"] == GOOD] == [GOOD]
    [bad] = [u for u in view["unreadable"] if u["target"] == NEW]
    _names_new(bad["error"])


def test_domain_index(box) -> None:
    from boxmunge.domain_index import UNREADABLE, collect, unreadable_projects
    index = {p.project: p for p in collect(box)}
    assert index[GOOD].domains and index[NEW].state == UNREADABLE
    _names_new(index[NEW].problem)
    assert unreadable_projects(list(index.values())) == [NEW]


def test_health_summary_carries_the_action_for_the_too_new_project(box, capsys) -> None:
    from boxmunge.commands import health_cmd
    from boxmunge.health_checks import projects
    from boxmunge.manifest import ManifestTooNew
    checks = [("config-drift", lambda: projects.check_config_drift(box))]
    with patch.object(health_cmd, "_checks", return_value=checks):
        health_cmd.run_health(box)
    out = capsys.readouterr().out
    assert "RESULT: WARNINGS" in out   # a warning, never an error
    assert NEW in out and REASON in out and ManifestTooNew.ACTION in out, out
