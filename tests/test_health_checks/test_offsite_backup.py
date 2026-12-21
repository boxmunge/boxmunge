# SPDX-License-Identifier: Apache-2.0
"""offsite-backup: warns while no off-site remote is set."""
from __future__ import annotations

import subprocess
from pathlib import Path

from boxmunge.commands import health_cmd
from boxmunge.health_checks.offsite_backup import check_offsite_backup
from boxmunge.paths import BoxPaths
from boxmunge.root_health import ROOT_CHECKS

BASE = "hostname: box.example.test\n"


def _check(paths: BoxPaths, text: str):
    paths.config_file.parent.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text(text)
    return check_offsite_backup(paths)


def test_warns_with_no_remote(paths: BoxPaths) -> None:
    result = _check(paths, BASE)
    assert (result.name, result.status) == ("offsite-backup", "warn")
    assert result.detail.startswith("No off-site backup is set up: backups stay on this box only, "
                                    "so losing the box loses them.")
    assert "Settings" in result.detail and "sudo" not in result.detail


def test_only_the_unset_warning_carries_the_dashboard_prefix(paths: BoxPaths) -> None:
    """The dashboard lists this check under "to set up" by status warn and
    this exact, case-sensitive prefix; nothing else this check says has it."""
    assert _check(paths, BASE).detail.startswith("No off-site backup is set up")
    others = [_check(paths, BASE + "backup_remote: offsite:bucket/box\n"),
              _check(paths, "hostname: [unclosed\n")]
    assert all(r.status == "ok" and not r.detail.startswith("No off-site backup is set up") for r in others)


def test_quiet_with_a_remote(paths: BoxPaths) -> None:
    result = _check(paths, BASE + "backup_remote: offsite:bucket/box\nbackup_remote_max_age: 35d\n")
    assert result.status == "ok"


def test_an_unloadable_config_is_left_to_host_config(paths: BoxPaths) -> None:
    result = _check(paths, "hostname: [unclosed\n")
    assert result.status == "ok" and "host-config" in result.detail


def test_registered_fast_and_not_root_only() -> None:
    assert "offsite-backup" in [name for name, _ in health_cmd._checks(BoxPaths(root=Path('/nonexistent')))]
    assert health_cmd.check_tier("offsite-backup") == "fast"
    assert "offsite-backup" not in ROOT_CHECKS


def test_the_upgrade_judge_does_not_count_the_warning(paths: BoxPaths) -> None:
    """A box that gains this warning on upgrade is judged ok, not failed, and
    the warning never joins the error baseline."""
    report = health_cmd.HealthReport([health_cmd.HealthCheck("docker", "ok", "running"),
                                      _check(paths, BASE)])
    source = Path("scripts/boxmunge-upgrade.d/health.sh").resolve()
    result = subprocess.run(
        ["bash", "-c", 'source "$1"; health_judge "$2" "$3" "$4"', "health-test",
         str(source), str(report.exit_code), report.format_json(), "report"],
        capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert report.exit_code == 1 and result.stdout.strip() == "ok"
