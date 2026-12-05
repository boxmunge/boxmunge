"""The docker-patching health check: says how Docker is patched, and warns
clearly when it is held with updates pending, the last patch failed, a run
never finished, or a pending patch has gone nights without a successful run."""
from __future__ import annotations

from datetime import date, timedelta

import pytest
import yaml

from boxmunge import docker_patch_record as rec
from boxmunge.docker_packages import parse_policy
from boxmunge.health_checks import docker_patching as check_module
from boxmunge.host_patching import RISK
from boxmunge.paths import BoxPaths
from tests.test_docker_packages import POLICY

TODAY = date.today().isoformat()


@pytest.fixture
def box(paths: BoxPaths, monkeypatch) -> BoxPaths:
    monkeypatch.setattr(check_module, "query", lambda: parse_policy(POLICY))
    _config(paths)
    return paths


def _config(paths: BoxPaths, **block) -> None:
    config = {"hostname": "box", "admin_email": "ops@example.com"}
    if block:
        config["host_patching"] = block
    paths.config_file.write_text(yaml.safe_dump(config))


def _check(paths: BoxPaths):
    return check_module.check_docker_patching(paths)


def test_manual_with_pending_updates_warns_with_the_risk(box: BoxPaths) -> None:
    _config(box, docker="manual", accept_unpatched_docker=True)
    result = _check(box)
    assert (result.name, result.status) == ("docker-patching", "warn")
    assert RISK in result.detail and "docker-ce 5:29.1.2" in result.detail
    assert "docker-patch --now" in result.detail


def test_the_window_with_a_recent_success_is_ok(box: BoxPaths) -> None:
    rec.write_record(box, {"night": TODAY, "result": "deferred", "detail": "waiting",
                           "last_success": TODAY, "since": TODAY})
    result = _check(box)
    assert result.status == "ok" and "05:00-06:00" in result.detail
    assert "containerd.io 2.2.1" in result.detail       # the new majors, told


def test_a_failed_patch_warns(box: BoxPaths) -> None:
    rec.write_record(box, {"night": TODAY, "result": "failed", "detail": "dpkg error"})
    result = _check(box)
    assert result.status == "warn" and "dpkg error" in result.detail


def test_deferring_every_night_warns_naming_what_keeps_it_back(box: BoxPaths) -> None:
    """Each deferral renews the night; staleness counts from the last success."""
    old = (date.today() - timedelta(days=5)).isoformat()
    rec.write_record(box, {"night": TODAY, "result": "deferred", "since": old,
                           "last_success": old, "detail": "project shop is busy"})
    result = _check(box)
    assert result.status == "warn" and "project shop is busy" in result.detail
    assert f"since {old}" in result.detail


def test_a_run_that_did_not_finish_warns(box: BoxPaths) -> None:
    rec.write_record(box, {"night": TODAY, "result": "deferred", "in_progress": True,
                           "started": "2026-01-01T05:10:00+00:00"})
    result = _check(box)
    assert result.status == "warn" and "did not finish" in result.detail


def test_an_apt_hold_is_noted_not_warned(box: BoxPaths) -> None:
    rec.write_record(box, {"night": TODAY, "result": "held",
                           "detail": "docker-ce held with apt-mark hold: ..."})
    result = _check(box)
    assert result.status == "ok" and "apt-mark hold" in result.detail


def test_a_window_holding_the_os_reboot_warns(box: BoxPaths, monkeypatch, tmp_path) -> None:
    conf = tmp_path / "20auto-upgrades"
    conf.write_text('Unattended-Upgrade::Automatic-Reboot "true";\n'
                    'Unattended-Upgrade::Automatic-Reboot-Time "05:15";\n')
    monkeypatch.setattr("boxmunge.host_patching.AUTO_UPGRADES_CONF", conf)
    result = _check(box)
    assert result.status == "warn" and "holds the OS reboot at 05:15" in result.detail


def test_health_runs_the_check() -> None:
    import inspect
    from boxmunge.commands import health_cmd
    assert "check_docker_patching" in inspect.getsource(health_cmd._checks)
