"""The docker-patching health check: says how Docker is patched, and warns
clearly when it is held with updates pending or the last patch failed."""
from __future__ import annotations

from datetime import date

import pytest
import yaml

from boxmunge.docker_packages import parse_policy
from boxmunge.health_checks import docker_patching as check_module
from boxmunge.host_patching import RISK
from boxmunge.paths import BoxPaths
from boxmunge.state import write_state
from tests.test_docker_packages import POLICY


@pytest.fixture
def box(paths: BoxPaths, monkeypatch) -> BoxPaths:
    monkeypatch.setattr(check_module, "query", lambda: parse_policy(POLICY))
    return paths


def _config(paths: BoxPaths, **block) -> None:
    config = {"hostname": "box", "admin_email": "ops@example.com"}
    if block:
        config["host_patching"] = block
    paths.config_file.write_text(yaml.safe_dump(config))


def test_manual_with_pending_updates_warns_with_the_risk(box: BoxPaths) -> None:
    _config(box, docker="manual", accept_unpatched_docker=True)
    result = check_module.check_docker_patching(box)
    assert (result.name, result.status) == ("docker-patching", "warn")
    assert RISK in result.detail and "docker-ce 5:29.1.2" in result.detail
    assert "docker-patch --now" in result.detail


def test_the_window_with_a_recent_run_is_ok(box: BoxPaths) -> None:
    _config(box)
    write_state(box.docker_patch_state, {"night": date.today().isoformat(),
                                         "result": "deferred", "detail": "waiting"})
    result = check_module.check_docker_patching(box)
    assert result.status == "ok" and "03:00-05:00" in result.detail
    assert "Docker Engine 5:30.0.1" in result.detail   # the new major, told


def test_a_failed_patch_warns(box: BoxPaths) -> None:
    _config(box)
    write_state(box.docker_patch_state, {"night": date.today().isoformat(),
                                         "result": "failed", "detail": "dpkg error"})
    result = check_module.check_docker_patching(box)
    assert result.status == "warn" and "dpkg error" in result.detail


def test_a_patch_pending_for_nights_warns(box: BoxPaths) -> None:
    _config(box)
    write_state(box.docker_patch_state, {"night": "2026-01-01", "result": "deferred",
                                         "detail": "waiting for boxmunge-backup.service"})
    result = check_module.check_docker_patching(box)
    assert result.status == "warn" and "waiting for boxmunge-backup.service" in result.detail


def test_health_runs_the_check() -> None:
    import inspect
    from boxmunge.commands import health_cmd
    assert "check_docker_patching" in inspect.getsource(health_cmd._checks)


def test_a_run_that_did_not_finish_warns(box: BoxPaths) -> None:
    _config(box)
    write_state(box.docker_patch_state, {"night": date.today().isoformat(), "result": "running",
                                         "in_progress": True, "at": "2026-01-01T03:10:00+00:00"})
    result = check_module.check_docker_patching(box)
    assert result.status == "warn" and "did not finish" in result.detail
