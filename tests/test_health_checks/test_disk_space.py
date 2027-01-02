# SPDX-License-Identifier: Apache-2.0
"""disk-space: the filesystems measured, the thresholds, and the alert."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from boxmunge.commands import doctor
from boxmunge.docker_run import DockerError
from boxmunge.health_checks import disk_space
from boxmunge.health_checks.disk_space import GB, alert_disk_space, check_disk_space
from boxmunge.health_checks.disk_space import docker_root as real_docker_root  # before conftest's stub
from boxmunge.userns.autocommit import HEALTH_CONTEXT

DOCKER = "/var/lib/docker"
NOW = datetime(2026, 12, 23, 12, tzinfo=timezone.utc)


@pytest.fixture
def disks(paths, monkeypatch):
    """Set the free space of boxmunge's disk and Docker's (None: the same disk)."""
    monkeypatch.setattr(disk_space, "CONTAINERD_ROOT", str(paths.root / "no-containerd"))

    def set_free(root, docker=None):
        def usage(path):
            value = root if path == str(paths.root) or docker is None else docker
            if isinstance(value, OSError):
                raise value
            return (1 if path == str(paths.root) or docker is None else 2), int(value * GB)
        monkeypatch.setattr(disk_space, "_usage", usage)
    return set_free


@pytest.mark.parametrize("free, status", [
    (5, "ok"), (4.99, "warn"), (1, "warn"), (0.99, "error"), (0, "error")])
def test_thresholds(paths, disks, free, status):
    disks(free)
    assert check_disk_space(paths).status == status


def test_one_filesystem_is_named_once(paths, disks):
    disks(3)
    detail = check_disk_space(paths).detail
    assert detail.count("GB free") == 1
    assert f"3.0 GB free on {paths.root} (boxmunge and Docker's data)" in detail
    assert "unstage <project>" in detail and "sudo" not in detail


def test_docker_s_own_disk_is_checked_too(paths, disks):
    disks(50, 0.5)
    row = check_disk_space(paths)
    assert row.status == "error"
    assert f"0.5 GB free on {DOCKER} (Docker's data)" in row.detail
    assert "50.0" not in row.detail


@pytest.mark.parametrize("device, named", [(3, True), (1, False), (2, False)])
def test_a_containerd_filesystem_of_its_own_is_checked_too(paths, disks, monkeypatch, device, named):
    containerd = paths.root / "containerd"
    containerd.mkdir()
    disks(50, 50)
    first = disk_space._usage
    monkeypatch.setattr(disk_space, "CONTAINERD_ROOT", str(containerd))
    monkeypatch.setattr(disk_space, "_usage", lambda path: (
        (device, 1 * GB // 2) if path == str(containerd) else first(path)))
    detail = check_disk_space(paths).detail
    assert (f"0.5 GB free on {containerd} (containerd's data)" in detail) == named
    assert "containerd's data and" not in detail and "and containerd" not in detail


@pytest.mark.parametrize("free, status", [(50, "warn"), (0.5, "error")])
def test_an_unknown_docker_directory_is_said(paths, disks, monkeypatch, free, status):
    disks(free)

    def down():
        raise DockerError("docker info timed out")
    monkeypatch.setattr(disk_space, "docker_root", down)
    row = check_disk_space(paths)
    assert row.status == status
    assert "docker info timed out" in row.detail and f"{free:.1f} GB free" in row.detail


def test_an_unreadable_disk_is_said(paths, disks):
    disks(50, OSError(5, "Input/output error"))
    row = check_disk_space(paths)
    assert row.status == "warn" and "Input/output error" in row.detail


def test_a_disk_closed_to_deploy_is_left_to_root(paths, disks):
    disks(50, PermissionError(13, "Permission denied"))
    row = check_disk_space(paths)
    assert row.status == "skip" and "needs root" in row.detail and "50.0 GB" in row.detail
    disks(2, PermissionError(13, "Permission denied"))
    assert check_disk_space(paths).status == "warn"


@pytest.mark.parametrize("context", ["probation", "unreadable", "upgrade", "rollback", "commit"])
def test_never_an_error_while_an_upgrade_is_judged(paths, disks, monkeypatch, context):
    disks(0.5)
    assert check_disk_space(paths).status == "error"
    if context == "commit":
        monkeypatch.setenv(HEALTH_CONTEXT, "1")
    elif context in ("upgrade", "rollback"):
        slot = paths.root / "env-b"
        slot.mkdir(parents=True)
        (slot / f"{context}-inflight").touch()
    else:
        def read(_paths):
            if context == "unreadable":
                raise disk_space.UpgradeStateError("torn")
            return {"version": "0.14.1"}
        monkeypatch.setattr(disk_space, "read_probation", read)
    row = check_disk_space(paths)
    assert row.status == "warn" and "critically low" in row.detail


def test_docker_root_wants_an_absolute_path(monkeypatch):
    class Result:
        stdout = "<no value>\n"
    monkeypatch.setattr(disk_space, "run", lambda *a, **k: Result)
    with pytest.raises(DockerError, match="no data directory"):
        real_docker_root()

    def missing(*a, **k):
        raise FileNotFoundError("docker")
    monkeypatch.setattr(disk_space, "run", missing)
    with pytest.raises(DockerError, match="cannot run docker"):
        real_docker_root()


@pytest.fixture
def doctor_row(paths, monkeypatch, capsys, docker_down):
    def row():
        doctor.run_doctor(paths, as_json=True)
        return next(r for r in json.loads(capsys.readouterr().out) if r["name"] == "Disk space")
    return row


@pytest.mark.parametrize("free, status", [(50, "PASS"), (4, "WARN"), (0.5, "FAIL")])
def test_doctor_says_the_same(paths, disks, doctor_row, free, status):
    disks(free)
    row = doctor_row()
    assert row["status"] == status and row["detail"] == check_disk_space(paths).detail


def test_doctor_as_deploy_shows_root_s_row(paths, disks, doctor_row, monkeypatch):
    disks(50, PermissionError(13, "Permission denied"))
    monkeypatch.setattr(doctor, "_root_result", lambda _paths, name: disk_space.HealthCheck(
        name, "warn", "2.0 GB free on Docker's (root's check)"))
    row = doctor_row()
    assert row["status"] == "WARN" and "root's check" in row["detail"]


# --- the alert ---------------------------------------------------------------

@pytest.fixture
def sent(monkeypatch):
    alerts = type("Alerts", (list,), {"delivered": True})()

    def notify(_paths, title, body, *, component, priority):
        alerts.append((title, body, priority))
        return alerts.delivered
    monkeypatch.setattr(disk_space, "notify", notify)
    return alerts


def test_low_alerts_once_and_critical_daily(paths, disks, sent):
    disks(3)
    for hours in (0, 1, 48):
        alert_disk_space(paths, now=NOW + timedelta(hours=hours))
    assert [a[2] for a in sent] == [0]
    disks(0.5)
    for hours in (49, 50, 72, 73):
        alert_disk_space(paths, now=NOW + timedelta(hours=hours))
    assert [a[2] for a in sent] == [0, 1, 1]
    assert "0.5 GB free" in sent[-1][1] and "unstage" in sent[-1][1]


def test_hovering_at_a_threshold_does_not_repeat(paths, disks, sent):
    for minutes, free in enumerate((4.9, 5.1, 4.9, 5.1, 4.9)):
        disks(free)
        alert_disk_space(paths, now=NOW + timedelta(minutes=5 * minutes))
    assert len(sent) == 1
    disks(20)
    alert_disk_space(paths, now=NOW + timedelta(days=2))
    disks(4)
    alert_disk_space(paths, now=NOW + timedelta(days=2, minutes=5))
    assert len(sent) == 2


def test_an_undelivered_alert_is_tried_again(paths, disks, sent):
    disks(0.5)
    sent.delivered = False
    alert_disk_space(paths, now=NOW)
    sent.delivered = True
    alert_disk_space(paths, now=NOW + timedelta(minutes=5))
    alert_disk_space(paths, now=NOW + timedelta(minutes=10))
    assert len(sent) == 2


def test_two_disks_alert_separately(paths, disks, sent):
    disks(0.5, 3)
    alert_disk_space(paths, now=NOW)
    alert_disk_space(paths, now=NOW + timedelta(minutes=5))
    assert sorted(a[2] for a in sent) == [0, 1]


@pytest.mark.parametrize("content", [
    "{", '{"/x": 1}', '{"/x": {"level": "low", "at": "2026-12-23T12:00:00"}}',
    '{"/x": {"level": "low", "at": "2030-01-01T00:00:00+00:00"}}'])
def test_an_unusable_record_is_logged_and_replaced(paths, disks, sent, monkeypatch, content):
    logged = []
    monkeypatch.setattr(disk_space, "log_error", lambda *a, **k: logged.append(a[1]))
    paths.state.mkdir(parents=True, exist_ok=True)
    (paths.state / "disk-space-alert.json").write_text(content)
    disks(3)
    for minutes in (0, 5):
        alert_disk_space(paths, now=NOW + timedelta(minutes=minutes))
    assert len(sent) == len(logged) == 1


def test_a_record_that_cannot_be_written_sends_nothing(paths, disks, sent, monkeypatch):
    def full(*_a):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(disk_space, "write_state", full)
    disks(0.5)
    with pytest.raises(OSError):
        alert_disk_space(paths, now=NOW)
    assert not sent


def test_check_all_sends_it(paths, disks, sent, monkeypatch):
    from boxmunge.commands import check_all
    monkeypatch.setattr(check_all, "running_as_root", lambda: False)
    monkeypatch.setattr(check_all, "_host_config_usable", lambda paths: True)
    monkeypatch.setattr(check_all, "_watch_certificates", lambda paths: True)
    monkeypatch.setattr("boxmunge.health_checks.userns.alert_docker_userns",
                        lambda paths: disk_space.HealthCheck("docker-userns", "ok", ""))
    monkeypatch.setattr("boxmunge.backup_alerts.alert_backups", lambda paths: None)
    monkeypatch.setattr(check_all, "project_dir_names", lambda paths: [])
    disks(0.5)
    assert check_all.run_check_all(paths, read_only=False) == 0
    assert [a[0] for a in sent] == ["Disk almost full"]
