# SPDX-License-Identifier: Apache-2.0
"""Root's health record: written by root's tick, shown by deploy's health and doctor."""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from datetime import datetime, timedelta, timezone

import pytest

from boxmunge import root_health
from boxmunge.commands import check_all, health_cmd
from boxmunge.commands.health_cmd import HealthCheck, collect_health
from boxmunge.paths import BoxPaths
from boxmunge.root_health_scrub import ScrubSourceError

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
AGE_SECRET = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
ENV_SECRET = "s3cr3t-host-value-9f8e7d"
APP_TOKEN = "azGDORePK8gMaC0QOYAMyEEuzJnyUi"
HOOK = "https://hooks.example.com/services/T000/B000/XXXXXXXX"


@pytest.fixture(autouse=True)
def _trust_this_uid(monkeypatch):
    """Tests run unprivileged: the record they write is owned by their uid."""
    monkeypatch.setattr(root_health, "TRUSTED_UID", os.getuid())


def _deny() -> HealthCheck:
    raise PermissionError(13, "Permission denied", "/opt/boxmunge/config/signing")


def _fake_checks(monkeypatch, checks):
    monkeypatch.setattr(health_cmd, "_checks", lambda paths: checks)


def _write(paths: BoxPaths, checks: list[HealthCheck], at: datetime) -> None:
    root_health.write_record(paths, checks, now=at)


def _rows(report) -> dict[str, HealthCheck]:
    return {c.name: c for c in report.checks}


def test_root_checks_all_exist_in_health():
    names = {name for name, _ in health_cmd._checks(BoxPaths(root=Path("/nonexistent")))}
    assert root_health.ROOT_CHECKS <= names


def test_the_tick_writes_the_record_of_root_checks_only(paths, monkeypatch):
    _fake_checks(monkeypatch, [
        ("backup-signing", lambda: HealthCheck("backup-signing", "warn", "a snapshot is unsigned")),
        ("docker", lambda: HealthCheck("docker", "ok", "Docker daemon running")),
    ])
    monkeypatch.setattr(check_all, "running_as_root", lambda: True)
    monkeypatch.setattr(check_all, "_update_dashboard", lambda p: None)
    monkeypatch.setattr("boxmunge.userns.soak_ledger.finish_tick", lambda *a: None)

    assert check_all._finish_tick(paths, False, 0, []) == 0

    st = os.lstat(paths.root_health)
    assert stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o640
    assert st.st_gid == os.stat(paths.state).st_gid
    doc = json.loads(paths.root_health.read_text())
    assert doc["version"] == 1 and datetime.fromisoformat(doc["written_at"])
    assert doc["checks"] == [{"name": "backup-signing", "status": "warn",
                              "detail": "a snapshot is unsigned"}]


def test_the_record_comes_after_the_dashboard_update(paths, monkeypatch):
    """So a dashboard-version WARN the update just cleared does not linger
    in root's record for another tick."""
    steps: list[str] = []
    monkeypatch.setattr(check_all, "running_as_root", lambda: True)
    monkeypatch.setattr(check_all, "_update_dashboard", lambda p: steps.append("dashboard"))
    monkeypatch.setattr(check_all, "_write_root_health", lambda p: steps.append("record") or True)
    monkeypatch.setattr("boxmunge.userns.soak_ledger.finish_tick", lambda *a: None)
    assert check_all._finish_tick(paths, False, 0, []) == 0
    assert steps == ["dashboard", "record"]


def test_the_read_only_tick_writes_no_record(paths, monkeypatch):
    monkeypatch.setattr(check_all, "running_as_root", lambda: True)
    check_all._finish_tick(paths, True, 0, [])
    assert not paths.root_health.exists()


def test_a_record_that_cannot_be_written_fails_the_tick(paths, monkeypatch, capsys):
    _fake_checks(monkeypatch, [])
    monkeypatch.setattr(check_all, "running_as_root", lambda: True)
    monkeypatch.setattr(check_all, "_update_dashboard", lambda p: None)
    monkeypatch.setattr("boxmunge.userns.soak_ledger.finish_tick", lambda *a: None)
    paths.root_health.mkdir()   # a directory where the file goes
    assert check_all._finish_tick(paths, False, 0, []) == 1
    assert "the root health record failed" in capsys.readouterr().err


def test_deploy_health_shows_root_checks_with_their_age(paths, monkeypatch):
    _write(paths, [HealthCheck("backup-signing", "warn", "a snapshot is unsigned"),
                   HealthCheck("sshd-deploy-env", "ok", "deploy is confined")],
           NOW - timedelta(minutes=3))
    monkeypatch.setattr(root_health, "datetime", _Frozen)
    _fake_checks(monkeypatch, [
        ("backup-signing", _deny),
        ("sshd-deploy-env", lambda: HealthCheck("sshd-deploy-env", "skip", "needs root")),
        ("docker", lambda: HealthCheck("docker", "ok", "Docker daemon running")),
    ])
    rows = _rows(collect_health(paths))
    assert rows["backup-signing"].status == "warn"
    assert rows["backup-signing"].detail == "a snapshot is unsigned (root's check, 3 min ago)"
    assert rows["sshd-deploy-env"].status == "ok"
    assert "3 min ago" in rows["sshd-deploy-env"].detail
    assert rows["docker"].detail == "Docker daemon running"
    assert root_health.NAME not in rows


def test_root_finding_worse_than_deploys_view_wins(paths, monkeypatch):
    _write(paths, [HealthCheck("offsite-retention", "warn", "migrated without off-site")],
           NOW - timedelta(minutes=1))
    monkeypatch.setattr(root_health, "datetime", _Frozen)
    _fake_checks(monkeypatch, [
        ("offsite-retention", lambda: HealthCheck("offsite-retention", "ok", "no remote set")),
    ])
    row = _rows(collect_health(paths))["offsite-retention"]
    assert row.status == "warn" and "root's check" in row.detail


def test_a_stale_record_is_one_warning_and_no_old_data(paths, monkeypatch):
    _write(paths, [HealthCheck("backup-signing", "ok", "signed")], NOW - timedelta(minutes=20))
    monkeypatch.setattr(root_health, "datetime", _Frozen)
    _fake_checks(monkeypatch, [("backup-signing", _deny)])
    report = collect_health(paths)
    rows = _rows(report)
    assert rows["backup-signing"].status == "skip"
    assert "signed" not in rows["backup-signing"].detail
    warns = [c for c in report.checks if c.status == "warn"]
    assert [c.name for c in warns] == [root_health.NAME]
    assert "20 min ago" in warns[0].detail and "timer is not running" in warns[0].detail
    assert "sudo" not in warns[0].detail
    assert report.exit_code == 1


def test_no_record_yet_warns(paths, monkeypatch):
    _fake_checks(monkeypatch, [("backup-signing", _deny)])
    rows = _rows(collect_health(paths))
    assert rows[root_health.NAME].status == "warn"
    assert "no root health record yet" in rows[root_health.NAME].detail


def test_a_record_deploy_could_have_written_is_not_trusted(paths, monkeypatch):
    _write(paths, [HealthCheck("backup-signing", "ok", "signed")], datetime.now(timezone.utc))
    monkeypatch.setattr(root_health, "TRUSTED_UID", 0)   # the file is ours, not root's
    _fake_checks(monkeypatch, [("backup-signing", _deny)])
    rows = _rows(collect_health(paths))
    assert rows["backup-signing"].status == "skip"
    assert "not root's alone" in rows[root_health.NAME].detail


def test_a_group_writable_record_is_not_trusted(paths, monkeypatch):
    _write(paths, [HealthCheck("backup-signing", "ok", "signed")], datetime.now(timezone.utc))
    os.chmod(paths.root_health, 0o660)
    with pytest.raises(root_health.RecordUnusable, match="not root's alone"):
        root_health.read_record(paths)


def test_root_runs_everything_live_and_reads_no_record(paths, monkeypatch):
    monkeypatch.setattr(health_cmd.os, "geteuid", lambda: 0)
    _fake_checks(monkeypatch, [("docker", lambda: HealthCheck("docker", "ok", "running"))])
    assert [c.name for c in collect_health(paths).checks] == ["docker"]


def test_a_secret_bearing_check_never_writes_secrets(paths, monkeypatch):
    """The age-key check reads the backup identity; a check that echoed it,
    a host secret or a config credential must not carry it to deploy."""
    paths.backup_key.write_text(f"# created: today\n{AGE_SECRET}\n")
    paths.host_secrets.write_text(f"SMTP_PASSWORD={ENV_SECRET}\n")
    paths.config_file.write_text(f"pushover:\n  user_key: u\n  app_token: {APP_TOKEN}\n"
                                 f"webhooks:\n  - url: {HOOK}\n")
    leaky = HealthCheck("age-key", "error", f"bad key {paths.backup_key.read_text()} "
                        f"env {ENV_SECRET} token {APP_TOKEN} hook {HOOK} "
                        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\n"
                        "-----END OPENSSH PRIVATE KEY----- password=hunter2hunter2")
    real = health_cmd.check_age_key(paths)
    _write(paths, [leaky, real], NOW)

    text = paths.root_health.read_text()
    for secret in (AGE_SECRET, ENV_SECRET, APP_TOKEN, HOOK, "b3BlbnNzaC1rZXk", "hunter2hunter2"):
        assert secret not in text
    doc = json.loads(text)
    assert all("\n" not in c["detail"] for c in doc["checks"])
    assert {c["name"] for c in doc["checks"]} == {"age-key"}


def test_an_unparseable_config_writes_no_record(paths):
    paths.config_file.write_text("pushover: [unclosed\n")
    with pytest.raises(Exception):
        _write(paths, [HealthCheck("age-key", "ok", "fine")], NOW)
    assert not paths.root_health.exists()


def test_a_linked_secrets_file_writes_no_record(paths, tmp_path):
    target = tmp_path / "elsewhere.env"
    target.write_text(f"X={ENV_SECRET}\n")
    paths.host_secrets.symlink_to(target)
    with pytest.raises(ScrubSourceError):
        _write(paths, [HealthCheck("age-key", "ok", "fine")], NOW)
    assert not paths.root_health.exists()


def test_a_linked_record_is_not_trusted(paths, tmp_path):
    _write(paths, [HealthCheck("backup-signing", "ok", "signed")], NOW)
    real = tmp_path / "real.json"
    paths.root_health.rename(real)
    paths.root_health.symlink_to(real)
    with pytest.raises(root_health.RecordUnusable):
        root_health.read_record(paths)


def _raw(paths: BoxPaths, checks: object, written: datetime = NOW) -> None:
    paths.root_health.write_text(json.dumps(
        {"version": 1, "written_at": written.isoformat(), "checks": checks}))
    os.chmod(paths.root_health, 0o640)


@pytest.mark.parametrize("checks", [
    [{"name": "ufw", "status": "fine", "detail": "x"}],
    [{"name": 7, "status": "ok", "detail": "x"}],
    [{"name": "ufw", "status": "ok", "detail": ["x"]}],
    [{"name": "ufw", "status": "ok", "detail": "a"}, {"name": "ufw", "status": "ok", "detail": "b"}],
    [{"name": "ufw", "status": "ok"}],
    {"ufw": "ok"},
])
def test_a_malformed_entry_makes_the_record_unusable(paths, checks):
    _raw(paths, checks)
    with pytest.raises(root_health.RecordUnusable):
        root_health.read_record(paths, NOW)


def test_a_record_dated_in_the_future_is_unusable(paths, monkeypatch):
    _raw(paths, [], NOW + timedelta(minutes=2))
    with pytest.raises(root_health.RecordUnusable, match="in the future"):
        root_health.read_record(paths, NOW)
    _raw(paths, [], NOW + timedelta(seconds=30))   # clock skew within a minute is fine
    assert root_health.read_record(paths, NOW) is not None


@pytest.mark.usefixtures("docker_down")
def test_doctor_as_deploy_shows_roots_answer(paths, monkeypatch, capsys):
    from boxmunge.commands.doctor import run_doctor
    _write(paths, [HealthCheck("sshd-deploy-env", "error", "ForceCommand is not set")],
           datetime.now(timezone.utc) - timedelta(minutes=2))
    run_doctor(paths, as_json=True)
    results = {r["name"]: r for r in json.loads(capsys.readouterr().out)}
    line = results["deploy sessions confined to the restricted shell"]
    assert line["status"] == "FAIL"
    assert "ForceCommand is not set (root's check, 2 min ago)" == line["detail"]


class _Frozen(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW
