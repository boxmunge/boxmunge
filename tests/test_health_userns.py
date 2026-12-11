"""docker-userns: warn until migrated, error when the daemon disagrees."""
from __future__ import annotations

import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

from boxmunge.health_checks import userns as hc
from boxmunge.userns import offset
from tests.userns_helpers import S, remap_box, remapped_info

T0 = datetime(2026, 10, 16, tzinfo=timezone.utc)


def test_unmigrated_box_warns_with_the_check_command(paths) -> None:
    check = hc.check_docker_userns(paths)
    assert (check.name, check.status) == ("docker-userns", "warn")
    assert "userns-migrate --check" in check.detail


def _caddyfile(paths, mode: int = 0o644):
    caddyfile = paths.caddy / "Caddyfile"
    caddyfile.write_text("import /etc/caddy/sites/*.conf\n")
    caddyfile.chmod(mode)
    return caddyfile


def test_remapped_box_is_ok(paths, monkeypatch) -> None:
    remap_box(paths, monkeypatch)
    _caddyfile(paths)
    check = hc.check_docker_userns(paths)
    assert check.status == "ok" and str(S) in check.detail


@pytest.mark.parametrize("mode", [0o640, 0o600, 0o440])
def test_caddyfile_must_be_readable_by_other(paths, monkeypatch, mode) -> None:
    """Remapped, Caddy's root (host uid S) is neither the owner nor in the
    group of a root:deploy Caddyfile: it reads through the "other" bits."""
    remap_box(paths, monkeypatch)
    caddyfile = _caddyfile(paths, mode)
    check = hc.check_docker_userns(paths)
    assert check.status == "error" and f"mode {mode:04o}" in check.detail
    assert f"sudo chmod 0644 {caddyfile}" in check.detail


def test_missing_or_linked_caddyfile_is_an_error(paths, monkeypatch, tmp_path) -> None:
    remap_box(paths, monkeypatch)
    check = hc.check_docker_userns(paths)
    assert check.status == "error" and "Caddyfile does not exist" in check.detail
    (tmp_path / "real").write_text("x")
    (tmp_path / "real").chmod(0o644)
    (paths.caddy / "Caddyfile").symlink_to(tmp_path / "real")
    check = hc.check_docker_userns(paths)
    assert check.status == "error" and "not a regular file" in check.detail


def test_remapped_box_needs_no_caddy_log_directory(paths, monkeypatch) -> None:
    """Caddy logs to stdout, so no directory belongs to its remapped root."""
    remap_box(paths, monkeypatch)
    _caddyfile(paths)
    assert not (paths.caddy / "logs").exists()
    assert hc.check_docker_userns(paths).status == "ok"


def test_flipped_daemon_is_an_error(paths, monkeypatch) -> None:
    remap_box(paths, monkeypatch)
    info = remapped_info()
    info["Driver"] = "overlayfs"
    monkeypatch.setattr(offset, "docker_info", lambda: info)
    check = hc.check_docker_userns(paths)
    assert check.status == "error" and "storage driver" in check.detail


def test_error_alerts_once_a_day(paths, monkeypatch) -> None:
    remap_box(paths, monkeypatch)
    monkeypatch.setattr(offset, "docker_info", lambda: {**remapped_info(), "SecurityOptions": []})
    sent = []
    monkeypatch.setattr(hc, "notify", lambda p, title, body, **kw: sent.append((title, kw)) or True)
    hc.alert_docker_userns(paths, now=T0)
    hc.alert_docker_userns(paths, now=T0 + timedelta(hours=2))
    hc.alert_docker_userns(paths, now=T0 + timedelta(hours=25))
    assert len(sent) == 2 and sent[0][1]["priority"] == 1


def test_warning_does_not_alert(paths, monkeypatch) -> None:
    sent = []
    monkeypatch.setattr(hc, "notify", lambda *a, **kw: sent.append(a) or True)
    assert hc.alert_docker_userns(paths, now=T0).status == "warn"
    assert sent == []


def test_health_and_doctor_include_the_check() -> None:
    import inspect

    from boxmunge.commands import check_all, doctor, health_cmd
    assert "check_docker_userns" in inspect.getsource(health_cmd._checks)
    assert "check_docker_userns" in inspect.getsource(doctor.run_doctor)
    assert "alert_docker_userns" in inspect.getsource(check_all.run_check_all)


def test_check_all_exits_critical_on_an_error_even_without_projects(paths, monkeypatch) -> None:
    from boxmunge.commands.check_all import run_check_all
    remap_box(paths, monkeypatch)
    monkeypatch.setattr(offset, "docker_info", lambda: {**remapped_info(), "SecurityOptions": []})
    monkeypatch.setattr(hc, "notify", lambda *a, **kw: True)
    paths.projects.rmdir()
    assert run_check_all(paths, read_only=False) == 2


def test_unreadable_config_on_an_unremapped_box_only_warns(paths) -> None:
    paths.config_file.write_text("hostname: [unclosed\n")
    check = hc.check_docker_userns(paths)
    assert check.status == "warn" and "cannot tell" in check.detail


def test_unreachable_daemon_on_an_unremapped_box_only_warns(paths, monkeypatch) -> None:
    def down():
        raise offset.RemapError("cannot ask the Docker daemon whether it is remapped: down")
    monkeypatch.setattr(offset, "docker_info", down)
    sent = []
    monkeypatch.setattr(hc, "notify", lambda *a, **kw: sent.append(a) or True)
    assert hc.alert_docker_userns(paths, now=T0).status == "warn"
    assert sent == []


def test_unreachable_daemon_on_a_remapped_box_is_an_error(paths, monkeypatch) -> None:
    remap_box(paths, monkeypatch)
    def down():
        raise offset.RemapError("cannot ask the Docker daemon whether it is remapped: down")
    monkeypatch.setattr(offset, "docker_info", down)
    assert hc.check_docker_userns(paths).status == "error"


def test_undelivered_alert_is_retried_on_the_next_run(paths, monkeypatch) -> None:
    remap_box(paths, monkeypatch)
    monkeypatch.setattr(offset, "docker_info", lambda: {**remapped_info(), "SecurityOptions": []})
    delivered = iter([False, True, True])
    sent = []
    monkeypatch.setattr(hc, "notify",
                        lambda *a, **kw: sent.append(a) or next(delivered))
    hc.alert_docker_userns(paths, now=T0)
    hc.alert_docker_userns(paths, now=T0 + timedelta(minutes=5))
    hc.alert_docker_userns(paths, now=T0 + timedelta(minutes=10))
    assert len(sent) == 2


@pytest.mark.parametrize("content", ["{not json", '["a"]', '{"k": 5}', '{"k": "yesterday"}',
                                     '{"k": "2026-10-16T00:00:00"}'])
def test_unusable_alert_state_is_reported_and_replaced(paths, monkeypatch, capsys,
                                                       content) -> None:
    remap_box(paths, monkeypatch)
    monkeypatch.setattr(offset, "docker_info", lambda: {**remapped_info(), "SecurityOptions": []})
    (paths.state / "userns-alert.json").write_text(content)
    sent = []
    monkeypatch.setattr(hc, "notify", lambda *a, **kw: sent.append(a) or True)
    assert hc.alert_docker_userns(paths, now=T0).status == "error"
    assert len(sent) == 1 and "userns-alert.json" in capsys.readouterr().err
    hc.alert_docker_userns(paths, now=T0 + timedelta(hours=1))
    assert len(sent) == 1


def test_foreign_remap_identity_warns_and_names_the_way_out(paths, monkeypatch) -> None:
    (offset.ETC / "docker").mkdir()
    (offset.ETC / "docker" / "daemon.json").write_text('{"userns-remap": "default"}')
    monkeypatch.setattr(offset, "docker_info", lambda: remapped_info(165536))
    check = hc.check_docker_userns(paths)
    assert check.status == "warn" and "'default'" in check.detail
    assert "OPERATIONS.md" in check.detail


def test_unreadable_daemon_json_on_a_never_remapped_box_warns(paths) -> None:
    (offset.ETC / "docker").mkdir()
    (offset.ETC / "docker" / "daemon.json").write_text("{not json")
    assert hc.check_docker_userns(paths).status == "warn"


def test_symlinked_alert_state_is_not_followed(paths, monkeypatch, tmp_path, capsys) -> None:
    remap_box(paths, monkeypatch)
    monkeypatch.setattr(offset, "docker_info", lambda: {**remapped_info(), "SecurityOptions": []})
    elsewhere = tmp_path / "elsewhere.json"
    key = __import__("hashlib").sha256(hc.check_docker_userns(paths).detail.encode()).hexdigest()[:16]
    elsewhere.write_text('{"%s": "%s"}' % (key, T0.isoformat()))
    (paths.state / "userns-alert.json").symlink_to(elsewhere)
    sent = []
    monkeypatch.setattr(hc, "notify", lambda *a, **kw: sent.append(a) or True)
    hc.alert_docker_userns(paths, now=T0 + timedelta(minutes=1))
    assert len(sent) == 1 and "userns-alert.json" in capsys.readouterr().err
    assert elsewhere.read_text().startswith('{"%s"' % key)  # never written through


def test_future_alert_time_is_unusable_and_not_logged(paths, monkeypatch) -> None:
    remap_box(paths, monkeypatch)
    monkeypatch.setattr(offset, "docker_info", lambda: {**remapped_info(), "SecurityOptions": []})
    (paths.state / "userns-alert.json").write_text('{"k": "2999-01-01T00:00:00+00:00"}')
    sent = []
    monkeypatch.setattr(hc, "notify", lambda *a, **kw: sent.append(a) or True)
    hc.alert_docker_userns(paths, now=T0)
    assert len(sent) == 1
    assert "2999" not in paths.log_file.read_text()


def _as_root(monkeypatch) -> None:
    monkeypatch.setattr(hc, "_is_root", lambda: True)


def test_an_interrupted_migration_is_an_error(paths, monkeypatch) -> None:
    from boxmunge.userns.journal import FORWARD, Journal, save_journal
    save_journal(paths, Journal(FORWARD, "rebuilt", S, failed="volume shop_data: no space"))
    _as_root(monkeypatch)
    check = hc.check_docker_userns(paths)
    assert check.status == "error" and "interrupted at rebuilt" in check.detail
    assert "no space" in check.detail and "userns-migrate" in check.detail


def test_an_interrupted_rollback_names_the_rollback(paths, monkeypatch) -> None:
    from boxmunge.userns.journal import ROLLBACK, Journal, save_journal
    save_journal(paths, Journal(ROLLBACK, "rb-restored", S))
    _as_root(monkeypatch)
    detail = hc.check_docker_userns(paths).detail
    assert "rollback migration was interrupted at rb-restored" in detail
    assert "Finish it: sudo /opt/boxmunge/bin/boxmunge-upgrade userns-rollback" in detail


def test_the_journal_is_not_read_as_deploy(paths, monkeypatch) -> None:
    from boxmunge.userns.journal import FORWARD, Journal, save_journal
    save_journal(paths, Journal(FORWARD, "rebuilt", S))
    monkeypatch.setattr(hc, "_is_root", lambda: False)
    assert hc.check_docker_userns(paths).status == "warn"  # the unmigrated warning


def test_a_fresh_installs_committed_journal_is_ok(paths, monkeypatch) -> None:
    from boxmunge.userns.journal import FORWARD, Journal, save_journal
    remap_box(paths, monkeypatch)
    _caddyfile(paths)
    save_journal(paths, Journal(FORWARD, "committed", S, fresh_install=True))
    _as_root(monkeypatch)
    assert hc.check_docker_userns(paths).status == "ok"


def test_uncommitted_after_seven_days_warns_and_reminds(paths, monkeypatch) -> None:
    from boxmunge.userns.journal import FORWARD, Journal, save_journal
    remap_box(paths, monkeypatch)
    _caddyfile(paths)
    save_journal(paths, Journal(FORWARD, "applied", S, applied_at=T0.isoformat()))
    _as_root(monkeypatch)
    sent = []
    monkeypatch.setattr(hc, "notify", lambda p, title, body, **kw: sent.append(kw["priority"]) or True)
    assert hc.check_docker_userns(paths, now=T0 + timedelta(days=6)).status == "warn"
    check = hc.alert_docker_userns(paths, now=T0 + timedelta(days=8))
    assert check.status == "warn" and "userns-commit" in check.detail and sent == [0]
    hc.alert_docker_userns(paths, now=T0 + timedelta(days=8, hours=3))
    assert sent == [0]  # once a day


def test_a_commit_stopped_part_way_is_an_error(paths, monkeypatch) -> None:
    from boxmunge.userns.journal import FORWARD, Journal, save_journal
    save_journal(paths, Journal(FORWARD, "applied", S, applied_at=T0.isoformat(),
                                items={"commit-before": "100"}))
    _as_root(monkeypatch)
    check = hc.check_docker_userns(paths)
    assert check.status == "error" and "finish it: sudo" in check.detail


@pytest.mark.skipif(sys.platform != "linux", reason="reads /proc/locks: Linux only")
def test_a_migration_holding_the_lock_is_running_not_interrupted(paths, monkeypatch,
                                                                tmp_path) -> None:
    """Every normal migration passes through these phases: while it holds
    upgrade.lock, check-all must not page anyone about it."""
    import fcntl

    from boxmunge.userns.journal import FORWARD, Journal, save_journal
    save_journal(paths, Journal(FORWARD, "switched", S))
    _as_root(monkeypatch)
    paths.upgrade_lock.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(paths.upgrade_lock, os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        sent = []
        monkeypatch.setattr(hc, "notify", lambda *a, **kw: sent.append(a) or True)
        check = hc.alert_docker_userns(paths, now=T0)
        assert check.status == "warn" and "migration running" in check.detail and sent == []
    finally:
        os.close(fd)
    assert hc.check_docker_userns(paths).status == "error"  # released, still at switched


def test_soak_status_names_automatic_commit_time_even_with_upgrade_lock(paths, monkeypatch):
    from boxmunge.userns.journal import FORWARD, Journal, save_journal
    remap_box(paths, monkeypatch)
    _caddyfile(paths)
    save_journal(paths, Journal(FORWARD, "applied", S, applied_at=T0.isoformat()))
    _as_root(monkeypatch)
    monkeypatch.setattr(hc, "_lock_held", lambda paths: True)
    check = hc.check_docker_userns(paths, now=T0 + timedelta(hours=1))
    assert check.status == "ok"
    assert f"soaking until {(T0 + timedelta(hours=48)).isoformat()}; commits automatically if healthy" in check.detail


def test_past_soak_warns_with_the_blocking_reason(paths, monkeypatch):
    from boxmunge.userns.journal import FORWARD, Journal, save_journal
    remap_box(paths, monkeypatch)
    _caddyfile(paths)
    save_journal(paths, Journal(FORWARD, "applied", S, applied_at=T0.isoformat()))
    _as_root(monkeypatch)
    check = hc.check_docker_userns(paths, now=T0 + timedelta(hours=49))
    assert check.status == "warn" and "health record stale or missing" in check.detail


def test_internal_health_context_checks_physical_remap_during_commit(paths, monkeypatch):
    from boxmunge.userns.autocommit import HEALTH_CONTEXT
    from boxmunge.userns.journal import COMMIT_STARTED, FORWARD, Journal, save_journal
    remap_box(paths, monkeypatch)
    _caddyfile(paths)
    save_journal(paths, Journal(FORWARD, "applied", S, applied_at=T0.isoformat(), items={COMMIT_STARTED: "100"}))
    _as_root(monkeypatch)
    monkeypatch.setenv(HEALTH_CONTEXT, "1")
    assert hc.check_docker_userns(paths, now=T0 + timedelta(hours=49)).status == "ok"
    monkeypatch.setattr(offset, "docker_info", lambda: {**remapped_info(), "SecurityOptions": []})
    assert hc.check_docker_userns(paths, now=T0 + timedelta(hours=49)).status == "error"


def test_soak_status_shows_the_later_time_after_coverage_restarted(paths, monkeypatch):
    from boxmunge.userns import soak_ledger as ledger
    from boxmunge.userns.journal import FORWARD, Journal, save_journal
    remap_box(paths, monkeypatch)
    _caddyfile(paths)
    save_journal(paths, Journal(FORWARD, "applied", S, applied_at=T0.isoformat()))
    restarted = T0 + timedelta(hours=20)  # a power-off restarted coverage
    ledger.write_private(paths, ledger.LEDGER, {
        "version": 1, "applied_at": T0.isoformat(), "first_tick": restarted.isoformat(),
        "last_tick": (T0 + timedelta(hours=47)).isoformat(), "max_gap_s": 300, "last_bad": None})
    _as_root(monkeypatch)
    check = hc.check_docker_userns(paths, now=T0 + timedelta(hours=47))
    assert check.status == "ok"
    assert f"soaking until {(restarted + timedelta(hours=48)).isoformat()}" in check.detail


@pytest.mark.parametrize("fault", ["pgapp/db restarting", "pgapp/db health unhealthy", "crowdsec.service not running"])
def test_health_explains_clock_reset_without_turning_recovery_into_a_fault(paths, monkeypatch, fault):
    from boxmunge.userns import soak_ledger as ledger
    from boxmunge.userns.journal import FORWARD, Journal, save_journal
    remap_box(paths, monkeypatch)
    _caddyfile(paths)
    _as_root(monkeypatch)
    save_journal(paths, Journal(FORWARD, "applied", S, applied_at=T0.isoformat()))
    ledger.record_tick(paths, [], now=T0)
    reset = T0 + timedelta(minutes=5)
    ledger.record_tick(paths, [fault], now=reset)
    ledger.record_tick(paths, [], now=reset + timedelta(minutes=5))
    check = hc.check_docker_userns(paths, now=reset + timedelta(minutes=5))
    assert check.status == "ok"
    assert f"userns soak clock reset at {reset.isoformat()} because {fault}" in check.detail
    assert f"soaking until {(reset + ledger.COVERAGE).isoformat()}" in check.detail
