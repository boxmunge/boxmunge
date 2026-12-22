"""The nightly Docker patch: once a night inside the window, never while
another job, an upgrade or a project operation runs, never waking a project
meant to stay down, each package within its major, and with a verified
result (rolled back only when the daemon itself fails and a package changed)."""
from __future__ import annotations

import os
import stat
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import yaml

from boxmunge import docker_patch
from boxmunge import docker_patch_outcome as outcome
from boxmunge import docker_patch_record as rec
from boxmunge.docker_packages import parse_policy
from boxmunge.docker_patch_steps import PatchStepError
from boxmunge.paths import BoxPaths
from tests.test_docker_packages import POLICY

IN_WINDOW = datetime.fromisoformat("2026-12-02T05:20")
NIGHT = "2026-12-02"
TARGETS = {"docker-ce": "5:29.1.4-1~debian.13~trixie",
           "docker-ce-cli": "5:29.1.4-1~debian.13~trixie"}
PREVIOUS = {"docker-ce": "5:29.1.2-1~debian.13~trixie",
            "docker-ce-cli": "5:29.1.2-1~debian.13~trixie"}
UPGRADED = POLICY.replace("Installed: 5:29.1.2-1~debian.13~trixie",
                          "Installed: 5:29.1.4-1~debian.13~trixie")


class Box:
    """The host as the run sees it, and what the run did to it."""

    def __init__(self) -> None:
        self.policy = POLICY
        self.installs: list[tuple[dict[str, str], bool]] = []
        self.alerts: list[tuple[str, str, int]] = []
        self.restarted: list[tuple[str, str]] = []
        self.busy: list[str] = []
        self.holds: list[str] = []
        self.engine_problem: str | None = None
        self.remapped_after: dict[int, bool] = {}
        self.missing: list[str] = []
        self.refuse: set[str] = set()
        self.stopped: dict[str, list[str]] = {}
        self.running_in: dict[str, list[str]] = {}
        self.install_error: str | None = None
        self.error_changes = False


@pytest.fixture
def box(paths: BoxPaths, monkeypatch) -> Box:
    paths.config_file.write_text(yaml.safe_dump({"hostname": "box"}))
    state = Box()
    s = docker_patch.steps
    monkeypatch.setattr(s, "refresh_lists", lambda: None)
    monkeypatch.setattr(docker_patch.pkgs, "query", lambda: parse_policy(state.policy))
    monkeypatch.setattr(docker_patch.pkgs, "held", lambda: list(state.holds))

    def install(versions: dict[str, str], *, downgrade: bool = False) -> None:
        state.installs.append((dict(versions), downgrade))
        if state.install_error and not downgrade:
            if state.error_changes:
                state.policy = UPGRADED
            raise PatchStepError(state.install_error)
        state.policy = POLICY if downgrade else UPGRADED
    monkeypatch.setattr(s, "install", install)
    monkeypatch.setattr(s, "wait_for_daemon", lambda: None)
    monkeypatch.setattr(s, "restarting_containers", lambda: {"shop-web-1", "boxmunge-caddy"})
    monkeypatch.setattr(s, "userns_remapped",
                        lambda: state.remapped_after.get(len(state.installs), True))
    monkeypatch.setattr(s, "missing_after", lambda expected: list(state.missing))
    monkeypatch.setattr(s, "stopped_restartable", lambda p: state.stopped.get(p, []))
    monkeypatch.setattr(s, "running_in", lambda p: state.running_in.get(p, []))
    monkeypatch.setattr(docker_patch, "_busy", lambda: list(state.busy))
    monkeypatch.setattr(outcome, "engine_version_problem", lambda: state.engine_problem)

    def notify(paths, title, body, *, component, priority=0, project=None):
        state.alerts.append((title, body, priority))
    monkeypatch.setattr(outcome, "notify", notify)
    monkeypatch.setattr(docker_patch, "notify", notify)

    def restart(paths, project_dir, name, refused, result, *, component):
        state.restarted.append((name, component))
        (result.start_refused if name in state.refuse else result.succeeded).append(name)
    monkeypatch.setattr(outcome, "_restart_locked", restart)
    for name in ("shop", "blog"):
        (paths.projects / name).mkdir()
        (paths.projects / name / "manifest.yml").write_text("project: x\n")
    return state


def _record(paths: BoxPaths) -> dict:
    return rec.read_record(paths)


def _run(paths: BoxPaths, at: datetime = IN_WINDOW) -> int:
    return docker_patch.run_scheduled(paths, at)


def test_outside_the_window_nothing_runs(paths: BoxPaths, box: Box) -> None:
    assert _run(paths, datetime.fromisoformat("2026-12-02T03:30")) == 0
    assert box.installs == [] and _record(paths) == {}


def test_manual_holds_the_packages_whatever_the_time(paths: BoxPaths, box: Box) -> None:
    paths.config_file.write_text(yaml.safe_dump({
        "hostname": "box",
        "host_patching": {"docker": "manual", "accept_unpatched_docker": True}}))
    assert _run(paths) == 0 and box.installs == []


def test_manual_mode_failure_from_now_promises_no_retry(paths: BoxPaths, box: Box,
                                                        monkeypatch) -> None:
    paths.config_file.write_text(yaml.safe_dump({
        "hostname": "box",
        "host_patching": {"docker": "manual", "accept_unpatched_docker": True}}))
    monkeypatch.setattr(docker_patch, "held", lambda paths, name: name == "shop")
    box.stopped = {"shop": ["shop-web-1"]}
    assert docker_patch.run_now(paths) == 1
    body = box.alerts[-1][1]
    assert "docker-patch --now" in body and "tries again" not in body
    box.alerts.clear()
    box.stopped = {}
    box.remapped_after = {1: False}
    assert docker_patch.run_now(paths) == 1
    assert "To try again run" in box.alerts[-1][1]
    assert "tries the patch again" not in box.alerts[-1][1]


def test_unusable_host_patching_alerts_without_promising_a_retry(
        paths: BoxPaths, box: Box, monkeypatch) -> None:
    monkeypatch.setattr(docker_patch, "held", lambda paths, name: name == "shop")
    box.stopped = {"shop": ["shop-web-1"]}
    paths.config_file.write_text(yaml.safe_dump({
        "hostname": "box",
        "host_patching": {"docker": "sometimes"}}))
    assert docker_patch.run_now(paths) == 1
    box.stopped = {}
    box.remapped_after = {1: False}
    assert docker_patch.run_now(paths) == 1
    sent = [a for a in box.alerts if a[0].startswith("Docker patch")]
    assert [t for t, _, _ in sent] == ["Docker patch failed", "Docker patch rolled back"]
    for _, body, _ in sent:
        assert "The host_patching setting in boxmunge.yml could not be used" in body
        assert "tries again" not in body and "tries the patch again" not in body
        assert "docker-patch --now" in body


def test_an_unreadable_config_does_not_crash_the_failure_path(paths: BoxPaths, box: Box,
                                                              monkeypatch) -> None:
    monkeypatch.setattr(docker_patch, "held", lambda paths, name: name == "shop")
    box.stopped = {"shop": ["shop-web-1"]}
    paths.config_file.write_text("hostname: [unclosed")
    assert docker_patch.run_now(paths) == 1
    assert _record(paths)["result"] == "failed"
    assert "tries again" not in box.alerts[-1][1]


def _commands_end_their_sentence(body: str) -> None:
    import re
    for m in re.finditer(r"sudo boxmunge-server docker-patch --\w+", body):
        assert re.match(r"(\.(\s|$)|$)", body[m.end():]), body


@pytest.mark.parametrize("config", [
    {"docker": "manual", "accept_unpatched_docker": True}, {}, {"docker": "sometimes"}])
def test_every_command_in_an_alert_ends_its_sentence(
        paths: BoxPaths, box: Box, monkeypatch, config: dict) -> None:
    paths.config_file.write_text(yaml.safe_dump({
        "hostname": "box", "host_patching": config}))
    monkeypatch.setattr(docker_patch, "held", lambda paths, name: name == "shop")
    box.stopped = {"shop": ["shop-web-1"]}
    assert docker_patch.run_now(paths) == 1        # untouched
    box.stopped, box.remapped_after = {}, {1: False}
    assert docker_patch.run_now(paths) == 1        # rolled back
    box.remapped_after, box.missing = {}, ["shop-web-1"]
    box.policy = POLICY
    assert docker_patch.run_now(paths) == 1        # changed
    sent = [a for a in box.alerts if a[0].startswith("Docker patch")]
    assert len(sent) == 3
    for _, body, _ in sent:
        assert "(its docker-patching row)." in body
        _commands_end_their_sentence(body)


def test_in_the_window_it_patches_within_each_major_and_restarts_projects(
        paths: BoxPaths, box: Box) -> None:
    assert _run(paths) == 0
    assert box.installs == [(TARGETS, False)]
    assert box.restarted == [("blog", "docker-patch"), ("shop", "docker-patch")]
    record = _record(paths)
    assert (record["night"], record["result"], record["in_progress"]) == (NIGHT, "patched", False)
    assert record["last_success"] == NIGHT
    # The record is root's alone, beside the lock, out of the deploy-writable state/.
    st = os.stat(paths.docker_patch_state)
    assert paths.docker_patch_state.parent == paths.upgrade_root
    assert stat.S_IMODE(st.st_mode) == 0o600
    # The new majors (the Engine 30, containerd.io 2.x) are told once, never installed.
    assert [t for t, _, _ in box.alerts] == ["A new major version of a Docker package is available"]
    assert "containerd.io 2.2.1" in box.alerts[0][1]
    assert _run(paths, IN_WINDOW.replace(minute=50)) == 0
    assert len(box.installs) == 1 and len(box.alerts) == 1


@pytest.mark.parametrize("unit", ["boxmunge-maintenance.service", "boxmunge-jobs.service"])
def test_another_job_running_defers_to_the_next_tick(paths: BoxPaths, box: Box,
                                                     unit: str) -> None:
    box.busy = [unit]
    assert _run(paths) == 0
    assert box.installs == [] and _record(paths)["result"] == "deferred"
    box.busy = []
    assert _run(paths, IN_WINDOW.replace(minute=35)) == 0
    assert _record(paths)["result"] == "patched"


def test_the_job_runner_and_upgrade_lock_are_waited_for(paths: BoxPaths, box: Box) -> None:
    assert "boxmunge-jobs.service" in docker_patch.BUSY_UNITS
    from boxmunge.upgrade_state import upgrade_lock
    with upgrade_lock(paths):
        assert _run(paths) == 0
    assert box.installs == [] and "upgrade.lock" in _record(paths)["detail"]


def test_a_project_operation_holding_its_lock_defers(paths: BoxPaths, box: Box) -> None:
    from boxmunge.fileutil import project_lock
    with project_lock("shop", paths):
        assert _run(paths) == 0
    assert box.installs == [] and "shop is busy" in _record(paths)["detail"]


def test_a_held_project_the_restart_could_wake_stops_the_patch(
        paths: BoxPaths, box: Box, monkeypatch) -> None:
    monkeypatch.setattr(docker_patch, "held", lambda paths, name: name == "shop")
    box.stopped = {"shop": ["shop-web-1"]}
    assert _run(paths) == 1
    assert box.installs == [] and _record(paths)["result"] == "failed"
    assert "shop-web-1" in box.alerts[-1][1] and box.alerts[-1][0] == "Docker patch failed"
    assert "did not change any Docker package" in box.alerts[-1][1]
    assert "tries again in the next maintenance window" in box.alerts[-1][1]
    # The window retries by itself: the alert says when, not what to run.
    assert "sudo" not in box.alerts[-1][1]


def test_a_daemon_that_fails_its_checks_is_rolled_back(paths: BoxPaths, box: Box) -> None:
    box.remapped_after = {1: False}
    assert _run(paths) == 1
    assert box.installs == [(TARGETS, False), (PREVIOUS, True)]
    record = _record(paths)
    assert record["result"] == "rolled_back" and "remapping is off" in record["detail"]
    assert box.alerts[-1][0] == "Docker patch rolled back"
    assert "checked running again" in box.alerts[-1][1]


def test_no_rollback_when_the_repository_no_longer_offers_the_previous_version(
        paths: BoxPaths, box: Box) -> None:
    box.policy = POLICY.replace(
        " *** 5:29.1.2-1~debian.13~trixie 500\n        500 https://download.docker.com/"
        "linux/debian trixie/stable amd64 Packages\n        100 /var/lib/dpkg/status",
        " *** 5:29.1.2-1~debian.13~trixie 100\n        100 /var/lib/dpkg/status")
    box.engine_problem = "the Engine is below the minimum"
    assert _run(paths) == 1
    assert [d for _, d in box.installs] == [False]
    assert "no longer offers the previous docker-ce" in _record(paths)["detail"]


def test_an_apt_failure_that_changed_nothing_is_not_rolled_back(
        paths: BoxPaths, box: Box) -> None:
    box.install_error = "E: Held packages were changed and -y was used without --allow-change-held-packages."
    assert _run(paths) == 1
    assert box.installs == [(TARGETS, False)]
    record = _record(paths)
    assert record["result"] == "failed" and "No package changed" in record["detail"]
    assert record["in_progress"] is False


def test_an_apt_failure_after_changing_a_package_rolls_back(paths: BoxPaths, box: Box) -> None:
    box.install_error = "installing the Docker packages failed (exit 100): dpkg error"
    box.error_changes = True
    assert _run(paths) == 1
    assert box.installs == [(TARGETS, False), (PREVIOUS, True)]
    assert _record(paths)["result"] == "rolled_back"


def test_an_apt_hold_is_the_operators_and_noted_weekly_not_alerted(
        paths: BoxPaths, box: Box) -> None:
    box.holds = ["docker-ce"]
    assert _run(paths) == 0
    assert box.installs == [] and _record(paths)["result"] == "held"
    assert [(t, p) for t, _, p in box.alerts] == [("Docker packages held", 0)]
    assert _run(paths, IN_WINDOW + timedelta(days=1)) == 0
    assert len(box.alerts) == 1                      # within the week: no repeat
    noted = datetime.now().astimezone() - timedelta(days=8)
    rec.note(paths, hold_noted_at=noted.isoformat(timespec="seconds"))
    assert _run(paths, IN_WINDOW + timedelta(days=2)) == 0
    assert len(box.alerts) == 2


def test_containers_that_do_not_come_back_name_the_rollback_command(
        paths: BoxPaths, box: Box) -> None:
    box.missing = ["shop-web-1"]
    assert _run(paths) == 1
    assert [d for _, d in box.installs] == [False]
    detail = _record(paths)["detail"]
    assert "shop-web-1" in detail and "apt-get install --allow-downgrades" in detail


def test_a_project_its_start_check_refuses_is_named_without_a_rollback(
        paths: BoxPaths, box: Box) -> None:
    box.refuse = {"shop"}
    assert _run(paths) == 1
    detail = _record(paths)["detail"]
    assert "shop: its start check refused it" in detail and "--allow-downgrades" not in detail


def test_a_deferral_keeps_an_interrupted_runs_mark_and_versions(
        paths: BoxPaths, box: Box) -> None:
    started = {n: (PREVIOUS[n], TARGETS[n]) for n in TARGETS}
    rec.record(paths, NIGHT, "running", "installing", changes=started, in_progress=True)
    box.busy = ["boxmunge-backup.service"]
    assert _run(paths, IN_WINDOW.replace(minute=30)) == 0
    record = _record(paths)
    assert record["result"] == "deferred" and record["in_progress"] is True
    assert record["changes"] == {n: list(v) for n, v in started.items()}


def test_a_run_cut_short_is_finished_by_the_next(paths: BoxPaths, box: Box) -> None:
    box.policy = UPGRADED
    rec.record(paths, NIGHT, "running", "installing",
               changes={n: (PREVIOUS[n], TARGETS[n]) for n in TARGETS}, in_progress=True)
    assert _run(paths, IN_WINDOW.replace(minute=45)) == 0
    assert box.installs == [] and len(box.restarted) == 2
    record = _record(paths)
    assert record["result"] == "patched" and "docker-ce 5:29.1.2" in record["detail"]


def test_a_resumed_run_rolls_back_to_what_the_cut_short_run_found(
        paths: BoxPaths, box: Box) -> None:
    box.policy = UPGRADED
    rec.record(paths, NIGHT, "running", "installing",
               changes={n: (PREVIOUS[n], TARGETS[n]) for n in TARGETS}, in_progress=True)
    box.engine_problem = "the Engine is below the minimum"
    assert _run(paths, IN_WINDOW.replace(minute=45)) == 1
    assert box.installs == [(PREVIOUS, True)]


def test_no_automatic_rollback_across_a_major_version(paths: BoxPaths, box: Box) -> None:
    box.policy = UPGRADED
    rec.record(paths, NIGHT, "running", "installing", in_progress=True,
               changes={"containerd.io": ("1.7.27-1", "2.2.1-1~debian.13~trixie")})
    box.engine_problem = "the Engine is below the minimum"
    assert _run(paths, IN_WINDOW.replace(minute=45)) == 1
    assert box.installs == []
    assert "containerd.io changed major version" in _record(paths)["detail"]


def test_a_window_holding_the_os_reboot_is_refused(paths: BoxPaths, box: Box,
                                                    monkeypatch, tmp_path: Path) -> None:
    conf = tmp_path / "20auto-upgrades"
    conf.write_text('Unattended-Upgrade::Automatic-Reboot "true";\n'
                    'Unattended-Upgrade::Automatic-Reboot-Time "05:30";\n')
    monkeypatch.setattr("boxmunge.host_patching.AUTO_UPGRADES_CONF", conf)
    assert _run(paths) == 1
    assert box.installs == [] and "holds the OS reboot at 05:30" in _record(paths)["detail"]


def test_the_window_crossing_midnight_counts_as_one_night() -> None:
    from boxmunge.host_patching import parse_window
    window = parse_window("23:30-01:30")
    assert docker_patch.night_of(datetime.fromisoformat("2026-12-03T00:40"), window) == \
        docker_patch.night_of(datetime.fromisoformat("2026-12-02T23:50"), window) == NIGHT


def test_the_run_is_root_only(paths: BoxPaths, monkeypatch, capsys) -> None:
    """As deploy, the scheduled run is refused and --now never runs the patch
    in-process: it goes only to root's helper (tests/test_shell_desudo_routes.py)."""
    from boxmunge.commands import docker_patch_cmd
    monkeypatch.setattr(docker_patch_cmd.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(docker_patch_cmd, "BoxPaths", lambda: paths)
    monkeypatch.setattr(docker_patch, "run_now", lambda *a: pytest.fail("ran in-process"))
    with pytest.raises(SystemExit) as exc:
        docker_patch_cmd.cmd_docker_patch([])
    assert exc.value.code == 1 and "timer's" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        docker_patch_cmd.cmd_docker_patch(["--now"])
    assert exc.value.code == 1 and "no Docker patch helper yet" in capsys.readouterr().err


def test_the_service_unit_and_cli_name_agree() -> None:
    unit = Path(__file__).resolve().parents[1] / "systemd" / "boxmunge-docker-patch.service"
    assert "ExecStart=/opt/boxmunge/bin/boxmunge docker-patch\n" in unit.read_text()


def test_an_upgrade_in_probation_defers_the_patch_until_it_ends(paths: BoxPaths, box: Box) -> None:
    """The daemon restart would make the probation's health checks error and
    roll a healthy release back, so the run waits for the probation to end."""
    paths.probation.parent.mkdir(parents=True, exist_ok=True)
    paths.probation.write_text('{"version": "1.5.0"}\n')
    assert _run(paths) == 0
    assert box.installs == []
    assert _record(paths)["result"] == "deferred"
    assert _record(paths)["detail"] == "waiting: an upgrade is in probation"
    paths.probation.unlink()
    assert _run(paths, IN_WINDOW.replace(minute=35)) == 0
    assert _record(paths)["result"] == "patched"


def test_the_operators_run_now_is_not_held_by_probation(paths: BoxPaths, box: Box) -> None:
    paths.probation.parent.mkdir(parents=True, exist_ok=True)
    paths.probation.write_text('{"version": "1.5.0"}\n')
    assert docker_patch.run_now(paths) == 0
    assert len(box.installs) == 1
