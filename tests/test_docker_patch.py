"""The nightly Docker patch: once a night inside the window, never while
another job or project operation runs, never waking a project meant to stay
down, and with a verified result (rolled back when the daemon itself fails)."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest
import yaml

from boxmunge import docker_patch
from boxmunge.docker_packages import parse_policy
from boxmunge.docker_patch_steps import PatchStepError
from boxmunge.paths import BoxPaths
from tests.test_docker_packages import POLICY

IN_WINDOW = datetime.fromisoformat("2026-12-02T03:20")
TARGETS = {"docker-ce": "5:29.1.4-1~debian.13~trixie",
           "docker-ce-cli": "5:29.1.4-1~debian.13~trixie",
           "containerd.io": "2.2.1-1~debian.13~trixie"}

PREVIOUS = {"docker-ce": "5:29.1.2-1~debian.13~trixie",
            "docker-ce-cli": "5:29.1.2-1~debian.13~trixie", "containerd.io": "1.7.27-1"}
# The same, with the installed containerd.io still offered by the repository.
OFFERED = POLICY.replace(" *** 1.7.27-1 100\n        100 /var/lib/dpkg/status",
                         " *** 1.7.27-1 500\n        500 https://download.docker.com/linux/"
                         "debian trixie/stable amd64 Packages\n        100 /var/lib/dpkg/status")


class Box:
    """The host as the run sees it: what apt and docker answer, and what
    the run did."""

    def __init__(self) -> None:
        self.installs: list[tuple[dict[str, str], bool]] = []
        self.alerts: list[tuple[str, str]] = []
        self.restarted: list[tuple[str, str]] = []
        self.busy: list[str] = []
        self.engine_problem: str | None = None
        self.remapped = [True, True]          # before, after
        self.missing: list[str] = []
        self.stopped_always: dict[str, list[str]] = {}
        self.running_in: dict[str, list[str]] = {}
        self.install_error: str | None = None


@pytest.fixture
def box(paths: BoxPaths, monkeypatch) -> Box:
    from boxmunge.commands import upgrade_steps
    paths.config_file.write_text(yaml.safe_dump({"hostname": "box",
                                                 "admin_email": "ops@example.com"}))
    paths.upgrade_root.mkdir(mode=0o700, exist_ok=True)
    state = Box()
    s = docker_patch.steps
    monkeypatch.setattr(s, "refresh_lists", lambda: None)
    monkeypatch.setattr(docker_patch.pkgs, "query", lambda: parse_policy(POLICY))

    def install(versions: dict[str, str], *, downgrade: bool = False) -> None:
        state.installs.append((dict(versions), downgrade))
        if state.install_error and not downgrade:
            raise PatchStepError(state.install_error)
    monkeypatch.setattr(s, "install", install)
    monkeypatch.setattr(s, "wait_for_daemon", lambda: None)
    monkeypatch.setattr(s, "restarting_containers", lambda: {"shop-web-1", "boxmunge-caddy"})
    monkeypatch.setattr(s, "userns_remapped",
                        lambda: state.remapped[0 if not state.installs else 1])
    monkeypatch.setattr(s, "missing_after", lambda expected: list(state.missing))
    monkeypatch.setattr(s, "stopped_always", lambda p: state.stopped_always.get(p, []))
    monkeypatch.setattr(s, "running_in", lambda p: state.running_in.get(p, []))
    monkeypatch.setattr(docker_patch, "_busy", lambda: list(state.busy))
    monkeypatch.setattr(docker_patch, "engine_version_problem", lambda: state.engine_problem)
    monkeypatch.setattr(docker_patch, "notify",
                        lambda paths, title, body, **kw: state.alerts.append((title, body)))

    def restart(paths, project_dir, name, refused, result, *, component):
        state.restarted.append((name, component))
        result.succeeded.append(name)
    monkeypatch.setattr(docker_patch, "_restart_locked", restart)
    for name in ("shop", "blog"):
        (paths.projects / name).mkdir()
        (paths.projects / name / "manifest.yml").write_text("project: x\n")
    assert [d.name for d in upgrade_steps._project_dirs(paths)] == ["blog", "shop"]
    return state


def _record(paths: BoxPaths) -> dict:
    return docker_patch.read_record(paths)


def test_outside_the_window_nothing_runs(paths: BoxPaths, box: Box) -> None:
    assert docker_patch.run_scheduled(paths, datetime.fromisoformat("2026-12-02T12:00")) == 0
    assert box.installs == [] and _record(paths) == {}


def test_manual_holds_the_packages_whatever_the_time(paths: BoxPaths, box: Box) -> None:
    paths.config_file.write_text(yaml.safe_dump({
        "hostname": "box", "admin_email": "ops@example.com",
        "host_patching": {"docker": "manual", "accept_unpatched_docker": True}}))
    assert docker_patch.run_scheduled(paths, IN_WINDOW) == 0
    assert box.installs == []


def test_in_the_window_it_patches_within_the_major_and_restarts_projects(
        paths: BoxPaths, box: Box) -> None:
    assert docker_patch.run_scheduled(paths, IN_WINDOW) == 0
    assert box.installs == [(TARGETS, False)]
    assert box.restarted == [("blog", "docker-patch"), ("shop", "docker-patch")]
    record = _record(paths)
    assert (record["night"], record["result"], record["in_progress"]) == \
        ("2026-12-02", "patched", False)
    # The newer Engine major is told once, never installed.
    assert [t for t, _ in box.alerts] == ["A new Docker Engine major version is available"]
    # Once a night: the next tick in the same window does nothing.
    assert docker_patch.run_scheduled(paths, IN_WINDOW.replace(minute=50)) == 0
    assert len(box.installs) == 1 and len(box.alerts) == 1


def test_another_job_running_defers_to_the_next_tick(paths: BoxPaths, box: Box) -> None:
    box.busy = ["boxmunge-maintenance.service"]
    assert docker_patch.run_scheduled(paths, IN_WINDOW) == 0
    assert box.installs == [] and _record(paths)["result"] == "deferred"
    box.busy = []
    assert docker_patch.run_scheduled(paths, IN_WINDOW.replace(minute=35)) == 0
    assert _record(paths)["result"] == "patched"


def test_a_project_operation_holding_its_lock_defers(paths: BoxPaths, box: Box) -> None:
    from boxmunge.fileutil import project_lock
    with project_lock("shop", paths):
        assert docker_patch.run_scheduled(paths, IN_WINDOW) == 0
    assert box.installs == [] and "shop is busy" in _record(paths)["detail"]


def test_a_held_project_that_the_restart_would_wake_stops_the_patch(
        paths: BoxPaths, box: Box, monkeypatch) -> None:
    monkeypatch.setattr(docker_patch, "_held", lambda paths, name: name == "shop")
    box.stopped_always = {"shop": ["shop-web-1"]}
    assert docker_patch.run_scheduled(paths, IN_WINDOW) == 1
    assert box.installs == [] and _record(paths)["result"] == "failed"
    assert "shop-web-1" in box.alerts[-1][1] and box.alerts[-1][0] == "Docker patch failed"


def test_a_daemon_that_fails_its_checks_is_rolled_back(
        paths: BoxPaths, box: Box, monkeypatch) -> None:
    monkeypatch.setattr(docker_patch.pkgs, "query", lambda: parse_policy(OFFERED))
    box.remapped = [True, False]
    assert docker_patch.run_scheduled(paths, IN_WINDOW) == 1
    assert box.installs == [(TARGETS, False), (PREVIOUS, True)]
    record = _record(paths)
    assert record["result"] == "failed" and "user-namespace remapping is off" in record["detail"]
    assert "rollback to the previous versions failed too" in record["detail"]


def test_a_rollback_needs_every_previous_version_still_offered(
        paths: BoxPaths, box: Box) -> None:
    """containerd.io 1.7.27-1 is only in dpkg's status file: no rollback is
    attempted, and the alert says why."""
    box.engine_problem = "Docker Engine 27.0.0 is older than 28.0.0"
    assert docker_patch.run_scheduled(paths, IN_WINDOW) == 1
    assert [d for _, d in box.installs] == [False]
    record = _record(paths)
    assert record["result"] == "failed" and "no longer offers the previous containerd.io" in record["detail"]
    assert box.alerts[-1][0] == "Docker patch failed"


def test_a_failed_install_rolls_back_when_it_can(
        paths: BoxPaths, box: Box, monkeypatch) -> None:
    monkeypatch.setattr(docker_patch.pkgs, "query", lambda: parse_policy(OFFERED))
    box.install_error = "installing the Docker packages failed (exit 100): dpkg error"
    assert docker_patch.run_scheduled(paths, IN_WINDOW) == 1
    assert box.installs == [(TARGETS, False), (PREVIOUS, True)]
    record = _record(paths)
    assert record["result"] == "rolled_back" and "dpkg error" in record["detail"]
    assert box.alerts[-1][0] == "Docker patch rolled back"


def test_a_project_that_does_not_come_back_is_reported_not_rolled_back(
        paths: BoxPaths, box: Box) -> None:
    box.missing = ["shop-web-1"]
    assert docker_patch.run_scheduled(paths, IN_WINDOW) == 1
    assert [d for _, d in box.installs] == [False]
    detail = _record(paths)["detail"]
    assert "shop-web-1" in detail and "apt-get install --allow-downgrades" in detail


def test_a_held_project_found_running_after_the_patch_is_reported(
        paths: BoxPaths, box: Box, monkeypatch) -> None:
    monkeypatch.setattr(docker_patch, "_held", lambda paths, name: name == "blog")
    box.running_in = {"blog": ["blog-web-1"]}
    assert docker_patch.run_scheduled(paths, IN_WINDOW) == 1
    assert "meant to stay down are running: blog" in _record(paths)["detail"]


def test_a_run_cut_short_is_finished_by_the_next(paths: BoxPaths, box: Box,
                                                 monkeypatch) -> None:
    current = POLICY.replace("Installed: 5:29.1.2-1~debian.13~trixie",
                             "Installed: 5:29.1.4-1~debian.13~trixie")
    current = current.replace("Installed: 1.7.27-1", "Installed: 2.2.1-1~debian.13~trixie")
    monkeypatch.setattr(docker_patch.pkgs, "query", lambda: parse_policy(current))
    started = {n: (PREVIOUS[n], TARGETS[n]) for n in TARGETS}
    docker_patch._record(paths, "2026-12-02", "running", "installing", changes=started,
                         in_progress=True)
    assert docker_patch.run_scheduled(paths, IN_WINDOW.replace(minute=45)) == 0
    assert box.installs == [] and len(box.restarted) == 2
    record = _record(paths)
    assert record["result"] == "patched" and "containerd.io 1.7.27-1 -> 2.2.1" in record["detail"]


def test_a_resumed_run_rolls_back_to_what_the_cut_short_run_found(
        paths: BoxPaths, box: Box, monkeypatch) -> None:
    current = OFFERED.replace("Installed: 5:29.1.2-1~debian.13~trixie",
                              "Installed: 5:29.1.4-1~debian.13~trixie")
    current = current.replace("Installed: 1.7.27-1", "Installed: 2.2.1-1~debian.13~trixie")
    monkeypatch.setattr(docker_patch.pkgs, "query", lambda: parse_policy(current))
    docker_patch._record(paths, "2026-12-02", "running", "installing",
                         changes={n: (PREVIOUS[n], TARGETS[n]) for n in TARGETS},
                         in_progress=True)
    box.engine_problem = "the Engine is below the minimum"
    assert docker_patch.run_scheduled(paths, IN_WINDOW.replace(minute=45)) == 1
    assert box.installs == [(PREVIOUS, True)]


def test_the_window_crossing_midnight_counts_as_one_night() -> None:
    from boxmunge.host_patching import parse_window
    window = parse_window("23:30-01:30")
    assert docker_patch.night_of(datetime.fromisoformat("2026-12-03T00:40"), window) == \
        docker_patch.night_of(datetime.fromisoformat("2026-12-02T23:50"), window) == "2026-12-02"


def test_the_run_is_root_only(paths: BoxPaths, monkeypatch, capsys) -> None:
    from boxmunge.commands import docker_patch_cmd
    monkeypatch.setattr(docker_patch_cmd.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(docker_patch_cmd, "BoxPaths", lambda: paths)
    with pytest.raises(SystemExit) as exc:
        docker_patch_cmd.cmd_docker_patch(["--now"])
    assert exc.value.code == 1 and "run it as root" in capsys.readouterr().err


def test_the_service_unit_and_cli_name_agree() -> None:
    unit = Path(__file__).resolve().parents[1] / "systemd" / "boxmunge-docker-patch.service"
    assert "ExecStart=/opt/boxmunge/bin/boxmunge docker-patch\n" in unit.read_text()
