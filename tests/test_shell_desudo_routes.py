# SPDX-License-Identifier: Apache-2.0
"""Deploy-shell routes added in 0.13.6: `upgrade --clear-blocklist VER` and
`docker-patch --status|--now`, each a fixed form that refuses anything else,
and root's fixed boxmunge-docker-patch wrapper."""
from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from boxmunge.commands import docker_patch_cmd
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.shell import ALLOWED_COMMANDS, operator_only_reason, run_command

pytestmark = pytest.mark.usefixtures("owner_session")

REPO = Path(__file__).resolve().parents[1]
SHIM = "/opt/boxmunge/bin/boxmunge-upgrade"


# --- upgrade --clear-blocklist ----------------------------------------------

@patch("boxmunge.shell.subprocess.run")
def test_clear_blocklist_routes_to_the_shim_verb(mock_run: MagicMock) -> None:
    mock_run.return_value = MagicMock(returncode=0)
    assert run_command("upgrade", ["--clear-blocklist", "0.13.6"]) == 0
    mock_run.assert_called_once_with(["sudo", "-n", SHIM, "clear-blocklist", "0.13.6"])


@pytest.mark.parametrize("args", [
    ["--clear-blocklist"], ["--clear-blocklist", "0.13.6", "0.13.7"],
    ["--clear-blocklist", "0.13.6", "--force"], ["--clear-blocklist", "--target"],
    ["--clear-blocklist", "v0.13.6"], ["--clear-blocklist", "0.13"],
    ["--clear-blocklist", "0.13.6; id"], ["--clear-blocklist", "-n"], ["--clear-blocklist", ""],
    ["--clear-blocklist=0.13.6"], ["clear-blocklist", "0.13.6"],
])
@patch("boxmunge.shell.subprocess.run")
def test_clear_blocklist_refuses_every_other_form(
    mock_run: MagicMock, args: list[str], capsys: pytest.CaptureFixture[str],
) -> None:
    assert run_command("upgrade", args) == 2
    mock_run.assert_not_called()
    assert "ERROR:" in capsys.readouterr().err


# --- docker-patch ----------------------------------------------------------

def test_docker_patch_is_a_deploy_shell_command() -> None:
    assert "docker-patch" in ALLOWED_COMMANDS


@pytest.mark.parametrize("args", [["--status"], ["--now"], ["--help"], ["-h"]])
def test_docker_patch_status_and_now_pass(args: list[str]) -> None:
    assert operator_only_reason("docker-patch", args) is None


@pytest.mark.parametrize("args", [
    [], ["--now", "--status"], ["--status", "--now"], ["--now", "--yes"], ["--now", "x"],
    ["--status", "--json"], ["now"], ["--now=1"], ["--dry-run"], ["--now", "--now"],
])
@patch("boxmunge.shell.subprocess.run")
def test_docker_patch_refuses_every_other_form(
    mock_run: MagicMock, args: list[str], capsys: pytest.CaptureFixture[str],
) -> None:
    assert run_command("docker-patch", args) == 1
    mock_run.assert_not_called()
    assert "Not available in the deploy shell" in capsys.readouterr().err


@patch("boxmunge.shell.subprocess.run")
def test_docker_patch_now_runs_as_deploy(mock_run: MagicMock) -> None:
    mock_run.return_value = MagicMock(returncode=0)
    assert run_command("docker-patch", ["--now"]) == 0
    mock_run.assert_called_once_with(["boxmunge-server", "docker-patch", "--now"])


@pytest.fixture
def as_deploy(monkeypatch, tmp_path):
    monkeypatch.setattr(docker_patch_cmd.os, "geteuid", lambda: 1000)
    paths = MagicMock()
    paths.bin = tmp_path / "bin"
    paths.bin.mkdir()
    monkeypatch.setattr(docker_patch_cmd, "BoxPaths", lambda: paths)
    return paths


def test_deploy_now_runs_only_the_fixed_helper(as_deploy, monkeypatch) -> None:
    (as_deploy.bin / "boxmunge-docker-patch").write_text("")
    calls = []

    def fake_run(argv, **kw):
        calls.append((argv, kw))
        return subprocess.CompletedProcess(argv, 0)
    monkeypatch.setattr(docker_patch_cmd.subprocess, "run", fake_run)
    with pytest.raises(SystemExit) as done:
        docker_patch_cmd.cmd_docker_patch(["--now"])
    assert done.value.code == 0
    assert calls[0][0] == ["sudo", "-n", str(as_deploy.bin / "boxmunge-docker-patch"), "now"]
    assert calls[0][1]["env"] == {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
    assert calls[0][1]["stdin"] == subprocess.DEVNULL


def test_deploy_now_passes_the_helpers_failure_on(as_deploy, monkeypatch) -> None:
    (as_deploy.bin / "boxmunge-docker-patch").write_text("")
    monkeypatch.setattr(docker_patch_cmd.subprocess, "run",
                        lambda argv, **kw: subprocess.CompletedProcess(argv, 3))
    with pytest.raises(SystemExit) as done:
        docker_patch_cmd.cmd_docker_patch(["--now"])
    assert done.value.code == 3


def test_deploy_now_without_the_helper_says_to_upgrade(as_deploy, monkeypatch, capsys) -> None:
    monkeypatch.setattr(docker_patch_cmd.subprocess, "run",
                        lambda *a, **kw: pytest.fail("no helper, no sudo"))
    with pytest.raises(SystemExit) as done:
        docker_patch_cmd.cmd_docker_patch(["--now"])
    assert done.value.code == 1
    assert "no Docker patch helper yet" in capsys.readouterr().err


def test_deploy_scheduled_run_is_refused(as_deploy, monkeypatch, capsys) -> None:
    monkeypatch.setattr(docker_patch_cmd.subprocess, "run", lambda *a, **kw: pytest.fail("no sudo"))
    with pytest.raises(SystemExit) as done:
        docker_patch_cmd.cmd_docker_patch([])
    assert done.value.code == 1
    assert "timer's" in capsys.readouterr().err


def test_deploy_status_shows_roots_result(as_deploy, monkeypatch, capsys) -> None:
    import boxmunge.root_health as root_health
    monkeypatch.setattr(root_health, "root_check", lambda paths, name: HealthCheck(
        name, "warn", "pending: docker-ce 1 -> 2 (root's check, 3 min ago)"))
    with pytest.raises(SystemExit) as done:
        docker_patch_cmd.cmd_docker_patch(["--status"])
    assert done.value.code == 0
    assert capsys.readouterr().out.startswith("Docker patching: WARN: pending: docker-ce 1 -> 2")


def test_deploy_status_without_a_root_result_fails(as_deploy, monkeypatch, capsys) -> None:
    import boxmunge.root_health as root_health
    monkeypatch.setattr(root_health, "root_check", lambda paths, name: None)
    with pytest.raises(SystemExit) as done:
        docker_patch_cmd.cmd_docker_patch(["--status"])
    assert done.value.code == 1


# --- root's wrapper --------------------------------------------------------

@pytest.fixture
def wrapper(tmp_path):
    root = tmp_path / "root"
    (root / "bin").mkdir(parents=True)
    subprocess.run(["bash", str(REPO / "bootstrap/docker-patch.sh")],
                   env={"PATH": os.environ["PATH"], "BOXMUNGE_ROOT": str(root)}, check=True)
    return root / "bin/boxmunge-docker-patch"


@pytest.mark.parametrize("args", [
    [], ["now", "now"], ["--now"], ["now", "--status"], ["status"], ["now;id"], ["NOW"], [""],
])
def test_the_wrapper_accepts_nothing_but_now(wrapper, args) -> None:
    result = subprocess.run([str(wrapper), *args], capture_output=True, text=True)
    assert result.returncode == 64 and result.stdout == ""
    assert result.stderr.startswith("boxmunge-docker-patch: ")


def _local(wrapper, tmp_path, unit_rc: int, status_rc: int, *, announce_rc: int = 0,
           busy: str = "", busy_after_run: bool = False) -> Path:
    """The wrapper with fake systemd-run, systemctl and python. `busy` names a
    unit systemctl reports active; `busy_after_run` makes systemd-run mark
    boxmunge-docker-patch-now active (as when it was already running)."""
    log = tmp_path / "log"
    run = tmp_path / "systemd-run"
    mark = f'touch {tmp_path}/active-boxmunge-docker-patch-now.service\n' if busy_after_run else ""
    run.write_text(f'#!/bin/sh\necho "systemd-run $*" >> {log}\n{mark}exit {unit_rc}\n')
    ctl = tmp_path / "systemctl"
    ctl.write_text(f'#!/bin/sh\n[ "$1 $2" = "is-active --quiet" ] || exit 9\n'
                   f'[ -e "{tmp_path}/active-$3" ]\n')
    if busy:
        (tmp_path / f"active-{busy}").write_text("")
    py = tmp_path / "python"
    py.write_text(f'#!/bin/sh\necho "python $*" >> {log}\nenv | sort >> {log}\n'
                  f'[ "$2" = -c ] && exit {announce_rc}\nexit {status_rc}\n')
    for f in (run, ctl, py):
        f.chmod(0o755)
    local = tmp_path / "wrapper"
    local.write_text(wrapper.read_text().replace("/usr/bin/systemd-run", str(run))
                     .replace("/usr/bin/systemctl", str(ctl))
                     .replace("/opt/boxmunge/env-active/bin/python", str(py)))
    return local


def _calls(tmp_path) -> list[str]:
    return [line for line in (tmp_path / "log").read_text().splitlines()
            if line.startswith(("systemd-run", "python"))]


def test_the_wrapper_announces_then_starts_a_unit_then_shows_the_state(wrapper, tmp_path) -> None:
    assert stat.S_IMODE(wrapper.stat().st_mode) == 0o755
    local = _local(wrapper, tmp_path, 0, 0)
    result = subprocess.run(["sh", str(local), "now"], capture_output=True, text=True,
                            env={"PATH": os.environ["PATH"], "PYTHONPATH": "/evil", "SUDO_USER": "deploy"})
    assert result.returncode == 0
    calls = _calls(tmp_path)
    assert calls[0].startswith("python -I -c ") and calls[0].endswith(" deploy")
    assert calls[1] == ("systemd-run --quiet --wait --collect --unit=boxmunge-docker-patch-now "
                        "--property=Type=oneshot --property=TimeoutStartSec=2h "
                        "/opt/boxmunge/bin/boxmunge docker-patch --now")
    assert calls[2] == "python -I -m boxmunge docker-patch --status"
    log = (tmp_path / "log").read_text().splitlines()
    assert not any(line.startswith(("PYTHONPATH=", "PYTHONSAFEPATH=")) for line in log)


def test_the_announce_line_names_the_module(wrapper) -> None:
    text = wrapper.read_text()
    assert "from boxmunge.docker_patch_notice import announce; announce(sys.argv[1])" in text
    assert text.index("docker_patch_notice") < text.index("systemd-run --quiet")


@pytest.mark.parametrize("unit_rc,status_rc,expected", [(0, 0, 0), (1, 0, 1), (0, 2, 2), (4, 2, 4)])
def test_the_wrapper_exits_with_the_patch_runs_status(wrapper, tmp_path, unit_rc, status_rc,
                                                     expected) -> None:
    local = _local(wrapper, tmp_path, unit_rc, status_rc)
    result = subprocess.run(["sh", str(local), "now"], capture_output=True, text=True,
                            env={"PATH": os.environ["PATH"]})
    assert result.returncode == expected


@pytest.mark.parametrize("busy", ["boxmunge-docker-patch-now.service", "boxmunge-docker-patch.service"])
def test_a_running_patch_is_said_and_nothing_starts(wrapper, tmp_path, busy) -> None:
    local = _local(wrapper, tmp_path, 0, 0, busy=busy)
    result = subprocess.run(["sh", str(local), "now"], capture_output=True, text=True,
                            env={"PATH": os.environ["PATH"], "SUDO_USER": "deploy"})
    assert result.returncode == 75 and "a patch is already running" in result.stderr
    assert not (tmp_path / "log").exists()   # no notice, no unit


def test_a_unit_started_meanwhile_is_said(wrapper, tmp_path) -> None:
    local = _local(wrapper, tmp_path, 1, 0, busy_after_run=True)
    result = subprocess.run(["sh", str(local), "now"], capture_output=True, text=True,
                            env={"PATH": os.environ["PATH"], "SUDO_USER": "deploy"})
    assert result.returncode == 75 and "a patch is already running" in result.stderr


def test_no_record_no_patch(wrapper, tmp_path) -> None:
    local = _local(wrapper, tmp_path, 0, 0, announce_rc=1)
    result = subprocess.run(["sh", str(local), "now"], capture_output=True, text=True,
                            env={"PATH": os.environ["PATH"], "SUDO_USER": "deploy"})
    assert result.returncode == 1 and "nothing was started" in result.stderr
    assert not any(c.startswith("systemd-run") for c in _calls(tmp_path))


def test_announce_logs_the_caller_and_sends_the_notice(monkeypatch) -> None:
    from boxmunge import docker_patch_notice as notice
    logged, sent = [], []
    monkeypatch.setattr(notice, "log_operation", lambda c, m, p, detail=None: logged.append((m, detail)))
    monkeypatch.setattr(notice, "notify", lambda p, t, b, **kw: sent.append((t, b, kw)) or True)
    notice.announce("deploy", paths=MagicMock())
    assert logged == [("Docker patch --now started from the deploy shell by deploy",
                       {"sudo_user": "deploy"})]
    assert sent == [(notice.TITLE, "Docker patch started from the deploy shell; every container restarts.",
                     {"component": "docker-patch", "priority": 0})]
    with pytest.raises(ValueError):
        notice.announce("deploy; rm", paths=MagicMock())


def test_clear_blocklist_logs_sudo_user() -> None:
    shim = (REPO / "scripts/boxmunge-upgrade").read_text()
    body = shim[shim.index("cmd_clear_blocklist() {"):]
    body = body[:body.index("\n}\n")]
    assert 'bm_log info upgrade "Cleared $version from the blocklist (by $(printable "${SUDO_USER:-root}"))"' in body


def test_install_and_upgrade_refresh_the_wrapper() -> None:
    assert "bootstrap/docker-patch.sh" in (REPO / "install.sh").read_text()
    assert "bootstrap/docker-patch.sh" in (REPO / "scripts/boxmunge-upgrade.d/system.sh").read_text()
    sudoers = subprocess.run(
        ["bash", "-c", "source scripts/boxmunge-upgrade.d/system.sh; BIN_DIR=/root/bin; sudoers_rule"],
        cwd=REPO, capture_output=True, text=True, check=True).stdout
    alias = next(line for line in sudoers.splitlines() if line.startswith("Cmnd_Alias"))
    entries = alias.split(" = ", 1)[1].split(", ")
    assert [e for e in entries if "boxmunge-docker-patch" in e] == ["/root/bin/boxmunge-docker-patch now"]
    assert [e for e in entries if "clear-blocklist" in e] == ["/root/bin/boxmunge-upgrade clear-blocklist *"]
