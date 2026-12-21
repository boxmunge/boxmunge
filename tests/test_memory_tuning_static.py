"""Memory and IO tuning install.sh applies on every install and upgrade:
THP on madvise, the AIDE daily check's priority. Run in bash on temp paths."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BOOTSTRAP = REPO / "bootstrap"
INSTALL = (REPO / "install.sh").read_text()


def _run(script: str, **env: str) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", str(BOOTSTRAP / script)], capture_output=True, text=True,
                          timeout=30, check=False, env={**os.environ, **env})


def test_thp_is_set_now_and_at_boot(tmp_path) -> None:
    thp, tmpfiles = tmp_path / "enabled", tmp_path / "d" / "boxmunge-thp.conf"
    thp.write_text("always [madvise] never\n")
    result = _run("thp.sh", BOXMUNGE_THP_FILE=str(thp), BOXMUNGE_THP_TMPFILES=str(tmpfiles))
    assert result.returncode == 0, result.stderr
    assert thp.read_text() == "madvise\n"
    assert "w /sys/kernel/mm/transparent_hugepage/enabled - - - - madvise\n" in tmpfiles.read_text()


def test_thp_is_skipped_quietly_where_the_file_is_missing(tmp_path) -> None:
    tmpfiles = tmp_path / "boxmunge-thp.conf"
    result = _run("thp.sh", BOXMUNGE_THP_FILE=str(tmp_path / "absent"),
                  BOXMUNGE_THP_TMPFILES=str(tmpfiles))
    assert result.returncode == 0 and "left as it is" in result.stdout
    assert not tmpfiles.exists()


def test_install_runs_thp_on_every_install_and_upgrade() -> None:
    assert 'bash "${SCRIPT_DIR}/bootstrap/thp.sh"' in INSTALL


def _journald(tmp_path, **files: str) -> tuple[subprocess.CompletedProcess, Path, Path]:
    conf_dir, main, log = tmp_path / "journald.conf.d", tmp_path / "journald.conf", tmp_path / "calls"
    conf_dir.mkdir()
    fake = tmp_path / "systemctl"
    fake.write_text(f'#!/bin/sh\necho "$@" >> {log}\n')
    fake.chmod(0o755)
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    main.write_text(files.pop("main", "[Journal]\n#SystemMaxUse=\n"))
    for name, text in files.items():
        (conf_dir / name).write_text(text)
    result = _run("journald-caps.sh", BOXMUNGE_JOURNALD_CONF_DIR=str(conf_dir),
                  BOXMUNGE_JOURNALD_CONF=str(main), BOXMUNGE_SYSTEMCTL=str(fake),
                  BOXMUNGE_SYSTEMD_RUN=str(run_dir))
    return result, conf_dir / "50-boxmunge-size.conf", log


def test_journald_caps_are_written_once_and_restart_journald_only_on_change(tmp_path) -> None:
    result, dropin, log = _journald(tmp_path)
    assert result.returncode == 0, result.stderr
    text = dropin.read_text()
    assert "SystemMaxUse=64M\n" in text and "RuntimeMaxUse=32M\n" in text
    assert "MaxFileSec" not in text and "MaxRetentionSec" not in text   # the retention drop-in's
    assert log.read_text() == "restart systemd-journald\n"
    again = _run("journald-caps.sh", BOXMUNGE_JOURNALD_CONF_DIR=str(dropin.parent),
                 BOXMUNGE_JOURNALD_CONF=str(tmp_path / "journald.conf"),
                 BOXMUNGE_SYSTEMCTL=str(tmp_path / "systemctl"),
                 BOXMUNGE_SYSTEMD_RUN=str(tmp_path / "run"))
    assert "already in place" in again.stdout and log.read_text().count("restart") == 1


def test_an_operators_own_journald_caps_are_left_alone(tmp_path) -> None:
    for kwargs in ({"main": "[Journal]\nSystemMaxUse=1G\n"}, {"10-mine.conf": "[Journal]\nRuntimeMaxUse=8M\n"}):
        sub = tmp_path / str(len(kwargs["main"] if "main" in kwargs else "x"))
        sub.mkdir()
        result, dropin, log = _journald(sub, **kwargs)
        assert "left as they are" in result.stdout
        assert not dropin.exists() and not log.exists()


def test_install_applies_journald_caps_on_every_install_and_upgrade() -> None:
    assert 'bash "${SCRIPT_DIR}/bootstrap/journald-caps.sh"' in INSTALL


def _aide(tmp_path, unit_exists: bool) -> tuple[subprocess.CompletedProcess, Path, Path]:
    fake, log = tmp_path / "systemctl", tmp_path / "calls"
    fake.write_text(f'#!/bin/sh\necho "$@" >> {log}\n[ "$1" = cat ] && exit {0 if unit_exists else 1}\nexit 0\n')
    fake.chmod(0o755)
    dropin_dir = tmp_path / "dailyaidecheck.service.d"
    result = _run("aide-priority.sh", BOXMUNGE_SYSTEMCTL=str(fake),
                  BOXMUNGE_AIDE_DROPIN_DIR=str(dropin_dir))
    return result, dropin_dir / "boxmunge-priority.conf", log


def test_aide_daily_check_yields_cpu_io_and_memory(tmp_path) -> None:
    result, dropin, log = _aide(tmp_path, True)
    assert result.returncode == 0, result.stderr
    text = dropin.read_text()
    for line in ("Nice=19", "IOSchedulingClass=idle", "CPUWeight=20", "MemoryHigh=300M"):
        assert f"\n{line}\n" in text
    assert "daemon-reload" in log.read_text()


def test_aide_priority_is_skipped_where_the_unit_is_missing(tmp_path) -> None:
    result, dropin, log = _aide(tmp_path, False)
    assert result.returncode == 0 and "not needed" in result.stdout
    assert not dropin.exists() and "daemon-reload" not in log.read_text()


def test_aide_excludes_docker_data_and_install_runs_the_priority_drop_in() -> None:
    aide = (BOOTSTRAP / "aide.sh").read_text()
    assert "\n!/var/lib/docker\n!/var/lib/containerd\n" in aide
    assert 'bash "${SCRIPT_DIR}/bootstrap/aide-priority.sh"' in INSTALL
