# SPDX-License-Identifier: Apache-2.0
"""A fresh install's first AIDE database: built after the installer's last step, once,
and only on a box installed without a database (bootstrap/aide.sh leaves the mark)."""
from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from boxmunge import aide_rebaseline as mod
from boxmunge.commands import aide_rebaseline_cmd as command
from tests.test_aide_rebaseline import box, report  # noqa: F401 -- box is a fixture
from tests.test_memory_tuning_static import _dropin, _run

GEN = mod.GENERATION


# --- bootstrap/aide.sh ---------------------------------------------------------

@pytest.fixture
def host(tmp_path):
    """aide.sh on a stand-in host whose apt-get makes AIDE's directories."""
    root, tools = tmp_path / "host", tmp_path / "tools"
    (root / "etc" / "cron.daily").mkdir(parents=True)
    tools.mkdir()
    conf = root / "etc" / "aide" / "aide.conf.d"
    for name, body in (("apt-get", f'[ ! -e {tmp_path}/apt-fails ] || exit 100\nmkdir -p {conf} {root}/var/lib/aide'),
                       ("aideinit", f"touch {tmp_path}/built"), ("aide", f"touch {tmp_path}/built"),
                       ("systemd-run", f"touch {tmp_path}/built")):
        (tools / name).write_text(f"#!/bin/sh\n{body}\n")
        (tools / name).chmod(0o755)
    up = tmp_path / "bm" / "upgrade-root"

    def run():
        return _run("aide.sh", PATH=f"{tools}:{os.environ['PATH']}", BOXMUNGE_HOST_ROOT=str(root),
                    BOXMUNGE_ROOT=str(tmp_path / "bm"), BOXMUNGE_AIDE_CONF_DIR=str(conf))
    run.root, run.conf, run.mark, run.marker = root, conf, up / "aide-first-build", up / "aide-rules-written"
    return run


def test_aide_sh_installs_aide_and_the_rules_and_builds_nothing(host, tmp_path) -> None:
    result = host()
    assert result.returncode == 0, result.stderr
    assert (host.conf / "90_boxmunge").exists() and (host.root / "etc/cron.daily/boxmunge-aide-check").exists()
    assert not (tmp_path / "built").exists() and not host.marker.exists()
    assert host.mark.stat().st_mode & 0o777 == 0o600 and host.mark.parent.stat().st_mode & 0o777 == 0o700


def test_an_install_cut_off_in_aide_sh_keeps_its_mark_when_run_again(host, tmp_path) -> None:
    (tmp_path / "apt-fails").touch()
    assert host().returncode != 0 and host.mark.exists()
    (host.root / "etc" / "aide").mkdir()   # half unpacked
    (tmp_path / "apt-fails").unlink()
    assert host().returncode == 0 and host.mark.exists()


def test_an_image_that_ships_aide_without_a_database_gets_the_mark(host) -> None:
    for there in ("etc/aide", "var/lib/aide", "usr/bin/aide"):
        (host.root / there).mkdir(parents=True)
    assert host().returncode == 0 and host.mark.exists()


@pytest.mark.parametrize("there", ["database", "marker"])
def test_no_mark_where_a_database_or_our_marker_was_there_before(host, there) -> None:
    """The marker without a database: a box that had one. Its loss is reported, not repaired."""
    file = host.marker if there == "marker" else host.root / "var/lib/aide/aide.db"
    file.parent.mkdir(parents=True)
    file.write_text(f"{GEN}\n")
    assert host().returncode == 0 and not host.mark.exists()


def test_only_the_first_time_bootstrap_runs_aide_sh() -> None:
    """The mark allows a build without a check, so nothing an upgrade runs may make it."""
    root = Path(__file__).resolve().parents[1]
    shell = [*root.glob("bootstrap/*.sh"), root / "install.sh", *root.glob("scripts/boxmunge-upgrade*/*"),
             root / "scripts" / "boxmunge-upgrade"]
    calls = {f.name for f in shell if f.is_file()
             if re.search(r"^\s*(source|bash|\.)\s.*/aide\.sh", f.read_text(), re.M)}
    assert calls == {"init-host.sh"}
    guard = 'if [[ ! -f "${BOXMUNGE_ROOT}/config/boxmunge.yml" ]]; then'
    fresh_only = (root / "install.sh").read_text().split(guard, 1)[1].split("\nelse\n", 1)[0]
    assert "bootstrap/init-host.sh" in fresh_only
    assert (root / "install.sh").read_text().count("bootstrap/init-host.sh") == 1


# --- bootstrap/aide-dropin.sh, at the end of install.sh ------------------------

def test_the_end_of_the_install_starts_the_first_build_and_the_daily_check_waits_for_it(tmp_path) -> None:
    (tmp_path / "up").mkdir()
    (tmp_path / "up" / "aide-first-build").touch()
    result, conf, runs = _dropin(tmp_path, BOXMUNGE_AIDE_RULES_ONLY="1")   # aide.sh, mid-install
    assert result.returncode == 0 and runs == "" and (conf / "90_boxmunge").exists()
    assert not (tmp_path / "up" / "marker").exists()
    result, _, runs = _dropin(tmp_path)
    assert result.returncode == 0 and "building its first database" in result.stdout
    assert runs.strip() == ("--unit=boxmunge-aide-rebaseline --collect --property=Nice=19 --property=IOSchedulingClass=idle "
                            "--property=Type=oneshot --property=Before=dailyaidecheck.service --no-block "
                            "/opt/bm/env-b/bin/boxmunge-server _aide-rebaseline")
    (tmp_path / "up" / "marker").write_text(f"{GEN}\n")   # it was built
    (tmp_path / "up" / "aide-first-build").unlink()
    (tmp_path / "runs").unlink()
    result, _, runs = _dropin(tmp_path)
    assert result.returncode == 0 and runs == ""


# --- _aide-rebaseline ----------------------------------------------------------

@pytest.fixture
def fresh(box, paths, monkeypatch):  # noqa: F811
    """A box whose install left the mark, before any database; `run` is the background job."""
    box.db.unlink()
    paths.aide_first_build.touch()
    monkeypatch.setattr(command, "BoxPaths", lambda: paths)
    monkeypatch.setattr(command, "running_as_root", lambda: True)
    monkeypatch.setattr(command, "_wait_until_live", lambda paths: None)

    def run() -> int:
        try:
            command.cmd_aide_rebaseline([])
        except SystemExit as stop:
            return stop.code
        return 0
    box.job = run
    return box


def test_the_first_database_is_built_without_a_check(fresh, paths) -> None:
    fresh.private.write_text("cut off")   # an earlier build's
    assert fresh.job() == 0
    assert fresh.db.read_text() == "new\n" and fresh.db.stat().st_mode & 0o777 == 0o600
    assert "--check" not in fresh.log.read_text() and f"database_out=file:{fresh.private}" in fresh.configs()
    assert not fresh.private.exists() and fresh.leftover() == []
    assert fresh.record()["status"] == "built" and paths.aide_rules_written.read_text() == f"{GEN}\n"
    assert not paths.aide_first_build.exists() and mod.health_row(paths) is None


def test_a_first_build_that_fails_stays_due_and_the_next_run_builds_it(fresh, paths, monkeypatch) -> None:
    working = mod.AIDE
    broken = fresh.dir.parent / "broken-aide"
    broken.write_text('#!/bin/sh\necho "no space left" >&2\nexit 17\n')
    broken.chmod(0o755)
    monkeypatch.setattr(mod, "AIDE", str(broken))
    assert fresh.job() == 1
    assert not fresh.db.exists() and paths.aide_first_build.exists() and not paths.aide_rules_written.exists()
    status, detail = mod.first_build_row(paths, running=False)
    assert status == "warn" and "exit 17" in detail and "no space left" in detail and fresh.leftover() == []
    monkeypatch.setattr(mod, "AIDE", working)
    assert fresh.job() == 0 and fresh.db.exists() and not paths.aide_first_build.exists()


@pytest.mark.parametrize("gone", ["the aide program", "AIDE's config", "AIDE's database directory"])
def test_a_missing_part_of_aide_is_a_failure_with_the_way_out_only_while_the_first_build_is_due(
        fresh, paths, monkeypatch, capsys, gone) -> None:
    if gone == "the aide program":
        monkeypatch.setattr(mod, "AIDE", str(fresh.dir / "no-aide"))
    elif gone == "AIDE's config":
        fresh.conf.unlink()
    else:
        fresh.dir.rmdir()
    assert fresh.job() == 1 and paths.aide_first_build.exists() and not paths.aide_rules_written.exists()
    status, detail = mod.first_build_row(paths, running=False)
    assert status == "warn" and f"{gone}" in detail and "is missing" in detail and mod.PUT_BACK in detail
    assert detail.index(mod.PUT_BACK) < detail.index("_aide-rebaseline") and "cut off" not in detail
    paths.aide_first_build.unlink()
    paths.aide_rebaseline.unlink()
    capsys.readouterr()
    assert fresh.job() == 0 and "skipped" in capsys.readouterr().out and not paths.aide_rebaseline.exists()


def test_no_first_build_without_boxmunges_rules(fresh, paths, monkeypatch) -> None:
    monkeypatch.setattr(mod, "RULES", fresh.dir / "no-rules")
    assert fresh.job() == 1 and not fresh.db.exists()
    assert paths.aide_first_build.exists() and not paths.aide_rules_written.exists()
    assert fresh.record()["status"] == "failed" and "rules file" in fresh.record()["message"]
    status, detail = mod.first_build_row(paths, running=False)
    assert status == "warn" and "Run the installer again" in detail and "_aide-rebaseline" not in detail


def test_a_release_that_is_not_live_leaves_no_record(fresh, paths, monkeypatch) -> None:
    def not_live(paths):
        raise mod.Skipped("not live")
    monkeypatch.setattr(command, "_wait_until_live", not_live)
    assert fresh.job() == 0 and not paths.aide_rebaseline.exists() and paths.aide_first_build.exists()


def test_a_database_missing_later_is_reported_and_never_rebuilt(fresh, paths) -> None:
    assert fresh.job() == 0
    fresh.db.unlink()
    fresh.log.unlink()
    assert fresh.job() == 1
    assert not fresh.db.exists() and not fresh.log.exists()
    assert fresh.record()["status"] == "failed" and "is missing" in fresh.record()["message"]


def test_a_mark_beside_a_database_gives_no_pass(fresh, paths) -> None:
    """Made by hand, or the build was cut off just after the move: checked like any other."""
    fresh.db.write_text("old")
    assert fresh(report(changed=["/etc/passwd"]), rc=4)[0] == "refused"
    assert fresh.db.read_text() == "old" and not paths.aide_first_build.exists()
