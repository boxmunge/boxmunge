# SPDX-License-Identifier: Apache-2.0
"""The AIDE rebaseline re-arms exactly once per generation (bootstrap/aide-dropin.sh).

A box from an earlier generation runs the rebaseline once more when a release bumps
it, whatever the last verdict; a fresh install and a box already on this generation
do not. The rebaseline's own verdict writes the generation, so a second upgrade never
re-arms it."""
from __future__ import annotations

import re

import pytest

from boxmunge import aide_rebaseline
from tests.test_memory_tuning_static import BOOTSTRAP, _dropin

GEN = aide_rebaseline.GENERATION


def _box(tmp_path, marker: str) -> None:
    (tmp_path / "up").mkdir()
    (tmp_path / "up" / "marker").write_text(marker)


def _marker(tmp_path) -> str:
    return (tmp_path / "up" / "marker").read_text()


def test_the_shell_and_python_agree_on_the_generation() -> None:
    m = re.search(r"^GENERATION=(\d+)$", (BOOTSTRAP / "aide-dropin.sh").read_text(), re.M)
    assert m and int(m.group(1)) == GEN >= 2


# 0.13.6 wrote an empty marker: generation 1.
@pytest.mark.parametrize("marker", ["", "\n", *(f"{g}\n" for g in range(1, GEN))])
def test_an_earlier_generation_runs_once_more_and_then_never_again(tmp_path, marker) -> None:
    _box(tmp_path, marker)
    result, _, runs = _dropin(tmp_path)
    assert result.returncode == 0, result.stderr
    assert runs.count("_aide-rebaseline") == 1 and "rebuilt once" in result.stdout
    assert _marker(tmp_path) == marker, "the rebaseline writes the marker once it has a verdict"
    (tmp_path / "up" / "marker").write_text(f"{GEN}\n")
    (tmp_path / "runs").unlink()
    for _ in range(2):   # the next upgrades, and a re-run of install.sh
        result, _, runs = _dropin(tmp_path)
        assert result.returncode == 0 and runs == "" and _marker(tmp_path) == f"{GEN}\n"


@pytest.mark.parametrize("verdict", ["rebuilt", "current", "refused", "failed"])
def test_the_last_verdict_decides_neither_way(tmp_path, paths, verdict) -> None:
    """The record is where the script would find it by default, in root's own directory."""
    paths.upgrade_root.mkdir(mode=0o700, exist_ok=True)
    aide_rebaseline._record(paths, verdict, "m")
    env = {"BOXMUNGE_ROOT": str(paths.root)}
    _box(tmp_path, f"{GEN - 1}\n")
    result, _, runs = _dropin(tmp_path, **env)
    assert result.returncode == 0 and runs.count("_aide-rebaseline") == 1
    (tmp_path / "runs").unlink()
    (tmp_path / "up" / "marker").write_text(f"{GEN}\n")
    result, _, runs = _dropin(tmp_path, **env)
    assert result.returncode == 0 and runs == ""


@pytest.mark.parametrize("verdict, written", [("rebuilt", True), ("current", True), ("refused", True), ("failed", False)])
def test_a_refusal_ends_it_and_only_a_failed_run_is_tried_at_the_next_upgrade(paths, monkeypatch, verdict, written) -> None:
    from boxmunge.commands import aide_rebaseline_cmd as command
    paths.upgrade_root.mkdir(mode=0o700, exist_ok=True)
    paths.aide_rules_written.write_text(f"{GEN - 1}\n")
    monkeypatch.setattr(command, "BoxPaths", lambda: paths)
    monkeypatch.setattr(command, "running_as_root", lambda: True)
    monkeypatch.setattr(command, "rebaseline", lambda paths, root: (verdict, "m"))
    if written:
        command.cmd_aide_rebaseline([])
    else:
        with pytest.raises(SystemExit):
            command.cmd_aide_rebaseline([])
    assert paths.aide_rules_written.read_text() == f"{GEN if written else GEN - 1}\n"


def test_a_job_that_never_reached_a_verdict_is_started_by_the_next_upgrade(tmp_path) -> None:
    _box(tmp_path, f"{GEN - 1}\n")
    _dropin(tmp_path)
    (tmp_path / "runs").unlink()
    result, _, runs = _dropin(tmp_path)   # the job was lost, and the marker stayed
    assert result.returncode == 0 and "_aide-rebaseline" in runs


def test_a_fresh_install_is_unchanged_and_writes_this_generation(tmp_path) -> None:
    result, _, runs = _dropin(tmp_path, BOXMUNGE_AIDE_FRESH="1")
    assert result.returncode == 0 and runs == "" and _marker(tmp_path) == f"{GEN}\n"
    result, _, runs = _dropin(tmp_path)   # its first upgrade
    assert result.returncode == 0 and runs == ""


def test_a_running_rebaseline_is_not_started_twice_on_a_re_arm(tmp_path) -> None:
    _box(tmp_path, "")
    (tmp_path / "load-state").write_text("loaded\n")
    result, _, runs = _dropin(tmp_path)
    assert result.returncode == 0 and runs == "" and _marker(tmp_path) == ""


def test_a_newer_generation_is_never_lowered(tmp_path) -> None:
    _box(tmp_path, f"{GEN + 1}\n")
    result, _, runs = _dropin(tmp_path)
    assert result.returncode == 0 and runs == "" and _marker(tmp_path) == f"{GEN + 1}\n"


def test_a_marker_that_is_not_a_generation_fails_loudly(tmp_path) -> None:
    _box(tmp_path, "garbage\n")
    result, conf, runs = _dropin(tmp_path)
    assert result.returncode != 0 and runs == "" and "not a rebaseline generation" in result.stderr
    assert "/opt/bm/config Full" in (conf / "90_boxmunge").read_text(), "the rules are written all the same"
    assert _marker(tmp_path) == "garbage\n"


def test_install_starts_the_rebuild_after_its_last_step_that_writes() -> None:
    """A file written behind the rebuild's disk walk would be listed as added every day, and an
    install that stops early must not have started one."""
    lines = (BOOTSTRAP.parent / "install.sh").read_text().splitlines()
    assert "set -euo pipefail" in lines
    steps = [(number, name) for number, line in enumerate(lines) if not line.lstrip().startswith("#")
             for name in re.findall(r"/bootstrap/([a-z0-9-]+\.sh)", line)]
    [rebuild] = [number for number, name in steps if name == "aide-dropin.sh"]
    after = {name for number, name in steps if number > rebuild}
    assert after == {"installer-fingerprint.sh"}, "only the record of the finished run comes later"
    before = {name for number, name in steps if number < rebuild}
    assert {"deploy-keys.sh", "access-helper.sh", "plugin-access.sh", "systemd-units.sh"} <= before
    for last in ('"${BOXMUNGE_ROOT}/bin/boxmunge-upgrade" install-sudoers',
                 '    echo "${INSTALLED_VERSION}" > "${BOXMUNGE_ROOT}/config/version"'):
        assert lines.index(last) < rebuild
    assert rebuild < lines.index("fail_if_incomplete"), "a rebuild that did not start marks the install incomplete"
