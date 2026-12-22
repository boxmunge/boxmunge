# SPDX-License-Identifier: Apache-2.0
"""The AIDE rebaseline re-arms exactly once per generation (bootstrap/aide-dropin.sh).

A box whose earlier rebaseline refused or failed runs it once more when a release
bumps the generation; one that rebuilt, a fresh install and a box already on this
generation do not. The rebaseline's own verdict writes the generation, so a second
upgrade never re-arms it."""
from __future__ import annotations

import json
import re

from boxmunge import aide_rebaseline
from tests.test_memory_tuning_static import BOOTSTRAP, _dropin

GEN = aide_rebaseline.GENERATION


def _box(tmp_path, marker: str | None, status: str | None) -> None:
    up = tmp_path / "up"
    up.mkdir(exist_ok=True)
    if marker is not None:
        (up / "marker").write_text(marker)
    if status is not None:   # as root_record.write_json writes it
        (up / "aide-rebaseline.json").write_text(json.dumps(
            {"at": "2026-12-22T08:57:56+00:00", "count": 3, "examples": [], "message": "m", "status": status},
            indent=1, sort_keys=True) + "\n")


def _marker(tmp_path) -> str:
    return (tmp_path / "up" / "marker").read_text()


def test_the_shell_and_python_agree_on_the_generation() -> None:
    m = re.search(r"^GENERATION=(\d+)$", (BOOTSTRAP / "aide-dropin.sh").read_text(), re.M)
    assert m and int(m.group(1)) == GEN >= 2


def test_a_refused_earlier_rebaseline_runs_once_more_and_then_never_again(tmp_path) -> None:
    _box(tmp_path, "", "refused")   # 0.13.6 wrote an empty marker: generation 1
    result, _, runs = _dropin(tmp_path)
    assert result.returncode == 0, result.stderr
    assert "_aide-rebaseline" in runs and "trying it once more" in result.stdout
    assert _marker(tmp_path) == "", "the rebaseline writes the marker once it has a verdict"
    # The job reaches a verdict (refused again, say) and writes this generation.
    (tmp_path / "up" / "marker").write_text(f"{GEN}\n")
    (tmp_path / "runs").unlink()
    for _ in range(2):   # the next upgrades, and a re-run of install.sh
        result, _, runs = _dropin(tmp_path)
        assert result.returncode == 0 and runs == "", "a refusal under this generation does not re-arm"
        assert _marker(tmp_path) == f"{GEN}\n"


def test_a_failed_earlier_rebaseline_also_runs_once_more(tmp_path) -> None:
    _box(tmp_path, "\n", "failed")
    result, _, runs = _dropin(tmp_path)
    assert result.returncode == 0 and "_aide-rebaseline" in runs


def test_a_job_that_never_reached_a_verdict_keeps_being_started(tmp_path) -> None:
    _box(tmp_path, "", "refused")
    _dropin(tmp_path)
    (tmp_path / "runs").unlink()
    result, _, runs = _dropin(tmp_path)   # marker still generation 1: the job failed or was lost
    assert result.returncode == 0 and "_aide-rebaseline" in runs


def test_an_earlier_rebuild_stands_and_only_the_marker_is_brought_up_to_date(tmp_path) -> None:
    for status in ("rebuilt", "current", None):   # None: a box bootstrapped fresh, no record
        _box(tmp_path, "", status)
        result, _, runs = _dropin(tmp_path)
        assert result.returncode == 0 and runs == "", status
        assert _marker(tmp_path) == f"{GEN}\n"


def test_a_fresh_install_is_unchanged_and_writes_this_generation(tmp_path) -> None:
    result, _, runs = _dropin(tmp_path, BOXMUNGE_AIDE_FRESH="1")
    assert result.returncode == 0 and runs == "" and _marker(tmp_path) == f"{GEN}\n"
    result, _, runs = _dropin(tmp_path)   # its first upgrade
    assert result.returncode == 0 and runs == ""


def test_a_running_rebaseline_is_not_started_twice_on_a_re_arm(tmp_path) -> None:
    _box(tmp_path, "", "refused")
    (tmp_path / "load-state").write_text("loaded\n")
    result, _, runs = _dropin(tmp_path)
    assert result.returncode == 0 and runs == "" and _marker(tmp_path) == ""


def test_a_newer_generation_is_never_lowered(tmp_path) -> None:
    _box(tmp_path, f"{GEN + 1}\n", "refused")
    result, _, runs = _dropin(tmp_path)
    assert result.returncode == 0 and runs == "" and _marker(tmp_path) == f"{GEN + 1}\n"


def test_a_marker_that_is_not_a_generation_fails_loudly(tmp_path) -> None:
    _box(tmp_path, "garbage\n", "refused")
    result, _, runs = _dropin(tmp_path)
    assert result.returncode != 0 and runs == "" and "not a rebaseline generation" in result.stderr
