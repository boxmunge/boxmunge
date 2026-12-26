# SPDX-License-Identifier: Apache-2.0
"""`identity restore` ends an upgrade's probation once it goes ahead, and only then."""
from __future__ import annotations

import pytest

from boxmunge.commands import identity_restore
from boxmunge.commands.identity_restore import Refused
from boxmunge.upgrade_state import UpgradeStateError, write_probation
from tests.identity.backup_fakes import FakeRuntime
from tests.identity.test_identity_restore import Run, _snapshot, ibox, two  # noqa: F401 (fixtures)
from tests.identity.test_restore_finalise import lost  # noqa: F401 (fixture)


def _on_probation(ibox) -> None:  # noqa: F811
    ibox.paths.upgrade_state.mkdir(parents=True, exist_ok=True)
    ibox.paths.logs.mkdir(parents=True, exist_ok=True)
    write_probation(ibox.paths, "0.14.0", "a", hours=6)


class Watching(FakeRuntime):
    """Notes whether the marker is there when the service is stopped."""

    def __init__(self, fake, marker):
        super().__init__(fake)
        self.marker = marker

    def stop(self) -> None:
        self.at_stop = self.marker.exists()
        super().stop()


def test_a_restore_ends_probation_after_the_questions_and_before_the_stop(two):  # noqa: F811
    snap = _snapshot(two)
    _on_probation(two)
    run = Run(two, answers=["shop"], runtime=Watching(two.fake, two.paths.probation))
    ask, while_asked = run.restore.ask, []

    def noting(prompt):
        while_asked.append(two.paths.probation.exists())
        return ask(prompt)
    run.restore.ask = noting
    assert run("shop", snap) == 0
    assert while_asked == [True] and run.runtime.at_stop is False


def test_a_restore_that_is_not_confirmed_leaves_probation(two):  # noqa: F811
    snap = _snapshot(two)
    _on_probation(two)
    with pytest.raises(Refused, match="wasn't typed"):
        Run(two, answers=["nope"])("shop", snap)
    with pytest.raises(Refused, match="Name the snapshot"):
        Run(two)("shop")
    assert two.paths.probation.exists()


def test_a_restore_refused_at_its_last_question_leaves_probation(lost):  # noqa: F811
    ibox, snap = lost  # noqa: F811
    _on_probation(ibox)
    run = Run(ibox)
    with pytest.raises(Refused, match="--yes stops here"):
        run("shop", snap, "--yes")
    assert run.runtime.calls == [] and ibox.paths.probation.exists()


def test_a_marker_that_is_not_a_file_stops_the_restore_before_the_service(two):  # noqa: F811
    snap = _snapshot(two)
    two.paths.probation.mkdir(parents=True)
    run = Run(two)
    with pytest.raises(UpgradeStateError):
        run("shop", snap, "--yes")
    assert run.runtime.calls == []


def test_the_command_reports_such_a_marker(monkeypatch, capsys):
    def refuse(argv):
        raise UpgradeStateError("probation.json is a directory")
    monkeypatch.setattr(identity_restore, "parse", refuse)
    assert identity_restore.main(["shop"]) == 65
    assert "ERROR: probation.json is a directory" in capsys.readouterr().err
