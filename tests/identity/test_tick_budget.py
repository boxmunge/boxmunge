# SPDX-License-Identifier: Apache-2.0
"""The journal tick takes slow snapshots a few at a time, so its export stays on time."""
import pytest

from boxmunge.identity.backup_state import CollectError
from boxmunge.identity.journal_ship import tick
from tests.identity.backup_box import IdentityBox
from tests.identity.test_reconcile import manifest

REALMS = ("shop", "blog", "wiki")


@pytest.fixture
def slow(tmp_path, monkeypatch):
    box = IdentityBox(tmp_path, monkeypatch)
    (box.paths.state / "projects.txt").write_text("".join(f"{p}\n" for p in REALMS))
    for realm in REALMS:
        box.paths.project_dir(realm).mkdir(parents=True, exist_ok=True)
        box.deploy(realm, manifest(realm, realm=realm))
    return box


def _run(box, minutes=3, fails=()):
    """One tick whose every snapshot takes `minutes`; (state, lines, the realms tried in order)."""
    backups, tried = box.backups(), []

    def snapshot(realm, kind, real=backups.snapshot):
        tried.append(realm)
        box.later(minutes=minutes)
        if realm in fails:
            raise CollectError("too slow")
        return real(realm, kind)
    backups.snapshot = snapshot
    state, lines = tick(backups)
    return state, lines, tried


def test_what_does_not_fit_waits_for_the_next_run_and_the_export_goes_ahead(slow):
    state, lines, tried = _run(slow)
    assert len(tried) == 2 and state["last_export_at"] is not None and state["failures"] == []
    [left] = set(REALMS) - set(tried)
    assert any(line.endswith(f"the next runs take the rest: {left}.") for line in lines)
    _, lines, again = _run(slow)
    assert again == [left] and not any("the rest" in line for line in lines)


def test_the_oldest_snapshot_goes_first(slow):
    _run(slow)
    _, _, last = _run(slow)
    slow.later(hours=30)
    assert _run(slow, minutes=0)[2][-1] == last[0]


def test_realms_that_failed_do_not_keep_the_others_waiting(slow):
    first = _run(slow, fails=REALMS)[2]
    [left] = set(REALMS) - set(first)
    state, _, tried = _run(slow, fails=first)
    assert tried[0] == left and state["realms"][left]["snapshot_at"] is not None
