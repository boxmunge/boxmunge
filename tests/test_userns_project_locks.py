"""The migration waits out a project lock a health check or backup holds."""
from __future__ import annotations

import threading

import pytest

from boxmunge import fileutil
from boxmunge.fileutil import project_lock
from boxmunge.paths import BoxPaths
from boxmunge.userns import engine
from boxmunge.userns.engine import ProjectBusy, project_locks


@pytest.fixture
def paths(tmp_path) -> BoxPaths:
    p = BoxPaths(root=tmp_path)
    p.state.mkdir(parents=True, exist_ok=True)
    return p


def test_a_lock_held_at_start_is_waited_out(
    paths: BoxPaths, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(fileutil, "LOCK_POLL_SECONDS", 0.01)
    monkeypatch.setattr(fileutil, "lock_holder", lambda _p: "pid 7: boxmunge health")
    held, release = threading.Event(), threading.Event()

    def hold() -> None:
        with project_lock("b-app", paths):
            held.set()
            release.wait(5)

    t = threading.Thread(target=hold)
    t.start()
    held.wait(5)
    threading.Timer(0.2, release.set).start()
    with project_locks(paths, ["a-app", "b-app"], timeout=5):
        pass
    t.join()
    assert "waiting up to 5s for 'b-app', in use by pid 7: boxmunge health" in capsys.readouterr().err


def test_a_lock_held_past_the_wait_names_the_holder_and_retry(
    paths: BoxPaths, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(fileutil, "LOCK_POLL_SECONDS", 0.01)
    monkeypatch.setattr(fileutil, "lock_holder", lambda _p: "pid 7: boxmunge health")
    with project_lock("b-app", paths):
        with pytest.raises(ProjectBusy) as refusal:
            with project_locks(paths, ["a-app", "b-app"], timeout=0.05):
                pass
    assert str(refusal.value) == (
        "'b-app' stayed locked for 0s, held by pid 7: boxmunge health. "
        "Re-run when it has finished")
    # Every lock it took is released: a second run gets them all at once.
    with project_locks(paths, ["a-app", "b-app"], timeout=0.05):
        pass


def test_a_rollback_names_its_own_re_run(
    paths: BoxPaths, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(fileutil, "LOCK_POLL_SECONDS", 0.01)
    monkeypatch.setattr(fileutil, "lock_holder", lambda _p: None)
    with project_lock("b-app", paths):
        with pytest.raises(ProjectBusy, match="This rollback did not start; re-run userns-rollback"):
            with project_locks(paths, ["b-app"], timeout=0.05,
                               not_started="This rollback did not start; re-run "
                               "userns-rollback when it has finished."):
                pass


def test_the_default_wait_covers_a_health_run() -> None:
    assert engine.LOCK_WAIT_SECONDS >= 120
