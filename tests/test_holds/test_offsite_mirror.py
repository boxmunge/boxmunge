# SPDX-License-Identifier: Apache-2.0
"""Root's mirror of the holds for off-site expiry (holds.offsite_mirror):
written on every hold change and retention-apply run, never holding less
than the record, and only ever the scope of the offsite holds."""
from __future__ import annotations

import errno
import json
import os
from datetime import datetime, timedelta, timezone

import pytest

from boxmunge.holds import actions, offsite_mirror, store
from boxmunge.holds.offsite_mirror import MirrorError, mirror_path, read_mirror, refresh
from tests.test_holds.test_api_actions import FakeAudit, _start
from tests.test_holds.test_model_store import NOW, WHO


@pytest.fixture(autouse=True)
def _root_is_the_test_user(paths, monkeypatch) -> None:
    monkeypatch.setattr(offsite_mirror, "ROOT_UID", os.geteuid())
    paths.config.chmod(0o750)   # as on a box: root:deploy, nobody else writes it


def _read(paths):
    return read_mirror(paths)   # written now, whatever time the holds carry


def test_a_hold_change_rewrites_the_mirror_with_only_its_scope(paths) -> None:
    box = _start(paths, sources=("journal", "offsite"), reason="secret matter")
    proj = _start(paths, project="myapp", sources=("caddy", "offsite"))
    _start(paths, project="other", sources=("caddy",))
    held = _read(paths)
    assert held.box and held.projects == {"myapp"}
    doc = json.loads(mirror_path(paths).read_text())
    assert set(doc) == {"version", "box", "projects", "written_at"}
    assert "secret" not in mirror_path(paths).read_text()
    assert box.id not in mirror_path(paths).read_text()
    assert oct(os.stat(mirror_path(paths)).st_mode & 0o777) == "0o640"
    actions.end(paths, box.id, who=WHO, now=NOW, audit=FakeAudit())
    assert not _read(paths).box and _read(paths).keeps("myapp")
    actions.end(paths, proj.id, who=WHO, now=NOW, audit=FakeAudit())
    assert _read(paths) == offsite_mirror.OffsiteHolds(False, frozenset())


def test_a_hold_is_not_started_when_the_mirror_cannot_be_written(paths, monkeypatch) -> None:
    def unwritable(*a, **k):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(store, "write_mirror", unwritable)
    with pytest.raises(OSError):
        _start(paths, sources=("offsite",))
    assert store.load(paths) == ()


def test_the_mirror_never_holds_less_than_the_record_on_the_way(paths, monkeypatch) -> None:
    h = _start(paths, sources=("offsite",))
    written = []
    real = store.write_mirror

    def record(paths_, holds=(), **kw):
        written.append(offsite_mirror._of(holds).box)
        real(paths_, holds, **kw)
    monkeypatch.setattr(store, "write_mirror", record)
    actions.end(paths, h.id, who=WHO, now=NOW, audit=FakeAudit())
    assert written == [True, False]   # before+after first, then the ended state


def test_refresh_writes_a_mirror_with_no_holds_too(paths) -> None:
    assert refresh(paths) is None
    assert _read(paths) == offsite_mirror.OffsiteHolds(False, frozenset())


def test_refresh_mirrors_an_unreadable_record_as_a_box_hold(paths) -> None:
    _start(paths, sources=("journal",))
    store.record_path(paths).write_text("garbage")
    assert "off-site expiry is paused" in refresh(paths)
    assert _read(paths).box


def test_a_stale_mirror_is_refused(paths) -> None:
    refresh(paths)
    with pytest.raises(MirrorError, match="has not refreshed it"):
        read_mirror(paths, now=datetime.now(timezone.utc) + timedelta(days=4))


def test_a_project_name_that_is_not_one_is_refused(paths) -> None:
    refresh(paths)
    doc = json.loads(mirror_path(paths).read_text())
    doc["projects"] = ["../etc"]
    mirror_path(paths).write_text(json.dumps(doc))
    with pytest.raises(MirrorError):
        _read(paths)


def test_a_hold_started_during_a_refresh_is_not_overwritten(paths, monkeypatch) -> None:
    """refresh reads and writes under the record's lock: a hold start that
    comes in between waits, then mirrors itself."""
    import threading
    started = threading.Event()
    real_load = store.load
    worker = threading.Thread(target=lambda: _start(paths, sources=("offsite",)))

    def load_then_hold_starts(paths_):
        holds = real_load(paths_)
        if not started.is_set():
            started.set()
            worker.start()
            worker.join(timeout=1)   # blocked on the lock refresh holds
            assert worker.is_alive()
        return holds
    monkeypatch.setattr(store, "load", load_then_hold_starts)
    assert refresh(paths) is None
    worker.join(timeout=10)
    assert not worker.is_alive()
    assert _read(paths).box


def test_a_version_that_is_not_an_integer_is_refused(paths) -> None:
    refresh(paths)
    doc = json.loads(mirror_path(paths).read_text())
    doc["version"] = True
    mirror_path(paths).write_text(json.dumps(doc))
    with pytest.raises(MirrorError):
        _read(paths)


def test_refresh_names_a_record_it_may_not_read(paths, monkeypatch) -> None:
    def denied(*a, **k):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(store, "load", denied)
    problem = refresh(paths)
    assert "cannot be read" in problem and "cannot be written" not in problem


def test_refresh_returns_a_message_for_any_other_read_error(paths, monkeypatch) -> None:
    def broken(*a, **k):
        raise OSError(errno.EIO, "Input/output error")
    monkeypatch.setattr(store, "load", broken)
    problem = refresh(paths)
    assert "holds record cannot be read" in problem and "lock" not in problem
