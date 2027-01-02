# SPDX-License-Identifier: Apache-2.0
"""No restore reaches the access files, and none brings back what was revoked."""
import tarfile

import pytest

from boxmunge import stash
from boxmunge.access import approving, asking, downgrade, migration, requests, store
from boxmunge.paths import BoxPaths
from boxmunge.plugin_access import BoxConsent
from boxmunge.version import write_installed_version
from tests.access_p5_helpers import make_box, agent, written_keys
from tests.test_access_migration import box, keys  # noqa: F401
from tests.test_access_store import tiers


def access_files(paths):
    """Every access file on a box that has been through it all, with the request store P5 adds beside them."""
    paths.access_file.touch()
    for name in ("requests.jsonl", "access-tombstones.damaged-20260101T000000.000000Z.jsonl", "downgraded.yml"):
        (paths.access_state / name).write_text("kept\n")
    return [paths.access_file, *paths.access_state.iterdir()]


@pytest.fixture
def moved(box):  # noqa: F811
    migration.migrate(box)
    BoxConsent.remove(box, "shop", "optimus")
    for directory in (box.deploy_state, box.stashes, box.project_dir("shop")):
        directory.mkdir(parents=True, exist_ok=True)
    box.config_file.write_text("hostname: test\n")
    (box.project_dir("shop") / "manifest.yml").write_text("name: shop\n")
    write_installed_version(box, "0.14.1", "abc1234")
    return box


def test_a_stash_holds_no_access_file(moved):
    files = access_files(moved)
    assert moved.access_tombstones in files and moved.access_marker in files
    with tarfile.open(stash.create_stash(moved).path) as tar:
        names = tar.getnames()
    assert "config/boxmunge.yml" in names and "projects/shop/manifest.yml" in names
    assert not [name for name in names for file in files if name.rpartition("/")[2] == file.name]
    assert not [name for name in names if "access" in name]


def test_no_backup_holds_an_access_file():
    """Backups are of projects, and the off-box copy takes them from projects/ only."""
    paths = BoxPaths()
    assert str(paths.access_tombstones) == "/var/lib/boxmunge/access/access-tombstones.jsonl"
    for file in (paths.access_file, paths.access_tombstones, paths.access_marker,
                 paths.access_state / "requests.jsonl"):
        assert not file.is_relative_to(paths.projects)
        for kept in (paths.project_backups("shop"), paths.stashes, paths.backup_state):
            assert not file.is_relative_to(kept)


def test_the_tombstones_outlive_a_stash_restore_a_downgrade_and_another_upgrade(moved):
    archive = stash.create_stash(moved).path
    BoxConsent.add(moved, "blog", "later", "observe", "root")
    BoxConsent.remove(moved, "blog", "later")
    before, chain = tiers(moved), moved.access_tombstones.read_bytes()
    assert len(chain.splitlines()) == 2 and ("shop", "optimus") not in before
    stash.restore_stash(moved, archive)
    assert moved.access_tombstones.read_bytes() == chain and tiers(moved) == before
    downgrade.write_version1(moved)
    assert moved.access_tombstones.read_bytes() == chain
    migration.migrate(moved)
    assert moved.access_tombstones.read_bytes().startswith(chain) and tiers(moved) == before
    assert store.load_view(moved).ledger.fault is None


def test_an_older_access_file_put_back_by_hand_revives_nothing(moved):
    old = moved.access_file.read_bytes()
    BoxConsent.add(moved, "blog", "later", "observe", "root")
    held = moved.access_file.read_bytes()
    BoxConsent.remove(moved, "blog", "later")
    for data in (old, held):
        moved.access_file.write_bytes(data)
        assert ("blog", "later") not in tiers(moved) and ("shop", "optimus") not in tiers(moved)
        assert store.load_view(moved).ledger.fault is None


@pytest.mark.parametrize("ended", ["used", "voided", "denied"])
def test_a_request_that_ended_stays_ended_after_the_stash_restore_of_a_rollback(moved, monkeypatch, ended):
    make_box(moved)
    written_keys(monkeypatch)
    id = asking.ask(moved, agent(moved), "project",
                    {"project": "blog", "preset": "observe", "expires_at": None})["id"]
    archive = stash.create_stash(moved).path            # the request is still pending here
    shown = approving.show(moved, id)
    approver, bound = approving.Approver("supervisor"), {"hash": shown.hash, "revision": shown.revision}
    if ended == "denied":
        approving.deny(moved, id, approver)
    elif ended == "used":
        approving.approve(moved, id, approver, **bound)
    else:                                               # stopped after the marker, before the change
        with monkeypatch.context() as stopped:
            def stop(*args, **kwargs):
                raise KeyboardInterrupt
            stopped.setattr(store, "write_access", stop)
            with pytest.raises(KeyboardInterrupt):
                approving.approve(moved, id, approver, **bound)
        approving.settle(moved)
    before = moved.access_requests.read_bytes(), moved.access_file.read_bytes()
    stash.restore_stash(moved, archive)
    assert (moved.access_requests.read_bytes(), moved.access_file.read_bytes()) == before
    [row] = [row for row in requests.listing(moved, store.now()) if row.id == id]
    assert row.state == ended
    with pytest.raises(requests.RequestError, match=f"is {ended}"):
        approving.approve(moved, id, approver, **bound)
    assert moved.access_file.read_bytes() == before[1]
