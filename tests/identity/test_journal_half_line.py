# SPDX-License-Identifier: Apache-2.0
"""A power cut can leave half a line at the end of instance.jsonl; the identity service drops it
at its next start, so the file gets shorter by what was never a whole entry."""
import pytest

from boxmunge.identity import host_paths
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.backup_store import INSTANCE
from boxmunge.identity.idp_runtime import HostRuntime
from boxmunge.identity.journal_copies import JournalCopyError
from boxmunge.identity.journal_ship import tick
from tests.identity.backup_box import IdentityBox
from tests.identity.test_reconcile import manifest

HALF = b'{"jv":1,"seq":3,"at":"2026-12-'


@pytest.fixture
def ibox(tmp_path, monkeypatch):
    box = IdentityBox(tmp_path, monkeypatch)
    box.deploy("shop", manifest("shop"))
    box.deploy("blog", manifest("blog", realm="blog"))
    AdminClient(box.fake).call("realm.tombstone", {"realm": "blog", "confirm": "blog"})
    return box


def test_the_box_journal_is_read_up_to_its_last_whole_line(ibox):
    path = host_paths.journal_dir(ibox.paths) / "instance.jsonl"
    whole = ibox.fake._render(ibox.fake._instance_lines())
    runtime = HostRuntime(ibox.paths)
    path.write_bytes(whole)
    read = runtime.read_journal("instance.jsonl")
    assert read.last_seq == len(ibox.fake._instance_lines()) > 0
    path.write_bytes(whole + HALF)
    assert runtime.read_journal("instance.jsonl") == read
    path.write_bytes(HALF)
    assert runtime.read_journal("instance.jsonl").last_seq == 0
    path.write_bytes(HALF + b"\n" + whole)              # not at the end: not a journal
    with pytest.raises(JournalCopyError):
        runtime.read_journal("instance.jsonl")


def test_the_copy_and_the_head_follow_a_journal_that_lost_its_half_line(ibox, monkeypatch):
    tick(ibox.backups())
    head = ibox.store.head(INSTANCE)
    render = ibox.fake._render
    with monkeypatch.context() as mp:                   # an export taken before the service dropped it
        mp.setattr(ibox.fake, "_render", lambda lines: render(lines) + HALF)
        ibox.later(hours=25)
        state, _ = tick(ibox.backups())
        assert [f["realm"] for f in state["failures"] if "journal.export failed" in f["message"]] == [None]
    assert ibox.store.head(INSTANCE) == head
    ibox.later(minutes=5)
    state, _ = tick(ibox.backups())
    assert state["failures"] == state["errors"] == []
    assert (ibox.store.head(INSTANCE)["seq"], ibox.store.head(INSTANCE)["hash"]) == (head["seq"], head["hash"])
