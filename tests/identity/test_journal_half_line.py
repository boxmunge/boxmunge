# SPDX-License-Identifier: Apache-2.0
"""A power cut can leave half a line at the end of instance.jsonl; the identity service drops it
at its next start, so the file gets shorter by what was never a whole entry."""
import pytest

from boxmunge.commands.identity_restore import Refused
from boxmunge.identity import host_paths
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.backup_store import INSTANCE
from boxmunge.identity.idp_runtime import HostRuntime
from boxmunge.identity.journal_copies import JournalCopyError
from boxmunge.identity.journal_ship import tick
from tests.identity.backup_box import IdentityBox
from tests.identity.backup_fakes import FakeRuntime
from tests.identity.test_identity_restore import Run, _finalise_args, _snapshot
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


def test_a_realm_journal_with_half_a_line_is_not_read(ibox):
    """Only the instance journal's half line is dropped by the service (contract v2 §6.23)."""
    path = host_paths.journal_dir(ibox.paths) / "r1.jsonl"
    whole = ibox.fake._render(ibox.fake._instance_lines())
    path.write_bytes(whole)
    assert HostRuntime(ibox.paths).read_journal("r1.jsonl").last_seq > 0
    path.write_bytes(whole + HALF)
    with pytest.raises(JournalCopyError):
        HostRuntime(ibox.paths).read_journal("r1.jsonl")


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


class HalfJournal(FakeRuntime):
    """The box's instance journal is one half line, read as the real runtime reads it."""

    def __init__(self, box):
        super().__init__(box.fake)
        self.host = HostRuntime(box.paths)
        (host_paths.journal_dir(box.paths) / "instance.jsonl").write_bytes(HALF)

    def read_journal(self, name):
        return self.host.read_journal(name) if name == "instance.jsonl" else super().read_journal(name)


def test_a_restore_puts_the_newest_copy_over_a_journal_of_one_half_line(ibox):
    snap = _snapshot(ibox)
    run = Run(ibox, runtime=HalfJournal(ibox))
    assert run("shop", snap, "--yes") == 0
    assert "place_journal instance.jsonl" in run.runtime.calls and "ends at entry 0: placing the newer" in run.text()
    head = ibox.store.head(INSTANCE)
    assert _finalise_args(ibox)[0]["expected_instance_head"] == {"seq": head["seq"], "hash": head["hash"]}


def test_a_restore_asks_when_no_copy_can_take_the_place_of_a_journal_of_one_half_line(ibox):
    snap = _snapshot(ibox)
    for name in ibox.store.journals(INSTANCE).names():
        ibox.store.journals(INSTANCE).remove_name(name)
    for rel in [r for r in ibox.offbox.files if r.startswith(f"{INSTANCE}/")]:
        del ibox.offbox.files[rel]
    assert ibox.store.journal_records(INSTANCE) == [] and ibox.store.head(INSTANCE)["seq"] > 0
    run = Run(ibox, answers=["shop"], runtime=HalfJournal(ibox))    # the restore itself, not the lost record
    with pytest.raises(Refused, match="wasn't accepted. Nothing was restored"):
        run("shop", snap)
    assert "Neither this box nor its newest copy has an instance journal with entry" in run.text()
    assert run.runtime.calls == [] and _finalise_args(ibox) == []
