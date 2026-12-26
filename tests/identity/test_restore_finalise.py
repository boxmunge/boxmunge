# SPDX-License-Identifier: Apache-2.0
"""What a restore asks the owner when finalise refuses: each possible loss on its own."""
from __future__ import annotations

import pytest

from boxmunge.identity import restore_finalise
from boxmunge.identity.admin_client import IdentityRefusal
from boxmunge.identity.backup_store import INSTANCE
from boxmunge.identity.journal_copies import JournalCopyError
from boxmunge.identity.journal_ship import tick
from boxmunge.identity.restore_finalise import INSTANCE_HEAD, JOURNAL_GAP, JOURNAL_HEAD, Refused
from tests.identity.backup_box import IdentityBox
from tests.identity.backup_fakes import FakeRuntime
from tests.identity.test_identity_restore import Run, _finalise_args, _snapshot
from tests.identity.test_instance_head import _tombstone
from tests.identity.test_reconcile import manifest

HEAD, OWN, INST = {"seq": 9, "hash": "9" * 64}, {"seq": 5, "hash": "5" * 64}, {"seq": 3, "hash": "3" * 64}
CALL = {"realm": "shop", "expected_journal_head": HEAD, "expected_instance_head": INST}


def refusal(field, code="conflict", message=None):
    # The fix names every other argument: only code and field may decide.
    return IdentityRefusal("restore.finalise", code, field, message or f"Refused at {field}.",
                           "Run finalise with accept_journal_gap or without expected_instance_head.")


class Service:
    def __init__(self, *refusals):
        self.refusals, self.calls = list(refusals), []

    def call(self, op, args):
        assert op == "restore.finalise"
        self.calls.append(dict(args))
        if self.refusals:
            raise self.refusals.pop(0)
        return {"done": True}


class Unkept:
    """Keeps nothing: what finalise does with kept arguments is test_finalise_record's."""
    unreadable, path = False, "kept.json"

    def newest(self, _cut):
        return None

    def cuts(self):
        return []

    def __getattr__(self, _name):
        return lambda *_: None


def run(service, *, behind=None, accept=True):
    asked, out = [], []

    def _accept(message, prompt, stays):
        asked.append((message, prompt))
        if not accept:
            raise Refused(f"no. {stays}", "fix")
    return lambda: restore_finalise.finalise(service, CALL, behind, _accept, out.append, Unkept()), asked, out


def test_three_refusals_are_asked_about_one_by_one_and_every_acceptance_is_kept():
    service = Service(refusal(INSTANCE_HEAD), refusal(JOURNAL_HEAD), refusal(JOURNAL_GAP))
    go, asked, out = run(service, behind=OWN)
    assert go() == ({"done": True}, {INSTANCE_HEAD, JOURNAL_HEAD, JOURNAL_GAP})
    assert service.calls == [
        CALL,
        {"realm": "shop", "expected_journal_head": HEAD},
        {"realm": "shop", "expected_journal_head": OWN},
        {"realm": "shop", "expected_journal_head": OWN, "accept_journal_gap": True}]
    assert len({prompt for _, prompt in asked}) == 3
    text = "\n".join(out)
    assert "a realm was retired" in text and "own head (entry 5)" in text and "Finalising anyway" in text
    assert CALL["expected_journal_head"] == HEAD and "accept_journal_gap" not in CALL


def test_a_journal_without_the_head_and_no_older_one_goes_on_without_the_check():
    service = Service(refusal(JOURNAL_HEAD))
    go, _, out = run(service)
    go()
    assert service.calls[-1] == {"realm": "shop", "expected_instance_head": INST}
    assert "doesn't hold entry 9" in "\n".join(out)


@pytest.mark.parametrize("field", [INSTANCE_HEAD, JOURNAL_HEAD, JOURNAL_GAP])
def test_the_same_refusal_twice_ends_it_with_the_services_message(field):
    service = Service(refusal(field), refusal(field, message="Still refused."))
    go, asked, _ = run(service, behind=OWN)
    with pytest.raises(Refused, match="Still refused.*Realm shop stays paused"):
        go()
    assert len(asked) == 1 and len(service.calls) == 2


@pytest.mark.parametrize("field, code", [
    ("/args/replay_until_seq", "conflict"), ("/args/realm", "conflict"), (None, "conflict"),
    (INSTANCE_HEAD, "internal"), (JOURNAL_GAP, "realm_not_ready"),
    (JOURNAL_HEAD, "unknown_field"), (JOURNAL_GAP, "unknown_field"), ("/args/realm", "unknown_field"),
    (INSTANCE_HEAD + "/seq", "unknown_field"), (None, "unknown_field")])
def test_no_other_refusal_is_offered_an_acceptance(field, code):
    service = Service(refusal(field, code, "No."))
    go, asked, _ = run(service, behind=OWN)
    with pytest.raises(Refused, match="No.*stays paused"):
        go()
    assert asked == [] and len(service.calls) == 1


def test_an_image_that_does_not_know_the_instance_head_is_asked_once_more_without_it():
    service = Service(refusal(INSTANCE_HEAD, "unknown_field"), refusal(JOURNAL_HEAD))
    go, asked, out = run(service, behind=OWN)
    assert go() == ({"done": True}, {JOURNAL_HEAD})
    assert service.calls[1] == {"realm": "shop", "expected_journal_head": HEAD} and len(service.calls) == 3
    assert "can't check the instance journal head" in "\n".join(out) and len(asked) == 1


def test_it_goes_without_the_instance_head_only_once():
    service = Service(refusal(INSTANCE_HEAD, "unknown_field"), refusal(INSTANCE_HEAD, "unknown_field", "Still."))
    go, asked, _ = run(service)
    with pytest.raises(Refused, match="Still.*stays paused"):
        go()
    assert asked == [] and len(service.calls) == 2


def test_a_loss_that_is_not_accepted_ends_it():
    service = Service(refusal(INSTANCE_HEAD))
    go, _, _ = run(service, accept=False)
    with pytest.raises(Refused, match="no. Realm shop stays paused"):
        go()
    assert len(service.calls) == 1


def test_leaving_before_the_end_says_that_health_keeps_the_missing_instance_entry():
    for refusals, accept in (([refusal(INSTANCE_HEAD)], False),
                             ([refusal(INSTANCE_HEAD), refusal(None, "internal", "Stopped.")], True)):
        go, _, _ = run(Service(*refusals), accept=accept)
        with pytest.raises(Refused, match="stays paused.*health keeps reporting.*offbox-adopt shop"):
            go()
    go, _, _ = run(Service(refusal(JOURNAL_GAP)), accept=False)
    with pytest.raises(Refused) as no:
        go()
    assert "health keeps" not in str(no.value)


@pytest.mark.parametrize("field, code, says", [
    ("/args/realm", "snapshot_changed", "Run the same restore again: it puts the snapshot back"),
    ("/args/realm", "export_too_slow", "doesn't mean that the snapshot is damaged"),
    ("/args", "conflict", "Otherwise restore another snapshot, which ends the earlier restore"),
    ("/args/realm", "conflict", "not tried again on its own: a sign-in gate host that another realm holds"),
    (None, "internal", "then run the restore again"),
    ("/args/realm", "realm_not_ready", "Check boxmunge health for the realm")])
def test_each_refusal_nobody_can_accept_says_what_to_do_next(contract_28, field, code, says):
    go, asked, _ = run(Service(refusal(field, code, "No.")))
    with pytest.raises(Refused, match="No.*stays paused") as no:
        go()
    assert asked == [] and says in no.value.fix and "retry-start-up" not in no.value.fix


def test_a_set_aside_realm_is_asked_again_while_its_store_is_read(contract_28, monkeypatch):
    slept = []
    monkeypatch.setattr(restore_finalise, "sleep", slept.append)
    reading = [refusal("/args/realm", "realm_not_ready", "Being read.") for _ in range(3)]
    service = Service(*reading)
    done = restore_finalise.finalise(service, CALL, None, lambda *_: None, lambda _: None, Unkept(), set_aside=True)
    assert done == ({"done": True}, set()) and slept == [restore_finalise.READING_WAIT] * 3
    assert service.calls == [CALL] * 4
    service = Service(*(refusal("/args/realm", "realm_not_ready", "Being read.") for _ in range(99)))
    with pytest.raises(Refused, match="Being read.*Realm shop stays paused\\. Fix"):
        restore_finalise.finalise(service, CALL, None, lambda *_: None, lambda _: None, Unkept(), set_aside=True)
    assert len(service.calls) == restore_finalise.READING_TRIES + 1


def test_a_set_aside_realm_that_waits_for_no_restore_names_the_way_back(contract_28):
    with pytest.raises(Refused) as no:
        restore_finalise.finalise(Service(refusal("/args/realm")), CALL, None, lambda *_: None, lambda _: None,
                                  Unkept(), set_aside=True)
    assert no.value.fix.endswith("sudo boxmunge-server identity retry-start-up")


def test_a_long_finalise_says_that_it_is_still_working(monkeypatch):
    import threading
    monkeypatch.setattr(restore_finalise, "STILL_WORKING_EVERY", 0.01)
    told = threading.Event()

    class Slow:
        def call(self, op, args):
            assert told.wait(30)
            return {"done": True}
    lines = []
    restore_finalise.finalise(Slow(), CALL, None, lambda *_: None, lambda line: (lines.append(line), told.set()),
                              Unkept())
    assert lines[0].startswith("Still finishing the restore of realm shop")
    assert not any(t.name.endswith("(tell)") for t in threading.enumerate())


# ---- the restore command ---------------------------------------------------------------

@pytest.fixture
def lost(tmp_path, monkeypatch):
    """The box and its copies lost the instance journal's newest entry; the kept head has it."""
    ibox = IdentityBox(tmp_path, monkeypatch)
    ibox.deploy("shop", manifest("shop"))
    ibox.deploy("blog", manifest("blog", realm="blog"))
    snap = _snapshot(ibox)
    head = _tombstone(ibox)
    ibox.store.raise_instance_head(head["seq"], head["hash"], "2026-01-01T00:00:00Z")
    ibox.fake.instance_journal.clear()
    return ibox, snap


def test_a_lost_instance_entry_is_asked_about_before_anything_stops(lost):
    ibox, snap = lost
    run = Run(ibox, answers=["shop"])
    with pytest.raises(Refused, match="wasn't accepted. Nothing was restored. boxmunge health keeps reporting .*"
                                      "identity offbox-adopt shop"):
        run("shop", snap)
    assert run.runtime.calls == [] and _finalise_args(ibox) == []
    yes = Run(ibox)
    with pytest.raises(Refused, match="--yes stops here. Nothing was restored"):
        yes("shop", snap, "--yes")
    assert yes.runtime.calls == []
    assert "a realm was retired" in run.text()


def test_an_accepted_lost_instance_entry_is_not_asked_about_again(lost):
    ibox, snap = lost
    run = Run(ibox, answers=["shop", "shop"])
    assert run("shop", snap) == 0
    [args] = _finalise_args(ibox)
    assert "expected_instance_head" not in args and "expected_journal_head" in args
    assert ibox.store.head(INSTANCE)["seq"] == 1        # the record itself is kept


def test_an_instance_journal_the_box_cannot_judge_is_asked_about_at_finalise(lost, monkeypatch):
    ibox, snap = lost

    def unreadable(self, name):
        raise JournalCopyError(f"{name} line 1 is not JSON")
    monkeypatch.setattr(FakeRuntime, "read_journal", unreadable)
    ibox.fake.instance_journal[:] = [
        {"event": "realm.tombstoned", "realm": r, "realm_id": "rlm_other", "at": "2026-01-01T00:00:00Z"}
        for r in ("other", "more")]                     # longer than the kept head, another history
    run = Run(ibox, answers=["shop", "shop"])
    assert run("shop", snap) == 0
    first, second = _finalise_args(ibox)
    assert "expected_instance_head" in first and "expected_instance_head" not in second
    assert "The identity service says: The instance journal doesn't hold entry 1" in run.text()


def test_a_missing_instance_journal_is_put_back_from_the_newest_copy(lost):
    ibox, snap = lost
    ibox.fake.realms.pop("blog", None)
    ibox.store.root.path.joinpath(INSTANCE, "head.json").unlink()
    ibox.fake.instance_journal.append({"event": "realm.tombstoned", "realm": "blog", "realm_id": "rlm_blog",
                                       "at": "2026-01-01T00:00:00Z"})
    tick(ibox.backups())
    ibox.fake.instance_journal.clear()
    realm_id = ibox.fake.realms["shop"].realm_id
    run = Run(ibox, runtime=FakeRuntime(ibox.fake, journals={f"{realm_id}.jsonl"}))
    assert run("shop", snap, "--yes") == 0
    assert "place_journal instance.jsonl" in run.runtime.calls and "has no journal for realm" not in run.text()
