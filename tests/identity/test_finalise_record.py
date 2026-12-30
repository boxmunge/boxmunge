# SPDX-License-Identifier: Apache-2.0
"""A restore that was interrupted while it finished goes on with the arguments it had then."""
from __future__ import annotations

import json

import pytest

from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.backup_store import INSTANCE
from boxmunge.identity.finalise_record import SentArgs, file_name, forget
from boxmunge.identity.journal_ship import tick
from boxmunge.identity.restore_apply import AfterFinalise, RestoreError
from boxmunge.identity.restore_finalise import INSTANCE_HEAD, JOURNAL_GAP, JOURNAL_HEAD, Refused, finalise
from tests.identity.backup_box import IdentityBox
from tests.identity.test_identity_restore import Run, _snapshot
from tests.identity.test_instance_head import _tombstone
from tests.identity.test_reconcile import manifest

FIRST, SECOND = (f"rlm_01jf0000000000000000000001-20270101T00000{i}Z-{'a' * 12}-daily.sqlite" for i in (1, 2))
OLD, NEW, MOVED = ({"seq": n, "hash": str(n) * 64} for n in (5, 7, 8))
COMPARED = ("realm", "expected_journal_head", "accept_journal_gap", "replay_until_seq")


class Cut(BaseException):
    """The box stops here."""


class Service:
    """restore.finalise as far as its recorded arguments go (contract 2.9): the instance head
    first, then the open finalise, then the checks, then its own record, then the work."""

    def __init__(self):
        self.placed, self.open, self.calls = FIRST, None, []
        self.heads, self.instance = [OLD, NEW, MOVED], []
        self.gap = self.unflushed = False
        self.cut = None                 # before-record, early or on-resume

    def call(self, op, args):
        assert op == "restore.finalise"
        self.calls.append(dict(args))
        want = {"accept_journal_gap": False} | {k: v for k, v in args.items() if k in COMPARED}
        head = args.get("expected_instance_head")
        if head is not None and head not in self.instance:
            self._refuse(INSTANCE_HEAD)
        if self.open and self.open["args"] != want and self.open["snapshot"] != self.placed:
            self.open = None
        if self.open:
            recorded = dict(self.open["args"])
            recorded["accept_journal_gap"] |= want["accept_journal_gap"]
            if recorded != want:
                self._refuse("/args")
            if self.open["snapshot"] != self.placed:
                self.open = None
                self._refuse("/args/realm", "snapshot_changed")
            if self.unflushed and not want["accept_journal_gap"]:
                self._refuse(JOURNAL_GAP)
            self._stop_at("on-resume")
        else:
            if "expected_journal_head" in want and want["expected_journal_head"] not in self.heads:
                self._refuse(JOURNAL_HEAD)
            if self.gap and not want["accept_journal_gap"]:
                self._refuse(JOURNAL_GAP)
            self._stop_at("before-record")
        self.open = {"snapshot": self.placed, "args": want}
        self._stop_at("early")
        self.open = None
        return {"with": want}

    def _stop_at(self, point):
        if self.cut == point:
            self.cut = None
            raise Cut

    @staticmethod
    def _refuse(field, code="conflict"):
        raise IdentityRefusal("restore.finalise", code, field, f"Refused at {field}.", "Fix.")


@pytest.fixture
def ibox(tmp_path, monkeypatch):
    return IdentityBox(tmp_path, monkeypatch)


class Box:
    def __init__(self, store):
        self.store, self.service, self.asked, self.out = store, Service(), [], []
        self.path = store.root.path / file_name("shop")

    def restore(self, head=NEW, *, snapshot=FIRST, behind=None, accept=True, **more):
        self.asked, self.out, self.service.calls = [], [], []
        self.service.placed = snapshot
        call = {"realm": "shop", **({"expected_journal_head": head} if head else {}), **more}

        def ask(_message, prompt, stays):
            self.asked.append(prompt)
            if not accept:
                raise Refused(f"no. {stays}", "fix")
        done = finalise(self.service, call, behind, ask, self.out.append,
                        SentArgs(self.store, "shop", snapshot, self.out.append))[0]["with"]
        assert self.path.exists() or "could not be kept in" in self.text()     # the restore isn't finished yet
        self.out += forget(self.store, "shop")
        return done

    def interrupted(self, at, *args, **kw):
        self.service.cut = at
        with pytest.raises(Cut):
            self.restore(*args, **kw)

    def kept(self):
        return [s["args"] for s in json.loads(self.path.read_text())["sent"]]

    def text(self):
        return "\n".join(self.out)


@pytest.fixture
def box(ibox):
    return Box(ibox.store)


POINTS = pytest.mark.parametrize("at", ["before-record", "early"])


@POINTS
def test_a_rerun_after_the_journal_head_moved_completes(box, at):
    box.interrupted(at)
    done = box.restore(MOVED)
    recorded = at == "early"
    assert done["expected_journal_head"] == (NEW if recorded else MOVED) and box.asked == []
    assert box.service.calls[0]["expected_journal_head"] == MOVED and len(box.service.calls) == 1 + recorded
    assert box.text().count("going on with it, with the answers given then") == recorded
    assert not box.path.exists() and "--incident-cut" not in box.text()


@POINTS
def test_a_rerun_after_an_accepted_gap_asks_again_only_when_nothing_was_recorded(box, at):
    box.service.gap = True
    box.interrupted(at)
    assert box.asked == ["to accept the gap"]
    assert box.restore(MOVED)["accept_journal_gap"] is True
    assert box.asked == ([] if at == "early" else ["to accept the gap"])
    assert "accept_journal_gap" not in box.service.calls[0]


@POINTS
@pytest.mark.parametrize("behind", [OLD, None])
def test_a_rerun_after_an_accepted_older_or_missing_head(box, at, behind):
    box.service.heads = [OLD]
    box.interrupted(at, behind=behind)
    done = box.restore(behind=behind)
    assert done.get("expected_journal_head") == behind and box.service.calls[0]["expected_journal_head"] == NEW
    assert box.asked == ([] if at == "early" else ["to go on without those entries"])


def test_the_arguments_are_on_the_disk_before_each_call(box):
    box.service.gap = True
    seen, call = [], box.service.call
    box.service.call = lambda op, args: (seen.append((dict(args), box.kept())), call(op, args))[1]
    box.restore()
    assert len(seen) == 2 and all(kept[0] == args for args, kept in seen)


def test_a_different_snapshot_ends_the_earlier_one_and_its_arguments_go(box):
    box.interrupted("early")
    box.interrupted("early", MOVED, snapshot=SECOND)
    assert len(box.kept()) == 2                 # the first one's may still be the recorded one here
    assert box.restore(OLD, snapshot=SECOND)["expected_journal_head"] == MOVED
    assert not box.path.exists()


def test_the_first_snapshot_again_after_another_one_never_reached_its_finalise(box):
    box.interrupted("early")
    real, box.service.call = box.service.call, lambda op, args: (_ for _ in ()).throw(Cut())
    with pytest.raises(Cut):
        box.restore(MOVED, snapshot=SECOND)
    box.service.call = real
    assert box.restore(OLD)["expected_journal_head"] == NEW


def test_a_refusal_over_the_journal_drops_every_other_set(box):
    box.interrupted("early")
    box.service.gap = True
    box.interrupted("before-record", snapshot=SECOND, head=MOVED)
    assert box.kept() == [{"realm": "shop", "expected_journal_head": MOVED, "accept_journal_gap": True},
                          {"realm": "shop", "expected_journal_head": MOVED}]


def test_a_kept_gap_is_never_accepted_again_while_no_finalise_is_open(box):
    box.service.gap = True
    box.interrupted("before-record")
    assert box.kept()[0]["accept_journal_gap"] is True
    with pytest.raises(Refused, match="no. Realm shop stays paused"):
        box.restore(accept=False)
    assert box.asked == ["to accept the gap"] and len(box.service.calls) == 1


def test_a_resumed_finalise_asks_about_its_gap_and_the_answer_joins_the_earlier_arguments(box):
    box.interrupted("early")
    box.service.unflushed = True
    with pytest.raises(Refused, match="no."):
        box.restore(MOVED, accept=False)
    box.interrupted("on-resume", MOVED)         # accepted, but the service still has it without
    assert box.asked == ["to accept the gap"]
    assert box.service.open["args"]["accept_journal_gap"] is False
    assert box.restore(OLD) == {"realm": "shop", "expected_journal_head": NEW, "accept_journal_gap": True}


def test_every_kept_set_is_tried_once_newest_first(box):
    for head in (OLD, NEW):
        box.interrupted("before-record", head)
    box.service.open = {"snapshot": FIRST, "args": {"realm": "shop", "accept_journal_gap": False}}
    with pytest.raises(Refused, match="Refused at /args.*stays paused") as no:
        box.restore(MOVED)
    assert [c["expected_journal_head"] for c in box.service.calls] == [MOVED, NEW, OLD]
    assert "are not kept on this box" in no.value.fix and "--incident-cut" in no.value.fix
    assert "Otherwise restore another snapshot, which ends the earlier restore" in no.value.fix
    assert box.asked == [] and box.text().count("was interrupted while it finished") == 2


def _with(cut):
    return {} if cut is None else {"replay_until_seq": cut}


@pytest.mark.parametrize("then, now, was, again", [
    (None, 4, "was none and this run's is 4", "again without --incident-cut,"),
    (3, None, "was 3 and this run's is none", "again with --incident-cut 3,"),
    (3, 4, "was 3 and this run's is 4", "again with --incident-cut 3,")])
def test_another_incident_cut_is_refused_before_the_earlier_arguments_are_sent(box, then, now, was, again):
    box.interrupted("early", **_with(then))
    kept, recorded = box.kept(), box.service.open
    for _ in range(2):                          # the refused run leaves nothing that changes the answer
        with pytest.raises(Refused) as no:
            box.restore(MOVED, **_with(now))
        assert [c.get("replay_until_seq") for c in box.service.calls] == [now]
        assert box.kept() == kept and box.service.open == recorded and box.asked == []
        assert was in no.value.message and "Realm shop stays paused (awaiting finalise)" in no.value.message
        assert again in no.value.fix and "comes back as that choice asks, and serves sign-ins" in no.value.fix
        assert "restore another snapshot, which ends the earlier one" in no.value.fix
    assert box.restore(MOVED, **_with(then)).get("replay_until_seq") == then     # the first way out
    assert box.restore(MOVED, **_with(now)).get("replay_until_seq") == now


def test_another_snapshot_is_the_second_way_out_of_another_incident_cut(box):
    box.interrupted("early")
    with pytest.raises(Refused, match="was none and this run's is 4"):
        box.restore(replay_until_seq=4)
    assert box.restore(snapshot=SECOND, replay_until_seq=4)["replay_until_seq"] == 4
    assert box.restore(replay_until_seq=4)["replay_until_seq"] == 4


@pytest.mark.parametrize("cut", [None, 3])
def test_the_same_incident_cut_goes_on(box, cut):
    box.interrupted("early", **_with(cut))
    done = box.restore(MOVED, **_with(cut))
    assert done["expected_journal_head"] == NEW and done.get("replay_until_seq") == cut


def test_only_kept_arguments_with_the_same_incident_cut_are_tried(box):
    box.interrupted("before-record", replay_until_seq=4)
    box.interrupted("early")
    with pytest.raises(Refused, match="was none and this run's is 4"):
        box.restore(MOVED, replay_until_seq=4)
    assert [(c["expected_journal_head"], c.get("replay_until_seq")) for c in box.service.calls] == [(MOVED, 4), (NEW, 4)]
    assert "expected_journal_head" in box.service.open["args"] and [a.get("replay_until_seq") for a in box.kept()] == [None]


def test_the_instance_head_is_this_runs_own(box):
    """It moved between the interruption and the rerun, and the newer entry is checked."""
    box.service.instance = [OLD]
    box.interrupted("early", expected_instance_head=OLD)
    assert "expected_instance_head" not in box.kept()[0]
    box.service.instance = [OLD, NEW]
    box.restore(MOVED, expected_instance_head=NEW)
    assert [c["expected_instance_head"] for c in box.service.calls] == [NEW, NEW]


def test_going_on_without_the_instance_head_is_asked_in_each_run(box):
    box.interrupted("early", expected_instance_head=NEW)
    assert box.asked == ["to go on without that record"]
    box.restore(MOVED, expected_instance_head=MOVED)
    assert box.asked == ["to go on without that record"]
    assert [c.get("expected_instance_head") for c in box.service.calls] == [MOVED, None, None]


@pytest.mark.parametrize("damage", [
    "{", "[]", '{"sent": 1}', '{"sent": [{"snapshot": "../x", "args": {"realm": "shop"}}]}',
    json.dumps({"sent": [{"snapshot": FIRST, "args": {"realm": "blog"}}]}),
    json.dumps({"sent": [{"snapshot": FIRST, "args": {"realm": "shop", "accept_journal_gap": 1}}]}),
    json.dumps({"sent": [{"snapshot": FIRST, "args": {"realm": "shop", "a_later_argument": 1}}]}),
    json.dumps({"sent": [{"snapshot": FIRST, "args": {"realm": "shop", "expected_journal_head": {"seq": 1}}}]})])
@POINTS
def test_a_damaged_file_is_said_and_stops_only_what_needs_it(box, at, damage):
    box.interrupted(at)
    box.path.write_text(damage)
    if at == "before-record":
        assert box.restore(MOVED)["expected_journal_head"] == MOVED and not box.path.exists()
    else:
        with pytest.raises(Refused) as no:
            box.restore(MOVED)
        assert f"can't be read from {box.path}" in no.value.fix and "restore another snapshot" in no.value.fix
        assert box.restore(MOVED, snapshot=SECOND)
    assert at == "early" or "WARNING: The answers given to an earlier, interrupted restore" in box.text()


def test_a_file_that_cannot_be_written_or_removed_does_not_stop_the_restore(box, monkeypatch):
    box.service.gap = True
    with monkeypatch.context() as mp:
        def full(*_a):
            raise OSError("no space left")
        mp.setattr(box.store, "write_json", full)
        assert box.restore()
    assert box.text().count("could not be kept in") == 1
    box.interrupted("early")

    def fails(self, name, **_):
        raise OSError("read-only")
    monkeypatch.setattr(type(box.store.root), "remove_name", fails)
    assert box.restore()
    assert "could not be removed (read-only). While it is there" in box.text() and box.path.exists()


# ---- the commands ----------------------------------------------------------------------

def _through(ibox, monkeypatch):
    """The box's identity service, which also records a finalise's arguments."""
    service, real, place = Service(), ibox.fake.op_restore_finalise, ibox.fake.place_snapshot
    monkeypatch.setattr(ibox.fake, "place_snapshot", lambda f: (setattr(service, "placed", f), place(f))[1])
    call = AdminClient.call

    def through(self, op, args, **kw):
        if op == "restore.finalise":
            r = ibox.fake.realms[args["realm"]]
            service.heads = [{"seq": e["seq"], "hash": e["hash"]} for e in r.journal]
            service.instance = [{"seq": e["seq"], "hash": e["hash"]} for e in ibox.fake._instance_lines()]
            service.call(op, args)
            return real({"realm": args["realm"], "accept_journal_gap": True})
        return call(self, op, args, **kw)
    monkeypatch.setattr(AdminClient, "call", through)
    return service


def test_the_same_restore_run_again_goes_on_after_both_journals_moved(ibox, monkeypatch):
    ibox.deploy("shop", manifest("shop"))
    ibox.deploy("blog", manifest("blog", realm="blog"))
    snap, service = _snapshot(ibox), _through(ibox, monkeypatch)
    service.cut = "early"
    with pytest.raises(Cut):
        Run(ibox)("shop", snap, "--yes")
    path = ibox.store.root.path / file_name("shop")
    assert path.stat().st_mode & 0o777 == 0o600 and ibox.store.realms() == ["blog", "shop"]
    ibox.fake.journal(ibox.fake.realms["shop"], "user.disabled", {"user_id": "usr_x"})
    _tombstone(ibox)
    ibox.later(minutes=5)
    tick(ibox.backups())
    run = Run(ibox)
    assert run("shop", snap, "--yes") == 0
    first, fresh, resumed = service.calls
    assert fresh["expected_journal_head"]["seq"] > first["expected_journal_head"]["seq"]
    now = ibox.store.head(INSTANCE)
    assert resumed == {**first, "expected_instance_head": {"seq": now["seq"], "hash": now["hash"]}}
    assert "going on with it, with the answers given then" in run.text() and not path.exists()


def test_yes_does_not_go_on_with_another_incident_cut(ibox, monkeypatch):
    ibox.deploy("shop", manifest("shop"))
    snap, service = _snapshot(ibox), _through(ibox, monkeypatch)
    service.cut = "early"
    with pytest.raises(Cut):
        Run(ibox)("shop", snap, "--yes")
    cut, path = ibox.store.head("shop")["seq"], ibox.store.root.path / file_name("shop")
    before, run = path.read_text(), Run(ibox)
    with pytest.raises(Refused, match=f"was none and this run's is {cut}"):
        run("shop", snap, "--incident-cut", str(cut), "--yes")
    assert len(service.calls) == 2 and json.loads(path.read_text()) == json.loads(before)
    assert ibox.fake.realms["shop"].state == "awaiting_finalise"


@pytest.mark.parametrize("step", ["reapply", "rebuild_entry"])
@pytest.mark.parametrize("stop", [Cut, RestoreError])
def test_the_file_stays_until_the_new_secrets_are_delivered(ibox, monkeypatch, step, stop):
    ibox.deploy("shop", manifest("shop"))
    snap = _snapshot(ibox)
    path = ibox.store.root.path / file_name("shop")
    with monkeypatch.context() as mp:
        def stops(*_a):
            raise stop("It stops.")
        mp.setattr(AfterFinalise, step, stops)
        with pytest.raises(Cut if stop is Cut else Refused) as no:
            Run(ibox)("shop", snap, "--yes")
    assert ibox.fake.realms["shop"].state == "ready" and path.exists()
    assert stop is Cut or f"until you then remove {path} as root" in no.value.fix
    assert Run(ibox)("shop", snap, "--yes") == 0 and not path.exists()


def test_a_retire_removes_what_an_interrupted_restore_kept(ibox, monkeypatch):
    from boxmunge.commands import identity_admin_cmd as cmd
    for name in ("serve_auth_hosts", "ship_retirement", "stop_service"):
        monkeypatch.setattr(cmd, name, lambda *_: [])
    ibox.deploy("shop", manifest("shop"))
    path = ibox.store.root.path / file_name("shop")
    sent = SentArgs(ibox.store, "shop", FIRST, print)
    sent.sending({"realm": "shop"})
    cmd.run_retire(ibox.paths, AdminClient(ibox.fake), "shop", "owner", lambda _: "shop")
    assert not path.exists() and forget(ibox.store, "shop") == []
    sent.sending({"realm": "shop"})             # a retire that stopped before that, run again
    cmd.run_retire(ibox.paths, AdminClient(ibox.fake), "shop", "owner", lambda _: "shop")
    assert not path.exists()
