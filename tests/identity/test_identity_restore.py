# SPDX-License-Identifier: Apache-2.0
"""`identity restore <realm> <snapshot>|--pre-upgrade`, and the project restore's realm line."""
from __future__ import annotations

import pytest

from boxmunge.commands.identity_restore import Refused, Restore, parse
from boxmunge.identity import auth_host_list, env_files, provision, realms
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal, NoAnswer
from boxmunge.identity.pre_upgrade import pre_upgrade
from boxmunge.identity.journal_ship import tick
from boxmunge.identity.offbox import NoOffbox
from boxmunge.identity.project_restore import realm_lines
from tests.identity.backup_box import IdentityBox
from tests.identity.backup_fakes import ExportingIdp, FakeRuntime
from tests.identity.test_reconcile import manifest


@pytest.fixture
def ibox(tmp_path, monkeypatch):
    return IdentityBox(tmp_path, monkeypatch)


class Run:
    def __init__(self, ibox, *, answers=(), runtime=None, offbox=None):
        self.ibox, self.out, self.asked, self.notices = ibox, [], [], []
        self.answers = list(answers)
        self.runtime = runtime or FakeRuntime(ibox.fake)
        self.restore = Restore(ibox.paths, AdminClient(ibox.fake), self.runtime, ibox.store,
                               offbox or ibox.offbox, ibox.sealer, self._ask, self.notices.append,
                               out=self.out.append)

    def _ask(self, prompt):
        self.asked.append(prompt)
        return self.answers.pop(0) if self.answers else None

    def __call__(self, *argv) -> int:
        return self.restore.run(parse(list(argv)))

    def text(self) -> str:
        return "\n".join(self.out)


def _secret(ibox, project, staging=False):
    return env_files.read(ibox.paths, project, staging)["OIDC_CLIENT_SECRET"]


def _snapshot(ibox) -> str:
    tick(ibox.backups())
    return ibox.store.snapshot_records("shop")[-1]["file"]


def _finalise_args(ibox):
    return [args for op, args in ibox.fake.calls if op == "restore.finalise"]


@pytest.fixture
def two(ibox):
    ibox.deploy("shop", manifest("shop"))
    ibox.deploy("blog", manifest("blog", realm="shop"))
    return ibox


def test_restore_rotates_every_member_secret_and_recreates_their_services(two):
    snap = _snapshot(two)
    old = {p: _secret(two, p) for p in ("shop", "blog")}
    run = Run(two)
    assert run("shop", snap, "--yes") == 0
    assert run.runtime.calls == ["stop", "place_snapshot", "start"]
    head = two.store.head("shop")
    assert _finalise_args(two) == [{"realm": "shop", "expected_journal_head": {"seq": head["seq"], "hash": head["hash"]}}]
    for project in ("shop", "blog"):
        new = _secret(two, project)
        client = two.fake.realms["shop"].clients[project]
        assert new != old[project] and client.secret == new
        assert old[project] not in (client.secret, client.previous_secret)    # the old one fails at /token
    for project in ("shop", "blog"):
        assert f"Run: boxmunge prod-deploy {project} --redeploy" in run.text()
    assert run.notices == [f"Realm shop was restored from snapshot {snap} by the owner."]
    entry = realms.load(two.paths)["realms"]["shop"]
    assert entry["revision"] == two.fake.realms["shop"].revision and set(entry["members"]) == {"shop", "blog"}


def test_lists_members_and_says_every_realm_pauses_then_asks_for_the_name(two):
    snap = _snapshot(two)
    run = Run(two, answers=["nope"])
    with pytest.raises(Refused, match="wasn't typed"):
        run("shop", snap)
    assert "Member projects: blog, shop." in run.text() and "Every realm on this box pauses" in run.text()
    assert run.runtime.calls == [] and _finalise_args(two) == []


def test_a_retired_realm_is_refused(two):
    snap = _snapshot(two)
    AdminClient(two.fake).call("realm.tombstone", {"realm": "shop", "confirm": "shop"})
    with pytest.raises(Refused, match="retired"):
        Run(two)("shop", snap, "--yes")


def test_a_rejected_finalise_leaves_the_realm_paused_and_serving_nothing(two):
    snap = _snapshot(two)
    head = two.store.head("shop")
    two.store.set_head({**head, "hash": "e" * 64})
    run = Run(two, offbox=NoOffbox())
    with pytest.raises(Refused, match="stays paused"):
        run("shop", snap, "--yes")
    assert two.fake.realms["shop"].state == "awaiting_finalise"
    assert "Next:" not in run.text() and "realm.apply" not in [op for op, _ in two.fake.calls[-3:]]


def test_incident_cut_is_passed_as_replay_until_seq(two):
    snap = _snapshot(two)
    cut = two.store.snapshot_records("shop")[-1]["taken_seq"]
    Run(two)("shop", snap, "--yes", "--incident-cut", str(cut))
    assert _finalise_args(two)[0]["replay_until_seq"] == cut


def test_a_user_disabled_after_the_backup_stays_disabled(two):
    uid = two.fake.add_user("shop", realm_admin=True)
    two.fake.add_user("shop", realm_admin=True)
    snap = _snapshot(two)
    AdminClient(two.fake).call("member.disable", {"realm": "shop", "user_id": uid})
    Run(two)("shop", snap, "--yes")
    user = next(u for u in two.fake.realms["shop"].users if u["user_id"] == uid)
    assert user["state"] == "disabled"


def test_a_snapshot_from_before_a_project_joined_brings_its_client_back(ibox):
    ibox.deploy("shop", manifest("shop"))
    snap = _snapshot(ibox)
    ibox.deploy("blog", manifest("blog", realm="shop"))
    blog_id = ibox.fake.realms["shop"].clients["blog"].client_id
    old = _secret(ibox, "blog")
    assert Run(ibox)("shop", snap, "--yes") == 0
    client = ibox.fake.realms["shop"].clients["blog"]
    assert client.client_id == blog_id and client.secret == _secret(ibox, "blog") != old


def test_a_client_removed_after_the_snapshot_stays_removed(two):
    snap = _snapshot(two)
    two.deploy("blog", manifest("blog", identity=False), ref="r2")
    assert "blog" not in two.fake.realms["shop"].clients
    assert Run(two)("shop", snap, "--yes") == 0
    assert "blog" not in two.fake.realms["shop"].clients
    assert "blog" not in realms.load(two.paths)["realms"]["shop"]["members"]


def test_pre_upgrade_picks_the_newest_pre_upgrade_snapshot(two):
    _snapshot(two)
    two.later(minutes=1)
    [newest] = [r for r in pre_upgrade(two.backups(), "sha256:" + "a" * 64, progress=lambda _t: None)
                if r["realm"] == "shop"]
    two.later(hours=25)
    tick(two.backups())                      # a newer daily snapshot isn't picked
    run = Run(two)
    assert run("shop", "--pre-upgrade", "--yes") == 0
    assert f"Restoring realm shop from {newest['file']}" in run.text()


# ---- a rebuilt box ----------------------------------------------------------------

def _rebuilt(ibox, *, keep_journals: bool):
    """A new, empty identity service, and the box's journals gone with it."""
    old = ibox.fake
    new = ExportingIdp(old.export_dir)
    new.snapshots, new.bodies, new.applied = old.snapshots, old.bodies, old.applied
    ibox.fake = new
    if not keep_journals:           # and no journal copy off-box either
        for owner in ("shop", "_instance"):
            for r in ibox.store.journal_records(owner):
                ibox.store.remove(ibox.store.journals(owner), r["file"])
            for rel in [k for k in ibox.offbox.files if k.startswith(f"{owner}/journal/")]:
                del ibox.offbox.files[rel]
    return FakeRuntime(new, journals=set())


def test_a_rebuilt_box_places_the_newest_journal_copies(two):
    snap = _snapshot(two)
    realm_id = two.fake.realms["shop"].realm_id
    runtime = _rebuilt(two, keep_journals=True)
    assert Run(two, runtime=runtime)("shop", snap, "--yes") == 0
    assert runtime.calls == ["stop", "place_snapshot", f"place_journal {realm_id}.jsonl",
                             "place_journal instance.jsonl", "start"]
    assert set(two.fake.realms["shop"].clients) == {"shop", "blog"}


def test_a_journal_gap_needs_the_typed_name_and_yes_refuses_it(two):
    snap = _snapshot(two)
    run = Run(two, runtime=_rebuilt(two, keep_journals=False))
    with pytest.raises(Refused, match="--yes stops here"):
        run("shop", snap, "--yes")
    assert two.fake.realms["shop"].state == "awaiting_finalise"
    assert "accept_journal_gap" not in _finalise_args(two)[-1]


def _finalise_fails(run, monkeypatch, exc, *, on_call: int):
    """The identity service carries finalise out, but call number `on_call` ends in `exc`."""
    real, seen = run.restore.idp.call, []

    def call(op, args):
        if op != "restore.finalise":
            return real(op, args)
        seen.append(args)
        if len(seen) != on_call:
            return real(op, args)
        if isinstance(exc, NoAnswer):
            real(op, args)
        raise exc
    monkeypatch.setattr(run.restore.idp, "call", call)


@pytest.mark.parametrize("gap", [False, True])
def test_no_answer_to_finalise_says_the_realm_may_serve_and_a_second_restore_completes_it(two, monkeypatch, gap):
    snap = _snapshot(two)
    old = _secret(two, "shop")
    runtime = _rebuilt(two, keep_journals=False) if gap else None
    run = Run(two, answers=["shop", "shop"], runtime=runtime)
    lost = NoAnswer("restore.finalise", "internal", None, "The identity service didn't answer.", "Retry.")
    _finalise_fails(run, monkeypatch, lost, on_call=2 if gap else 1)
    with pytest.raises(Refused, match="may be paused or already serving") as caught:
        run("shop", snap)
    assert "stays paused" not in str(caught.value) and "even if the realm is already serving" in caught.value.fix
    assert two.fake.realms["shop"].state == "ready" and _secret(two, "shop") == old
    if not gap:
        assert Run(two)("shop", snap, "--yes") == 0
        assert _secret(two, "shop") == two.fake.realms["shop"].clients["shop"].secret != old


@pytest.mark.parametrize("yes", [False, True])
def test_a_rerun_after_no_answer_asks_about_changes_that_never_reached_the_journal(two, monkeypatch, yes):
    """The interrupted finalise stays open; run again, the service checks once more what may not
    have reached the journal, and the owner decides (contract 2.9)."""
    snap = _snapshot(two)
    first = Run(two, answers=["shop"])
    lost = NoAnswer("restore.finalise", "internal", None, "The identity service didn't answer.", "Retry.")
    calls = []

    def ends(op, args, real=first.restore.idp.call):
        if op != "restore.finalise":
            return real(op, args)
        raise lost
    monkeypatch.setattr(first.restore.idp, "call", ends)
    with pytest.raises(Refused, match="didn't answer"):
        first("shop", snap)
    assert two.fake.realms["shop"].state == "awaiting_finalise"

    again = Run(two, answers=["shop", "shop"])

    def asks(op, args, real=again.restore.idp.call):
        if op == "restore.finalise":
            calls.append(dict(args))
            if not args.get("accept_journal_gap"):
                raise IdentityRefusal(op, "conflict", "/args/accept_journal_gap",
                                      "Changes may not have reached the journal.", "Accept the gap.")
            return {**real(op, args), "journal": "gap"}
        return real(op, args)
    monkeypatch.setattr(again.restore.idp, "call", asks)
    if yes:
        with pytest.raises(Refused, match="--yes stops here"):
            again("shop", snap, "--yes")
        assert len(calls) == 1 and two.fake.realms["shop"].state == "awaiting_finalise"
        return
    assert again("shop", snap) == 0
    assert len(again.asked) == 2 and "accept the gap" in again.asked[1]
    assert calls[1] == {**calls[0], "accept_journal_gap": True} and len(calls) == 2
    assert "Finalised realm shop: journal incomplete (the gap was accepted), " in again.text()
    assert again.runtime.calls.count("place_snapshot") == 1 and two.fake.realms["shop"].state == "ready"


def test_a_set_aside_realm_is_restored(two, contract_28):
    from tests.identity.fake_idp import SET_ASIDE
    snap = _snapshot(two)
    two.fake.set_state("shop", SET_ASIDE)
    run = Run(two, answers=["shop", "shop"])
    assert run("shop", snap) == 0
    assert two.fake.realms["shop"].state == "ready" and "Finalised realm shop" in run.text()


def test_a_refusal_after_the_gap_is_accepted_says_the_realm_stays_paused(two, monkeypatch):
    snap = _snapshot(two)
    run = Run(two, answers=["shop", "shop"], runtime=_rebuilt(two, keep_journals=False))
    full = IdentityRefusal("restore.finalise", "internal", None, "The disk is full.", "Free space.")
    _finalise_fails(run, monkeypatch, full, on_call=2)
    with pytest.raises(Refused, match="The disk is full.*stays paused"):
        run("shop", snap)


def test_an_accepted_gap_rebuilds_the_spec_images_first_then_one_full_apply(ibox, monkeypatch):
    ibox.deploy("shop", ibox.branded("shop"))
    ibox.deploy("blog", manifest("blog", realm="shop"))
    snap = _snapshot(ibox)
    run = Run(ibox, answers=["shop", "shop"], runtime=_rebuilt(ibox, keep_journals=False))
    waited = []

    def concurrent_deploy(fake, args):
        monkeypatch.setattr(provision, "LOCK_WAIT_SECONDS", 0.2)
        try:
            with provision.realm_lock(ibox.paths, "shop", "blog"):
                waited.append("got the lock")
        except provision.ProvisionRefused as exc:
            waited.append(str(exc))
    ibox.fake.before["realm.apply"] = concurrent_deploy
    assert run("shop", snap) == 0
    assert "The identity service says:" in run.text() and len(run.asked) == 2
    ops = [(op, args) for op, args in ibox.fake.calls if op in ("restore.finalise", "asset.put", "realm.apply")]
    assert [op for op, _ in ops] == ["restore.finalise", "restore.finalise", "asset.put", "realm.apply", "realm.apply"]
    assert ops[1][1]["accept_journal_gap"] is True
    full, second = ops[3][1], ops[4][1]
    assert "brand" in full["spec"] and full["mint_for"] in ("shop", "blog")
    assert "brand" not in second["spec"] and second["mint_for"] != full["mint_for"]
    assert waited and "being changed by another deploy" in waited[0]      # a deploy waits on the lock
    assert ibox.fake.realms["shop"].brand["logo"]["sha256"] in ibox.fake.realms["shop"].assets
    for project in ("shop", "blog"):
        assert ibox.fake.realms["shop"].clients[project].secret == _secret(ibox, project)


def test_a_rebuilt_box_fetches_the_realm_from_off_box(two):
    snap = _snapshot(two)
    runtime = _rebuilt(two, keep_journals=True)
    two.store.root.child("shop").remove_name("head.json")
    for r in two.store.snapshot_records("shop"):
        two.store.remove(two.store.snapshots("shop"), r["file"])
    for owner in ("shop", "_instance"):
        for r in two.store.journal_records(owner):
            two.store.remove(two.store.journals(owner), r["file"])
    run = Run(two, runtime=runtime)
    assert run("shop", snap, "--yes") == 0
    assert "Fetched shop/head.json from the off-box copy." in run.text()
    assert "expected_journal_head" in _finalise_args(two)[0]


def test_without_a_snapshot_name_it_lists_them(two):
    _snapshot(two)
    run = Run(two, offbox=NoOffbox())
    with pytest.raises(Refused, match="Name the snapshot"):
        run("shop")
    assert "daily, taken" in run.text()


# ---- the project restore's line ---------------------------------------------------------

def test_project_restore_says_the_realm_was_not_restored(two):
    assert realm_lines(two.paths, "blog") == ["Realm shop was not restored; its users are current."]
    assert realm_lines(two.paths, "forum") == []


def test_project_restore_on_a_rebuilt_box_names_identity_restore(two):
    auth_host_list.path(two.paths).unlink()
    [line] = realm_lines(two.paths, "shop")
    assert line.startswith("This box has no identity data for realm shop.")
    assert "sudo boxmunge-server identity restore shop <snapshot>" in line
