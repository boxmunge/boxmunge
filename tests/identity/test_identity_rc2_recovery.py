# SPDX-License-Identifier: Apache-2.0
"""Recovery paths the 0.14.0-rc.2 rehearsal found broken.

- X2: after a retire, the identity service keeps exporting the retired realm's journal
  (contract §6.9) but no longer lists the realm, so every journal ship and image
  switch failed on a journal boxmunge couldn't name.
- Check 11: the last retire's final ship exported nothing, so the instance journal's
  tombstone never left the box.
- R-MARKER: after a reboot with a restore left stopped, the printed re-run failed on
  missing run directories, and the unit stayed failed once it succeeded.
"""
from __future__ import annotations

import pytest

from boxmunge.commands import identity_ensure as helper
from boxmunge.commands.identity_restore import Refused
from boxmunge.identity import host_paths, maintenance, service
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.backup_state import UnnamedJournals
from boxmunge.identity.pre_upgrade import pre_upgrade
from boxmunge.identity.backup_store import INSTANCE
from boxmunge.identity.idp_runtime import HostRuntime
from boxmunge.identity.journal_ship import read_state, tick
from tests.identity.backup_box import IdentityBox
from tests.identity.test_identity_restore import Run, _snapshot
from tests.identity.test_identity_restore_offbox import DownUntilStarted, FailingPlace
from tests.identity.test_reconcile import manifest


@pytest.fixture
def ibox(tmp_path, monkeypatch):
    return IdentityBox(tmp_path, monkeypatch)


def _retire(ibox, realm: str) -> None:
    assert helper.main(["retire", realm], paths=ibox.paths, idp_factory=lambda: AdminClient(ibox.fake),
                       ask=lambda prompt: realm) == 0


def _instance_shipped(ibox) -> int:
    return read_state(ibox.store)["offbox_latest"][INSTANCE]["last_seq"]


# ---- X2 --------------------------------------------------------------------------------------

def test_a_journal_ship_after_a_retire_files_the_retired_journal_under_its_name(ibox):
    ibox.deploy("shop", manifest("shop"))
    ibox.deploy("blog", manifest("blog"))
    tick(ibox.backups())
    _retire(ibox, "blog")
    ibox.later(minutes=5)
    state, _lines = tick(ibox.backups())
    assert state["failures"] == [] and state["errors"] == [] and state["sync_error"] is None
    blog_id = ibox.fake.tombstones["blog"]
    assert [r["journal"] for r in ibox.store.journal_records("blog") if r["role"] == "latest"] == [blog_id]
    assert blog_id not in ibox.store.realms()                   # no copy filed under the raw id
    ibox.later(hours=25)
    state, _lines = tick(ibox.backups())                        # and every later run too
    assert state["failures"] == [] and state["errors"] == []


def test_an_image_switch_after_a_retire_snapshots_and_exports(ibox):
    ibox.deploy("shop", manifest("shop"))
    ibox.deploy("blog", manifest("blog"))
    _retire(ibox, "blog")
    records = pre_upgrade(ibox.backups(), "sha256:" + "a" * 64, progress=lambda _t: None)
    assert [r["realm"] for r in records] == ["shop"]
    assert any(r["role"] == "latest" for r in ibox.store.journal_records("blog"))


def test_a_retired_journal_is_named_from_the_backups_when_realms_json_lost_it(ibox):
    """realms.json is derived state: the journal copies already kept name the realm too."""
    from boxmunge.identity import realms
    ibox.deploy("shop", manifest("shop"))
    ibox.deploy("blog", manifest("blog"))
    tick(ibox.backups())
    _retire(ibox, "blog")
    realms.save_realm(ibox.paths, "blog", None)
    ibox.later(minutes=5)
    state, _lines = tick(ibox.backups())
    assert state["failures"] == []
    assert len([r for r in ibox.store.journal_records("blog") if r["role"] == "latest"]) == 1


def test_a_retired_journal_is_named_from_the_instance_journal_with_no_record_on_the_box(ibox):
    """A box rebuilt with an older realms.json and no identity backups: the identity
    service's instance journal (realm.tombstoned names the slug) still names it."""
    from boxmunge.identity import realms
    ibox.deploy("shop", manifest("shop"))
    ibox.deploy("blog", manifest("blog"))
    _retire(ibox, "blog")
    realms.save_realm(ibox.paths, "blog", None)
    exported = ibox.backups().export_journals({ibox.fake.realms["shop"].realm_id: "shop"})
    assert set(exported) == {"shop", "blog", INSTANCE}


def _unnamed(ibox) -> str:
    """blog leaves the identity service's lists with no record anywhere: not in realms.json,
    the backups, or the instance journal (the fake's has no realm.created line)."""
    from boxmunge.identity import realms
    ibox.deploy("shop", manifest("shop"))
    ibox.deploy("blog", manifest("blog"))
    blog = ibox.fake.realms.pop("blog")
    ibox.fake.retired["blog"] = blog
    realms.save_realm(ibox.paths, "blog", None)
    return blog.realm_id


def test_an_unnamed_journal_is_refused_after_every_other_one_is_stored(ibox):
    blog_id = _unnamed(ibox)
    with pytest.raises(UnnamedJournals) as raised:
        ibox.backups().export_journals({ibox.fake.realms["shop"].realm_id: "shop"})
    assert raised.value.realm_ids == [blog_id] and set(raised.value.exported) == {"shop", INSTANCE}
    text = str(raised.value)
    assert blog_id in text and str(host_paths.journal_dir(ibox.paths) / f"{blog_id}.jsonl") in text
    assert "Fix: copy that file off the box now" in text and "Report it" not in text
    assert "neither this box's records" in text and "disagree" not in text and raised.value.conflicts == {}
    assert any(r["role"] == "latest" for r in ibox.store.journal_records("shop"))
    assert any(r["role"] == "latest" for r in ibox.store.journal_records(INSTANCE))
    assert blog_id not in ibox.store.realms() and "blog" not in ibox.store.realms()
    assert list(host_paths.export_dir(ibox.paths).iterdir()) == []


def test_the_tick_records_the_export_as_far_as_it_got(ibox):
    blog_id = _unnamed(ibox)
    state, _lines = tick(ibox.backups())
    assert [f["message"] for f in state["failures"]] == [str(UnnamedJournals(ibox.paths, [blog_id], {}))]
    assert state["last_export_at"] is not None
    assert state["realms"]["shop"]["exported_seq"] == ibox.fake.realms["shop"].journal[-1]["seq"]
    assert _instance_shipped(ibox) == len(ibox.fake.instance_journal)


# ---- check 11 --------------------------------------------------------------------------------

def test_the_last_retire_ships_the_instance_journal_ending_with_the_tombstone(ibox):
    ibox.deploy("shop", manifest("shop"))
    tick(ibox.backups())
    before = _instance_shipped(ibox)
    _retire(ibox, "shop")
    assert ibox.fake.instance_journal[-1]["event"] == "realm.tombstoned"
    state, lines = tick(ibox.backups())          # stop_after_last_retire starts this run before the stop
    assert state["failures"] == [] and "Exported the identity journals (shop retired)." in lines
    assert _instance_shipped(ibox) == len(ibox.fake.instance_journal) > before
    assert "shop" not in state["realms"]
    _state, lines = tick(ibox.backups())          # once shipped, a retire is not a reason again
    assert not any(line.startswith("Exported") for line in lines)


# ---- R-MARKER --------------------------------------------------------------------------------

class Rebooted(DownUntilStarted):
    """A box rebooted while a restore had left the service stopped: the unit's start was
    refused, so /run/boxmunge-idp's directories were never made and the unit is failed.
    start() and resume_unit() are the host runtime's own."""

    def __init__(self, fake, paths):
        super().__init__(fake)
        self.host = HostRuntime(paths)

    def start(self):
        self.host.start()
        super().start()

    def resume_unit(self):
        assert any(op == "restore.finalise" for op, _ in self.fake.calls)    # never mid-finalise
        self.calls.append("resume_unit")
        return self.host.resume_unit()


def test_after_a_reboot_the_printed_rerun_finishes_and_leaves_the_unit_active(ibox, monkeypatch):
    ibox.deploy("shop", manifest("shop"))
    snap = _snapshot(ibox)
    with pytest.raises(Refused) as failed:
        Run(ibox, runtime=FailingPlace(ibox.fake, intact=False))("shop", snap, "--yes")
    assert "Clear the cause named above first. Run the restore again" in str(failed.value)
    assert "Fix what it names" not in str(failed.value)

    run_dirs: set[str] = set()                    # the reboot: tmpfs empty, the unit failed
    unit = {"state": "failed", "calls": []}
    monkeypatch.setattr(service, "_prepare_host", lambda paths: run_dirs.update(host_paths.RUN_DIRS))

    def start_in_order(starts):
        if not run_dirs:
            raise service.ServiceError("docker start boxmunge-idp-signer failed: bind source path does not exist: "
                                       "/run/boxmunge-idp/signer")
    monkeypatch.setattr(service, "start_idp_in_order", start_in_order)

    def systemctl(*args):
        unit["calls"].append(args)
        if args[0] == "is-active":
            return 0 if unit["state"] == "active" else 3
        if args[:2] == ("start", "--no-block"):
            unit["state"] = "active"
            return 0
        raise AssertionError(args)
    monkeypatch.setattr(service, "systemctl", systemctl)

    runtime = Rebooted(ibox.fake, ibox.paths)
    run = Run(ibox, runtime=runtime)
    assert run("shop", snap, "--yes") == 0
    assert run_dirs == set(host_paths.RUN_DIRS)
    assert runtime.calls[:3] == ["stop", "place_snapshot", "start"] and runtime.calls[-1] == "resume_unit"
    assert maintenance.left_stopped(ibox.paths) is None
    assert unit["state"] == "active" and ("start", "--no-block", host_paths.UNIT) in unit["calls"]
    assert f"Queued a start of {host_paths.UNIT}" in run.text()


def test_a_restore_with_no_marker_leaves_the_unit_alone(ibox):
    ibox.deploy("shop", manifest("shop"))
    snap = _snapshot(ibox)
    run = Run(ibox)
    assert run("shop", snap, "--yes") == 0
    assert "resume_unit" not in run.runtime.calls


def test_the_unit_already_active_is_not_started_again(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(service, "systemctl", lambda *a: seen.append(a) or 0)
    assert HostRuntime(tmp_path).resume_unit() is None and seen == [("is-active", "--quiet", host_paths.UNIT)]


def test_a_unit_that_will_not_start_says_so(monkeypatch, tmp_path):
    from boxmunge.identity.idp_runtime import IdpRuntimeError
    monkeypatch.setattr(service, "systemctl", lambda *a: 3 if a[0] == "is-active" else 1)
    with pytest.raises(IdpRuntimeError, match="sudo systemctl restart boxmunge-idp.service"):
        HostRuntime(tmp_path).resume_unit()


# ---- names from the instance journal are checked, and sources that disagree name nothing --------

def _instance_line(ibox, realm_id: str, slug: str, event: str = "realm.tombstoned") -> None:
    ibox.fake.instance_journal.append({"event": event, "realm": slug, "realm_id": realm_id, "at": ibox.fake.epoch()})


def _dirs(ibox) -> set:
    root = ibox.store.root.path
    return {p.relative_to(root.parent) for p in root.parent.rglob("*") if p.is_dir()}


@pytest.mark.parametrize("slug", ["..", "_instance", "a/b", "Blog", "."])
def test_an_instance_journal_name_that_is_not_a_realm_name_names_nothing(ibox, slug):
    blog_id = _unnamed(ibox)
    _instance_line(ibox, blog_id, slug)
    before = _dirs(ibox)
    with pytest.raises(UnnamedJournals) as raised:
        ibox.backups().export_journals({ibox.fake.realms["shop"].realm_id: "shop"})
    assert raised.value.realm_ids == [blog_id]
    root = ibox.store.root.path.name
    assert {d for d in _dirs(ibox) - before if d.parts[0] != root} == set()      # nothing outside the store
    assert {d.parts[1] for d in _dirs(ibox) if d.parts[0] == root and len(d.parts) > 1} == {"shop", INSTANCE}


def test_a_good_instance_journal_name_names_it_and_a_bad_realm_id_is_ignored(ibox):
    blog_id = _unnamed(ibox)
    _instance_line(ibox, "../escape", "escape")
    _instance_line(ibox, blog_id, "blog")
    exported = ibox.backups().export_journals({ibox.fake.realms["shop"].realm_id: "shop"})
    assert set(exported) == {"shop", "blog", INSTANCE} and "escape" not in ibox.store.realms()


def test_a_live_realms_name_claimed_by_a_retired_id_stays_the_live_realms(ibox):
    blog_id = _unnamed(ibox)
    shop_id = ibox.fake.realms["shop"].realm_id
    _instance_line(ibox, blog_id, "shop")
    with pytest.raises(UnnamedJournals) as raised:
        ibox.backups().export_journals({shop_id: "shop"})
    assert raised.value.realm_ids == [blog_id] and set(raised.value.exported) == {"shop", INSTANCE}
    assert raised.value.conflicts == {blog_id: {"shop": ["the instance journal"]}}
    text = str(raised.value)
    assert f"{blog_id} is named shop by the instance journal" in text and "sources disagree" in text
    assert "Fix: copy that file off the box now (as root)" in text and "neither this box's records" not in text
    assert [r["journal"] for r in ibox.store.journal_records("shop") if r["role"] == "latest"] == [shop_id]


def test_the_live_realm_keeps_shipping_while_a_retired_id_claims_its_name(ibox):
    blog_id = _unnamed(ibox)
    _instance_line(ibox, blog_id, "shop")
    state, _ = tick(ibox.backups())
    first = state["realms"]["shop"]["exported_seq"]
    assert state["unnamed"]["realm_ids"] == [blog_id]
    ibox.fake.journal(ibox.fake.realms["shop"], "signout.everywhere", {"user_id": "u1"})   # a new line
    ibox.later(minutes=5)
    state, lines = tick(ibox.backups())
    assert state["realms"]["shop"]["exported_seq"] == ibox.fake.realms["shop"].journal[-1]["seq"] > first
    ibox.later(minutes=5)
    _state, lines = tick(ibox.backups())                                 # nothing new: no export each tick
    assert not any(line.startswith("Exported") for line in lines)


def test_two_retired_ids_sharing_a_name_are_both_left_unnamed(ibox):
    from boxmunge.identity import realms
    blog_id = _unnamed(ibox)
    ibox.deploy("forum", manifest("forum"))
    forum = ibox.fake.realms.pop("forum")
    ibox.fake.retired["forum"] = forum
    realms.save_realm(ibox.paths, "forum", None)
    _instance_line(ibox, blog_id, "old")
    _instance_line(ibox, forum.realm_id, "old")
    with pytest.raises(UnnamedJournals) as raised:
        ibox.backups().export_journals({ibox.fake.realms["shop"].realm_id: "shop"})
    assert sorted(raised.value.realm_ids) == sorted([blog_id, forum.realm_id])
    assert set(raised.value.conflicts) == {blog_id, forum.realm_id} and "old" not in ibox.store.realms()
    assert f"{forum.realm_id} is named old by the instance journal" in str(raised.value)


def test_one_id_named_two_ways_is_left_unnamed(ibox):
    blog_id = _unnamed(ibox)
    _instance_line(ibox, blog_id, "blog", "realm.created")
    _instance_line(ibox, blog_id, "blogx")
    with pytest.raises(UnnamedJournals) as raised:
        ibox.backups().export_journals({ibox.fake.realms["shop"].realm_id: "shop"})
    assert raised.value.realm_ids == [blog_id] and "blog" not in ibox.store.realms()
    assert f"{blog_id} is named blog by the instance journal, blogx by the instance journal" in str(raised.value)


def test_a_store_owner_that_is_not_a_realm_name_is_refused_before_any_path(ibox):
    from boxmunge.identity.root_dir import RootDirError
    for owner in ("..", "a/b", "rlm_x", "Shop"):
        for make in (ibox.store.journals, ibox.store.snapshots, ibox.store.fetched, ibox.store.head):
            with pytest.raises(RootDirError, match="is not a realm name"):
                make(owner)


def test_an_unnamed_journal_stays_a_failure_at_every_run_until_named(ibox):
    blog_id = _unnamed(ibox)
    state, _ = tick(ibox.backups())
    message = state["unnamed"]["message"]
    assert state["unnamed"]["realm_ids"] == [blog_id] and [f["message"] for f in state["failures"]] == [message]
    ibox.later(minutes=5)
    state, lines = tick(ibox.backups())                      # nothing to export: still said
    assert not any(line.startswith("Exported") for line in lines)
    assert [f["message"] for f in state["failures"]] == [message]
    _instance_line(ibox, blog_id, "blog")
    ibox.later(hours=25)
    state, _ = tick(ibox.backups())                          # the next export names it: cleared
    assert state["unnamed"] is None and state["failures"] == []
    ibox.later(minutes=5)
    state, _ = tick(ibox.backups())
    assert state["failures"] == []
