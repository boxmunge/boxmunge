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
from boxmunge.identity.backup import UnnamedJournals, pre_upgrade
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
    assert "Clear the cause named above, then run the restore again" in str(failed.value)
    assert "Fix what it names" not in str(failed.value)

    run_dirs: set[str] = set()                    # the reboot: tmpfs empty, the unit failed
    unit = {"state": "failed", "calls": []}
    monkeypatch.setattr(service, "_prepare_host", lambda paths: run_dirs.update(host_paths.RUN_DIRS))

    def start_in_order():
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
