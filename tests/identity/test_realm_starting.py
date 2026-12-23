# SPDX-License-Identifier: Apache-2.0
"""One realm `starting` by itself, long after the service started: the service can't check
its data just now. Nothing waits for it for long, and the other realms carry on."""
from __future__ import annotations

import os
from datetime import timedelta

import pytest

from boxmunge import root_health
from boxmunge.commands.identity_restore import Refused
from boxmunge.health_checks import identity as check
from boxmunge.health_checks import identity_box
from boxmunge.identity import idp_starting
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.idp_starting import StartedClient, wait_until_started
from boxmunge.identity.image_switch import realm_lines
from boxmunge.identity.journal_ship import tick
from tests.identity import test_identity_root_check as root_check
from tests.identity.backup_box import IdentityBox
from tests.identity.health_fakes import install
from tests.identity.test_identity_restore import Run, _snapshot
from tests.identity.test_reconcile import manifest


@pytest.fixture
def box(tmp_path, monkeypatch):
    box = IdentityBox(tmp_path, monkeypatch)
    box.deploy("shop", manifest("shop"))
    box.deploy("forum", manifest("forum"))
    return box


def test_a_wait_gives_a_realm_a_moment_and_then_goes_on(box, monkeypatch):
    slept = box.fake.start_up_work(monkeypatch, 0)
    box.fake.set_state("shop", "starting")
    wait_until_started(AdminClient(box.fake))
    assert len(slept) == idp_starting.REALM_WAIT


def test_a_wait_ends_as_soon_as_the_realm_is_ready(box, monkeypatch):
    slept = box.fake.start_up_work(monkeypatch, 0)
    box.fake.set_state("shop", "starting")

    def sleep(s):
        slept.append(s)
        if len(slept) == 2:
            box.fake.set_state("shop", "ready")
    monkeypatch.setattr(idp_starting, "sleep", sleep)
    wait_until_started(AdminClient(box.fake))
    assert len(slept) == 2


def test_the_moment_stays_within_the_callers_budget(box, monkeypatch):
    slept = box.fake.start_up_work(monkeypatch, 0)
    box.fake.set_state("shop", "starting")
    wait_until_started(AdminClient(box.fake), wait=4)
    assert len(slept) == 4


def test_another_realm_is_worked_on_meanwhile(box, monkeypatch):
    box.fake.start_up_work(monkeypatch, 0)
    box.fake.set_state("shop", "starting")
    client = StartedClient(AdminClient(box.fake))
    assert {r["realm"] for r in client.call("realm.list", {})["realms"]} == {"shop", "forum"}
    assert client.call("member.list", {"realm": "forum"})["members"] == []


def test_only_an_op_about_the_realm_waits_for_it(box, monkeypatch):
    slept = box.fake.start_up_work(monkeypatch, 0)
    box.fake.set_state("shop", "starting")
    client = StartedClient(AdminClient(box.fake))
    client.call("realm.list", {})
    client.call("health", {})
    client.call("realm.status", {"realm": "forum"})
    assert slept == []
    assert client.call("realm.status", {"realm": "shop"})["state"] == "starting"
    assert len(slept) == idp_starting.REALM_WAIT
    with pytest.raises(IdentityRefusal) as refused:
        client.call("member.list", {"realm": "shop"})
    assert refused.value.code == "admin_starting" and len(slept) == 2 * idp_starting.REALM_WAIT


def test_a_list_still_waits_for_the_services_own_start_up(box, monkeypatch):
    slept = box.fake.start_up_work(monkeypatch, 5)
    listed = StartedClient(AdminClient(box.fake)).call("realm.list", {})["realms"]
    assert len(slept) == 5 and {r["state"] for r in listed} == {"ready"}


def test_the_tick_leaves_only_that_realms_snapshot_to_a_later_run(box):
    box.fake.set_state("shop", "starting")
    state, _ = tick(box.backups())
    assert state["failures"] == [] and state["last_export_at"] is not None
    assert (state["realms"]["shop"]["snapshot_at"], state["realms"]["forum"]["snapshot_at"] is None) == (None, False)
    box.fake.set_state("shop", "ready")
    state, _ = tick(box.backups())
    assert state["realms"]["shop"]["snapshot_at"] is not None


def test_the_realm_can_still_be_restored(box, monkeypatch):
    """The restore is what repairs it. What is staged can't be written, so the owner accepts that loss."""
    snap, run = _snapshot(box), Run(box)
    box.fake.start_up_work(monkeypatch, 0)
    box.fake.set_state("shop", "starting")
    box.fake.refuse_next["journal.export"] = ("admin_starting", None, "Shop's data can't be checked.", "Retry.")
    with pytest.raises(Refused) as refused:
        run("shop", snap, "--yes")
    assert "start-up work" not in str(refused.value) and "--yes stops here" in str(refused.value)


def test_a_switch_names_it_without_calling_it_start_up(box):
    box.fake.set_state("shop", "starting")
    lines, alerts = realm_lines(AdminClient(box.fake).call("health", {}))
    assert alerts == [] and any("shop" in line and "still checking this realm's data" in line for line in lines)


# ---- health ------------------------------------------------------------------------------------------

def test_health_notes_it_once_and_warns_when_it_lasts(tmp_path, monkeypatch):
    install(monkeypatch, check, "2026-12-20T09:58:00Z")
    paths, fake = root_check.make_box(tmp_path)
    monkeypatch.setattr(root_health, "TRUSTED_UID", os.getuid())
    paths.state.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(check, "_admin_started", lambda: pytest.fail("the container's start says nothing here"))
    fake.set_state("community", "starting")
    first = root_check.run(paths, fake)
    assert first.status == "ok" and "Realm community's data could not be checked just now" in first.detail
    root_health.write_record(paths, [first], now=root_check.NOW - timedelta(minutes=5))
    second = root_check.run(paths, fake)
    assert second.status == "warn" and "could not at the last check either" in second.detail
    assert "start-up work" not in second.detail and "could not be read steadily for 500 ms" in second.detail
    root_health.write_record(paths, [second], now=root_check.NOW - timedelta(minutes=5))
    assert root_check.run(paths, fake).status == "warn"
    fake.set_state("community", "ready")
    assert root_check.run(paths, fake).status == "ok"


def test_the_warning_gives_the_services_reason_as_one_clean_line():
    row = {"realm": "shop", "warnings": [{"code": "store_unsettled", "message": "read \x1b[31mfailed\x1b[0m\non store.db"}]}
    found = identity_box.Findings()
    identity_box.unsettled_findings(row, "Realm shop's data could not be checked just now", found)
    assert found.status == "warn" and "It says: read failed on store.db" in found.items[0][1]
