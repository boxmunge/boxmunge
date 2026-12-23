# SPDX-License-Identifier: Apache-2.0
"""Identity image switches: snapshots, then the record, then the swap; and each
realm judged on its own after a rollback, never restored unattended."""
from __future__ import annotations

import pytest

from boxmunge.identity import image_switch
from boxmunge.identity.switch_records import SWITCHES
from tests.identity.backup_box import IdentityBox
from tests.identity.test_reconcile import manifest

PIN_A, PIN_B = "sha256:" + "a" * 64, "sha256:" + "b" * 64


@pytest.fixture
def ibox(tmp_path, monkeypatch):
    box = IdentityBox(tmp_path, monkeypatch)
    box.deploy("shop", manifest("shop"))
    box.deploy("forum", manifest("forum"))
    return box


def _switch(ibox, from_pin, to_pin, after: dict[str, str], events: list):
    """One switch; `after` is each realm's state once the new image starts."""
    def start():
        events.append("start")
        for realm, state in after.items():
            ibox.fake.set_state(realm, state)
    image_switch.switch(ibox.backups(), from_pin, to_pin, release="0.14.0", schemas=None, stop=lambda: events.append("stop"), start=start,
                        fallback=lambda: events.append("fallback"), progress=events.append,
                        now=lambda: ibox.fake.clock)
    return image_switch.realm_lines(ibox.fake.op_health({}))


def test_snapshots_and_the_record_come_before_the_stop(ibox):
    events = []
    _switch(ibox, PIN_A, PIN_B, {}, events)
    assert events[:2] == ["Snapshotting realm 1 of 2: forum…", "Snapshotting realm 2 of 2: shop…"]
    assert events[-2:] == ["stop", "start"]
    switches = ibox.store.read_json(SWITCHES, {"switches": []})["switches"]
    assert [(s["from"], s["to"], s["reused"], s["state"]) for s in switches] == [(PIN_A, PIN_B, {}, "done")]


def test_a_rollback_lets_an_unmigrated_realm_serve_and_pauses_only_the_migrated_one(ibox):
    """Upgrade A -> B: shop's migration commits, forum's fails (store_not_migrated).
    Rollback B -> A: forum's store is still at A's schema, so it simply serves; shop
    is store_too_new and fails closed with the exact restore command. Nothing restores."""
    events = []
    _switch(ibox, PIN_A, PIN_B, {"forum": "store_not_migrated"}, events)
    calls = len(ibox.fake.calls)
    lines, alerts = _switch(ibox, PIN_B, PIN_A, {"forum": "ready", "shop": "store_too_new"}, events)
    assert any(e.startswith("Realm forum: data unchanged since the pre-upgrade snapshot") for e in events)
    assert "Realm forum: serving on identity service" in lines[0]
    assert alerts == [lines[1]]
    assert "Sign-in for realm shop is paused" in alerts[0]
    assert "sudo boxmunge-server identity restore shop --pre-upgrade" in alerts[0]
    assert "upgrade again" not in alerts[0].lower()      # restore first: store_too_new blocks any switch
    assert not any(op == "restore.finalise" for op, _ in ibox.fake.calls[calls:])
    reused = ibox.store.read_json(SWITCHES, {"switches": []})["switches"][-1]["reused"]
    assert list(reused) == ["forum"]


def test_store_too_new_stops_a_switch_before_anything_stops(ibox):
    from boxmunge.identity.backup_state import CollectError
    ibox.fake.set_state("shop", "store_too_new")
    events = []
    with pytest.raises(CollectError, match="nothing was switched"):
        _switch(ibox, PIN_A, PIN_B, {}, events)
    assert "stop" not in events
    assert ibox.store.read_json(SWITCHES, {"switches": []})["switches"] == []


@pytest.mark.parametrize("state, words", [
    ("store_not_migrated", "data upgrade failed at start-up (migration_failed)"),
    ("journal_too_new", "its journal was written by a newer identity service"),
    ("awaiting_finalise", "it waits for a restore to be finished. Finish it with: sudo boxmunge-server identity "
                          "restore shop <snapshot> (without a name it lists them)."),
])
def test_other_paused_states_are_named_with_their_way_out(state, words):
    health = {"version": "0.1.0", "realms": [{"realm": "shop", "state": state}]}
    lines, alerts = image_switch.realm_lines(health)
    assert lines == alerts and words in alerts[0]


def test_a_switch_that_fails_midway_leaves_the_old_pin_unsuperseded(ibox):
    """Recorded pending before the stop and failed after: the old pin's snapshots keep their exemption."""
    from boxmunge.identity.switch_records import superseded_pins
    from boxmunge.identity.image_switch import SwitchFailed
    events = []

    def broken():
        raise RuntimeError("admin unhealthy")
    with pytest.raises(SwitchFailed, match="runs again"):
        image_switch.switch(ibox.backups(), PIN_A, PIN_B, release="0.14.0", schemas=None, stop=lambda: events.append("stop"), start=broken,
                            fallback=lambda: events.append("fallback"), progress=lambda t: None,
                            now=lambda: ibox.fake.clock)
    assert events == ["stop", "stop", "fallback"]
    assert ibox.store.read_json(SWITCHES, {"switches": []})["switches"][-1]["state"] == "failed"
    assert superseded_pins(ibox.store) == {}


def test_a_killed_switch_is_switched_away_from_on_its_own_snapshots(ibox):
    """A pending switch A -> B whose B never came up healthy: the rollback reuses B's snapshots."""
    from boxmunge.identity.pre_upgrade import pre_upgrade, pre_upgrade_offline
    from boxmunge.identity.switch_records import record_switch
    taken = pre_upgrade(ibox.backups(), PIN_B, progress=lambda t: None)
    record_switch(ibox.store, PIN_A, PIN_B, ibox.fake.clock, state="pending")
    ids = {r["realm"]: r["realm_id"] for r in taken}
    seen = []
    assert pre_upgrade_offline(ibox.backups(), PIN_B, ids, seen.append) == sorted(taken, key=lambda r: r["realm"])
    assert all("isn't healthy; reusing the pre-upgrade snapshot" in line for line in seen)
    with pytest.raises(Exception, match="no snapshot from the switch to that image"):
        pre_upgrade_offline(ibox.backups(), PIN_A, ids, seen.append)
