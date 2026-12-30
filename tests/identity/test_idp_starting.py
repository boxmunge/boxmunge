# SPDX-License-Identifier: Apache-2.0
"""An identity service that answers before its start-up work is done: what acts on it waits."""
from __future__ import annotations

import pytest

from boxmunge.identity import idp_starting
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal, NoAnswer
from boxmunge.identity.idp_runtime import IdpRuntimeError, wait_for_realm
from boxmunge.identity.idp_starting import StartedClient, StartUpStopped, StillStarting, wait_until_started
from tests.identity.backup_box import IdentityBox
from tests.identity.test_identity_restore import Run, _snapshot
from tests.identity.test_reconcile import manifest


@pytest.fixture
def box(tmp_path, monkeypatch):
    box = IdentityBox(tmp_path, monkeypatch)
    box.deploy("shop", manifest("shop"))
    box.fake.calls.clear()
    return box


def _ops(box) -> list[str]:
    return [op for op, _ in box.fake.calls]


def test_a_service_that_is_not_starting_costs_one_health_and_no_wait(box, monkeypatch):
    slept = box.fake.start_up_work(monkeypatch, 0)
    wait_until_started(AdminClient(box.fake))
    assert (_ops(box), slept) == (["health"], [])


def test_the_start_up_work_is_waited_for(box, monkeypatch):
    slept = box.fake.start_up_work(monkeypatch, 5)
    wait_until_started(AdminClient(box.fake))
    assert len(slept) == 5


def test_at_the_deadline_it_says_still_starting_and_how_to_look(box, monkeypatch):
    box.fake.start_up_work(monkeypatch, 1000)
    with pytest.raises(StillStarting, match="still finishing its start-up work after 180 s.*boxmunge health.*docker logs"):
        wait_until_started(AdminClient(box.fake))


def test_a_service_that_goes_silent_during_its_start_up_is_not_still_starting(box, monkeypatch):
    box.fake.start_up_work(monkeypatch, 1000)
    client, real = AdminClient(box.fake), box.fake.exchange

    def dies(line, timeout):
        if len(box.fake.calls) >= 3:
            raise NoAnswer("connect", "internal", None, "Can't reach it.", "Look.")
        return real(line, timeout)
    monkeypatch.setattr(box.fake, "exchange", dies)
    with pytest.raises(StartUpStopped, match="stopped answering during its start-up work"):
        wait_until_started(client)


def test_a_client_sends_a_refused_op_again_once_and_passes_other_refusals_on(box, monkeypatch):
    slept = box.fake.start_up_work(monkeypatch, 3)
    client = StartedClient(AdminClient(box.fake))
    assert client.call("member.list", {"realm": "shop"})["members"] == []
    assert _ops(box).count("member.list") == 2 and len(slept) == 3
    with pytest.raises(IdentityRefusal) as refused:
        client.call("member.list", {"realm": "absent"})
    assert refused.value.code == "realm_not_found"


def test_a_clients_wait_ends_with_its_budget(box, monkeypatch):
    slept = box.fake.start_up_work(monkeypatch, 1000)
    with pytest.raises(StillStarting):
        StartedClient(AdminClient(box.fake), until=20).call("realm.status", {"realm": "shop"})
    assert len(slept) == 20


def test_a_restore_waits_for_the_start_up_work_after_placing_the_snapshot(box, monkeypatch):
    snap, run = _snapshot(box), Run(box)
    start = run.runtime.start
    run.runtime.start = lambda: (start(), box.fake.start_up_work(monkeypatch, 10))
    assert run("shop", snap, "--yes") == 0
    assert box.fake.realms["shop"].state == "ready"


def test_a_restore_that_outwaits_its_deadline_says_it_has_not_failed(box, monkeypatch):
    box.fake.start_up_work(monkeypatch, 1000)
    with pytest.raises(IdpRuntimeError, match="still finishing its start-up work after 180 s.*has not failed.*"
                                              "boxmunge health.*run the same restore again"):
        wait_for_realm(AdminClient(box.fake), "shop", lambda: False)


def test_a_restore_still_waits_for_the_socket_after_a_start(box, monkeypatch):
    slept, real = box.fake.start_up_work(monkeypatch, 0), box.fake.exchange

    def later(line, timeout):
        if len(slept) < 4:
            raise NoAnswer("connect", "internal", None, "Can't reach it.", "Look.")
        return real(line, timeout)
    monkeypatch.setattr(box.fake, "exchange", later)
    assert wait_for_realm(AdminClient(box.fake), "shop", lambda: False)["state"] == "ready"


def test_a_restore_waits_before_its_flush_and_changes_nothing_when_it_takes_too_long(box, monkeypatch):
    from boxmunge.commands.identity_restore import Refused
    snap, run = _snapshot(box), Run(box)
    box.fake.start_up_work(monkeypatch, 10)
    assert run("shop", snap, "--yes") == 0
    snap, run = _snapshot(box), Run(box)
    box.fake.start_up_work(monkeypatch, 1000)
    with pytest.raises(Refused, match="still finishing its start-up work.*Nothing was restored"):
        run("shop", snap, "--yes")
    assert run.runtime.calls == []


# ---- the helper's verbs ----------------------------------------------------------------------------

def test_a_deploy_waits_for_the_start_up_work(box, monkeypatch, capsys):
    slept = box.fake.start_up_work(monkeypatch, 10)
    box.deploy("forum", manifest("forum"))
    assert box.fake.realms["forum"].state == "ready" and len(slept) == 10


def test_a_deploys_wait_fits_the_helpers_budget_and_says_to_deploy_again(box, monkeypatch, capsys):
    from boxmunge.commands import identity_ensure
    slept = box.fake.start_up_work(monkeypatch, 1000)
    before = box.fake.realms["shop"].revision
    assert box.run("ensure", "shop") == identity_ensure.EXIT_TRANSPORT
    assert len(slept) == identity_ensure.SETUP_SECONDS < identity_ensure.RUNTIME_LIMIT_SECONDS
    err = capsys.readouterr().err
    assert "still finishing its start-up work" in err and "retry" in err
    assert box.fake.realms["shop"].revision == before


@pytest.mark.parametrize("argv", [("keys-rotate", "shop"), ("members", "shop"), ("prune", "shop"), ("reconcile", "shop")])
def test_the_owners_verbs_wait_too(box, monkeypatch, capsys, argv):
    slept = box.fake.start_up_work(monkeypatch, 5)
    assert box.run(*argv) == 0
    assert len(slept) == 5


def test_status_and_realms_show_the_state_without_waiting(box, monkeypatch, capsys):
    slept = box.fake.start_up_work(monkeypatch, 5)
    assert box.run("status", "shop") == 0 and box.run("realms") == 0
    out = capsys.readouterr().out
    assert out.count('"state":"starting"') == 2 and slept == []


def test_the_owner_is_told_what_starting_means():
    from boxmunge.commands.identity_render import state_note
    note = state_note("shop", "starting")
    assert "goes on if its data is already up to date" in note
    assert "finishing its start-up" in note and "Nothing to do" in note and "restore" not in note


def test_the_module_waits_with_the_real_clock():
    import time
    assert (idp_starting.sleep, idp_starting.clock) == (time.sleep, time.monotonic)
