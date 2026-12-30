# SPDX-License-Identifier: Apache-2.0
# ruff: noqa: F811 - the tests take the imported fixtures by name
"""The sign-in alert for a realm refused because of the identity service's records of it."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from boxmunge.health_checks import identity_witness as witness
from boxmunge.identity import host_paths, signin_alert
from boxmunge.identity.host_setup import Mapped
from boxmunge.pushover import MESSAGE_LIMIT
from tests.identity.intent_messages import BAD, DENIED, RETIRE, running, unreadable
from tests.identity.test_signin_alert import Idp, box, one, record, sent, tick, two  # noqa: F401 - fixtures too


class Rows(Idp):
    """`health` with the same warnings on every realm, whatever its state."""

    def __init__(self, *warnings, **states):
        super().__init__(**states)
        self.on_rows = list(warnings)

    def call(self, op, args):
        got = super().call(op, args)
        return {**got, "realms": [{**row, "warnings": self.on_rows} for row in got["realms"]]}


@pytest.fixture
def seen(monkeypatch):
    """What the host shows, for the alert; a healthy directory unless a test sets it."""
    now = {"look": witness.Look()}
    monkeypatch.setattr(witness, "look", lambda paths, live: now["look"])
    return now


@pytest.mark.parametrize("state", ["ready", "starting", "awaiting_finalise"])
def test_an_unreadable_record_alerts_at_the_second_look_with_its_cause(one, sent, seen, state):
    idp = Rows(unreadable(DENIED), shop=state)
    tick(one, 0, idp)
    assert sent.mail == []
    tick(one, 5, idp)
    (mail,) = sent.mail
    assert mail["title"] == "Sign-in is down for realm shop" and mail["priority"] == 1
    assert DENIED in mail["body"] and f"{host_paths.witness_dir(one)}/rlm_" in mail["body"]
    idp.on_rows, idp.states["shop"] = [], "ready"
    tick(one, 10, idp)
    assert sent.mail[-1]["title"] == "Sign-in works again"


def test_an_unreadable_record_alerts_during_start_up_work_too(two, sent, seen):
    idp = Rows(unreadable(DENIED), shop="starting", forum="starting")
    idp.warnings = [{"code": "admin_starting", "message": "x"}]
    tick(two, 0, idp)
    tick(two, 5, idp)
    (mail,) = sent.mail
    assert mail["title"] == "Sign-in is down for 2 realms" and set(record(two)) == {"service", "realm:forum", "realm:shop"}


def test_an_open_operation_alone_sends_nothing(one, sent, seen):
    for minutes in (0, 5, 10, 15):
        tick(one, minutes, Rows(running("member.disable"), shop="ready"))
    assert sent.mail == []


def test_a_half_finished_retire_alerts_with_its_own_fix(one, sent, seen):
    for minutes in (0, 5):
        tick(one, minutes, Rows(RETIRE, shop="awaiting_finalise"))
    assert "identity retire shop" in sent.mail[0]["body"] and "identity restore" not in sent.mail[0]["body"]


def test_a_record_only_front_cant_read_alerts_though_the_realm_is_ready(two, sent, seen):
    seen["look"] = witness.Look(None, {"shop": [witness.Problem("P/x.intent is closed to front.", "open it", True)]})
    for minutes in (0, 5):
        tick(two, minutes, Idp(shop="ready", forum="ready"))
    (mail,) = sent.mail
    assert mail["title"] == "Sign-in is down for realm shop"
    assert "P/x.intent is closed to front." in mail["body"] and "Open it." in mail["body"]


def test_a_directory_front_cant_search_is_one_outage_that_names_it(two, sent, seen):
    mapped, where = Mapped(1048576), host_paths.witness_dir(two)
    st = SimpleNamespace(st_uid=mapped.uid(64103), st_gid=0, st_mode=0o042750)
    seen["look"] = witness.Look(witness._directory(where, st, mapped))
    for minutes in (0, 5):
        tick(two, minutes, Idp(shop="ready", forum="ready"))
    (mail,) = sent.mail
    assert mail["title"] == "Sign-in is down" and set(record(two)) == {"service"}
    assert str(where) in mail["body"] and "1112679:1112676 and mode 2750" in mail["body"]
    assert "auth.shop.test" in mail["body"] and "auth.forum.test" in mail["body"]


def test_what_only_admin_cant_read_says_that_sign_in_may_be_down(one, sent, seen):
    seen["look"] = witness.Look(None, {"shop": [witness.Problem("Closed to admin.", "open it", False, True)]})
    for minutes in (0, 5):
        tick(one, minutes, Idp(shop="awaiting_finalise"))
    assert sent.mail[0]["title"] == "Sign-in may be down for realm shop" and "restore" not in sent.mail[0]["body"]


def test_a_directory_admin_cant_write_sends_nothing(one, sent, seen):
    seen["look"] = witness.Look(witness.Problem("Can't write.", "mend it", changes=True))
    for minutes in (0, 5, 10):
        tick(one, minutes, Idp(shop="ready"))
    assert sent.mail == []


def test_when_the_host_cant_be_looked_at_the_alert_goes_by_the_service_alone(one, sent, seen):
    seen["look"] = witness.Look(failed="no record")
    for minutes in (0, 5):
        tick(one, minutes, Idp(shop="ready"))
    assert sent.mail == []


def test_when_the_host_cant_be_looked_at_a_restore_is_not_the_first_step(one, sent, seen):
    """The realm may only seem to await finalise, because its records can't be read."""
    seen["look"] = witness.Look(failed="no record")
    for minutes in (0, 5):
        tick(one, minutes, Idp(shop="awaiting_finalise"))
    body = sent.mail[0]["body"]
    assert "First make sure that the identity service can read its records" in body and "no record" in body


@pytest.mark.parametrize("cause", [DENIED, BAD])
@pytest.mark.parametrize("failed", [None, "no record"])
def test_the_steps_for_a_record_are_left_to_health(one, sent, seen, cause, failed):
    """They don't fit a push message, and a cut one could stop the service without starting it."""
    seen["look"] = witness.Look(failed=failed)
    for minutes in (0, 5):
        tick(one, minutes, Rows(unreadable(cause), shop="ready"))
    body = sent.mail[0]["body"]
    assert "Leave the record where it is" in body and "sudo boxmunge-server health" in body
    assert "sudo mv" not in body and "systemctl" not in body and len(body) < MESSAGE_LIMIT


def test_a_look_that_fails_says_why_and_is_no_evidence(one):
    got = signin_alert._witness(one, {})
    assert "user-namespace offset" in got.failed and got.directory is None and got.realms == {}
