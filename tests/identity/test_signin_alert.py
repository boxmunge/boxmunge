# SPDX-License-Identifier: Apache-2.0
"""Root's tick tells the owner when sign-in is down (identity.signin_alert): the identity
service's containers or its admin socket, or one realm. Two looks in a row to alert (four for
`starting`), a repeat once a day, one notice when it works again, one alert for everything that
is down. No Docker, systemd or identity service: each is passed in."""
from __future__ import annotations

import json
import subprocess
from datetime import datetime, timedelta, timezone

import pytest

from boxmunge.identity import host_paths, maintenance, realms, signin_alert
from boxmunge.identity.admin_client import IdentityRefusal
from boxmunge.state import StateError

SIGNER, ADMIN, FRONT = host_paths.CONTAINERS
T0 = datetime(2026, 12, 27, 3, 0, tzinfo=timezone.utc)
UP = dict.fromkeys(host_paths.CONTAINERS, "running")


class Ctl:
    def __init__(self, enabled=True):
        self.enabled = enabled

    def __call__(self, *args):
        assert args[0] == "is-enabled"
        return subprocess.CompletedProcess(args, 0 if self.enabled else 1, "", "")


class Idp:
    """The identity service's `health`: each realm's state, and whether it answers."""

    def __init__(self, **states):
        self.states, self.answers, self.warnings = states, True, []

    def call(self, op, args):
        assert op == "health"
        if not self.answers:
            raise IdentityRefusal("connect", "internal", None, "Can't reach the identity service.", "Check it.")
        return {"warnings": self.warnings, "realms": [{"realm": n, "state": s} for n, s in self.states.items()]}


class Sent:
    def __init__(self):
        self.mail, self.delivers = [], True

    def __call__(self, paths, title, body, *, component, project=None, priority=0):
        self.mail.append({"title": title, "body": body, "component": component, "priority": priority})
        return self.delivers


@pytest.fixture
def sent(monkeypatch):
    mail = Sent()
    monkeypatch.setattr(signin_alert, "notify", mail)
    return mail


@pytest.fixture
def box(paths, sent):
    paths.upgrade_root.mkdir(parents=True, exist_ok=True)
    paths.upgrade_root.chmod(0o700)
    host_paths.identity_root(paths).mkdir(parents=True, exist_ok=True)
    return paths


def save_realms(paths, **spec):
    """name -> (auth host, projects); a name starting with `-` is a retired realm."""
    data = realms.empty()
    for i, (name, (host, projects)) in enumerate(spec.items()):
        entry = realms.new_entry(f"rlm_01jf0000000000000000{i:06d}", host, 1)
        for j, project in enumerate(projects):
            entry["members"][project] = realms.new_member(f"cl_01jf0000000000000000{i}{j:05d}", None)
        data["realms"][name.lstrip("-")] = entry
        entry["state"] = "retired" if name.startswith("-") else "ready"
    realms.save(paths, data)


def tick(box, minutes, idp, *, statuses=UP, enabled=True):
    signin_alert.tick(box, now=T0 + timedelta(minutes=minutes), systemctl=Ctl(enabled),
                      statuses=lambda: statuses, client=idp)


def record(box) -> dict:
    return json.loads((box.upgrade_root / signin_alert.RECORD).read_text())["outages"]


@pytest.fixture
def one(box):
    save_realms(box, shop=("auth.shop.test", ["shop-app", "shop-docs"]))
    return box


@pytest.fixture
def two(box):
    save_realms(box, shop=("auth.shop.test", ["shop-app", "shop-docs"]), forum=("auth.forum.test", ["forum-app"]))
    return box


def test_a_healthy_box_stays_silent_and_writes_nothing(one, sent):
    for minutes in (0, 5, 10):
        tick(one, minutes, Idp(shop="ready"))
    assert sent.mail == [] and not (one.upgrade_root / signin_alert.RECORD).exists()


def test_a_box_with_no_live_realm_does_nothing(box, sent):
    save_realms(box, **{"-old": ("auth.old.test", [])})
    tick(box, 0, None, statuses=dict.fromkeys(host_paths.CONTAINERS, "exited"))
    tick(box, 5, None, statuses=dict.fromkeys(host_paths.CONTAINERS, "exited"))
    assert sent.mail == [] and not (box.upgrade_root / signin_alert.RECORD).exists()


def test_one_bad_look_is_silent_two_alert_once_and_a_third_is_silent(one, sent):
    idp = Idp(shop="store_too_new")
    tick(one, 0, idp)
    assert sent.mail == []
    tick(one, 5, idp)
    tick(one, 10, idp)
    (mail,) = sent.mail
    assert (mail["component"], mail["priority"]) == ("identity-signin", 1)
    assert mail["title"] == "Sign-in is down for realm shop"
    assert record(one)["realm:shop"]["alerted_at"] is not None


def test_the_alert_repeats_after_a_day_and_not_before(one, sent):
    idp = Idp(shop="store_too_new")
    tick(one, 0, idp)
    tick(one, 5, idp)
    tick(one, 5 + 24 * 60 - 5, idp)
    assert len(sent.mail) == 1
    tick(one, 5 + 24 * 60, idp)
    assert len(sent.mail) == 2 and sent.mail[1]["title"].startswith("Sign-in is still down")


def test_the_realm_alert_names_who_is_affected_since_when_and_the_way_out(one, sent):
    idp = Idp(shop="store_too_new")
    tick(one, 0, idp)
    tick(one, 5, idp)
    body = sent.mail[0]["body"]
    assert "Realm shop" in body and "auth.shop.test" in body and "shop-app, shop-docs" in body
    assert "since 2026-12-27 03:00 UTC" in body
    assert "sudo boxmunge-server identity restore shop --pre-upgrade" in body
    assert body.endswith("`boxmunge health` shows more.")
    for word in ("security", "vulnerab", "audit", "exploit", "hardening"):
        assert word not in body.lower()


def test_the_recovery_notice_comes_once_and_only_after_a_delivered_alert(one, sent):
    idp = Idp(shop="store_too_new")
    tick(one, 0, idp)
    tick(one, 5, idp)
    idp.states["shop"] = "ready"
    tick(one, 10, idp)
    tick(one, 15, idp)
    assert [m["title"] for m in sent.mail] == ["Sign-in is down for realm shop", "Sign-in works again"]
    assert sent.mail[1]["priority"] == 0 and "auth.shop.test" in sent.mail[1]["body"]
    assert record_gone(one)


def record_gone(box) -> bool:
    path = box.upgrade_root / signin_alert.RECORD
    return not path.exists() or record(box) == {}


def test_an_outage_that_ended_before_it_alerted_gives_no_notice(one, sent):
    idp = Idp(shop="store_too_new")
    tick(one, 0, idp)
    idp.states["shop"] = "ready"
    tick(one, 5, idp)
    idp.states["shop"] = "store_too_new"
    tick(one, 10, idp)
    assert sent.mail == []        # the count started again


def test_an_undelivered_alert_is_tried_again_and_so_is_the_notice(one, sent):
    idp = Idp(shop="store_too_new")
    sent.delivers = False
    tick(one, 0, idp)
    tick(one, 5, idp)
    tick(one, 10, idp)
    assert len(sent.mail) == 2 and record(one)["realm:shop"]["alerted_at"] is None
    sent.delivers = True
    tick(one, 15, idp)
    assert len(sent.mail) == 3 and record(one)["realm:shop"]["alerted_at"] is not None
    idp.states["shop"] = "ready"
    sent.delivers = False
    tick(one, 20, idp)
    tick(one, 25, idp)
    assert [m["title"] for m in sent.mail[3:]] == ["Sign-in works again"] * 2
    sent.delivers = True
    tick(one, 30, idp)
    tick(one, 35, idp)
    assert len(sent.mail) == 6 and record_gone(one)


def test_starting_needs_four_looks_in_a_row(one, sent):
    idp = Idp(shop="starting")
    for minutes in (0, 5, 10):
        tick(one, minutes, idp)
    assert sent.mail == []
    tick(one, 15, idp)
    assert len(sent.mail) == 1 and "starting" in sent.mail[0]["body"]


def test_the_service_at_its_start_up_work_is_a_starting_outage_and_realms_are_not_judged(one, sent):
    idp = Idp(shop="starting")
    idp.warnings = [{"code": "admin_starting", "message": "x"}]
    for minutes in (0, 5, 10):
        tick(one, minutes, idp)
    assert sent.mail == []
    tick(one, 15, idp)
    assert sent.mail[0]["title"] == "Sign-in is down" and "Realm shop" not in sent.mail[0]["body"]
    assert set(record(one)) == {"service"}


def test_a_restore_or_switch_at_work_freezes_the_counts(one, sent):
    idp = Idp(shop="store_too_new")
    tick(one, 0, idp)
    with maintenance.held(one):
        for minutes in (5, 10, 15):
            tick(one, minutes, idp, statuses=dict.fromkeys(host_paths.CONTAINERS, "exited"))
    assert record(one)["realm:shop"]["looks"] == 1 and sent.mail == []
    tick(one, 20, idp)
    assert len(sent.mail) == 1


def test_a_unit_the_owner_turned_off_is_silent_and_clears_the_counts(one, sent):
    down = dict.fromkeys(host_paths.CONTAINERS, "exited")
    tick(one, 0, None, statuses=down)
    tick(one, 5, None, statuses=down, enabled=False)
    assert record_gone(one)
    tick(one, 10, None, statuses=down)
    assert sent.mail == []


def test_a_stopped_container_is_a_service_outage_and_realms_are_not_judged(one, sent):
    down = {**UP, FRONT: "exited"}
    idp = Idp(shop="store_too_new")
    tick(one, 0, idp, statuses=down)
    tick(one, 5, idp, statuses=down)
    (mail,) = sent.mail
    assert mail["title"] == "Sign-in is down" and FRONT in mail["body"]
    assert "root's health check restarts the identity service on its own" in mail["body"]
    assert "auth.shop.test" in mail["body"] and set(record(one)) == {"service"}


def test_a_restore_cut_off_by_a_power_cut_says_why_and_what_to_run(one, sent):
    maintenance.mark_left_stopped(one, "restore", "A restore of realm shop was cut off.",
                                  "Run the restore again.", realm="shop", store_schema=1)
    down = dict.fromkeys(host_paths.CONTAINERS, "exited")
    tick(one, 0, None, statuses=down)
    tick(one, 5, None, statuses=down)
    assert "A restore of realm shop was cut off. Run the restore again." in sent.mail[0]["body"]


def test_an_admin_socket_that_does_not_answer_is_a_service_outage(one, sent):
    idp = Idp(shop="ready")
    idp.answers = False
    tick(one, 0, idp)
    tick(one, 5, idp)
    (mail,) = sent.mail
    assert "does not answer" in mail["body"] and "Can't reach the identity service" in mail["body"]
    assert "systemctl restart" in mail["body"]


def test_a_realm_the_service_does_not_have_is_an_outage(one, sent):
    idp = Idp()
    tick(one, 0, idp)
    tick(one, 5, idp)
    assert "does not have realm shop" in sent.mail[0]["body"]
    assert "identity reconcile shop" in sent.mail[0]["body"]


def test_one_realm_down_of_two_names_only_that_one_and_its_projects(two, sent):
    idp = Idp(shop="ready", forum="store_too_new")
    tick(two, 0, idp)
    tick(two, 5, idp)
    (mail,) = sent.mail
    assert "forum-app" in mail["body"] and "auth.forum.test" in mail["body"]
    assert "shop" not in mail["body"] and set(record(two)) == {"realm:forum"}


def test_several_outages_in_one_tick_make_one_alert_naming_them_all(two, sent):
    idp = Idp(shop="store_too_new", forum="journal_too_new")
    tick(two, 0, idp)
    tick(two, 5, idp)
    (mail,) = sent.mail
    assert mail["title"] == "Sign-in is down for 2 realms"
    assert "auth.shop.test" in mail["body"] and "auth.forum.test" in mail["body"]


def test_an_outage_that_joins_later_gets_its_own_alert_once_due(two, sent):
    idp = Idp(shop="store_too_new", forum="ready")
    tick(two, 0, idp)
    tick(two, 5, idp)
    idp.states["forum"] = "store_too_new"
    tick(two, 10, idp)
    assert len(sent.mail) == 1
    tick(two, 15, idp)
    assert len(sent.mail) == 2
    assert "forum-app" in sent.mail[1]["body"] and "shop-app" not in sent.mail[1]["body"]
    assert sent.mail[1]["title"] == "Sign-in is down for realm forum"


def test_a_damaged_record_is_reported_with_its_file_and_never_read_as_empty(one, sent):
    (one.upgrade_root / signin_alert.RECORD).write_text("{not json")
    with pytest.raises(StateError, match=r"identity-signin\.json.*sudo rm"):
        tick(one, 0, Idp(shop="ready"))
    for bad in ({"outages": {"service": {"looks": "2", "since": "2026-12-27T03:00:00Z", "alerted_at": None}}},
                {"outages": {"service": {"looks": 1, "since": "yesterday", "alerted_at": None}}},
                {"outages": {"service": {"looks": 1}}}, {"outages": []}):
        (one.upgrade_root / signin_alert.RECORD).write_text(json.dumps(bad))
        with pytest.raises(StateError, match=r"identity-signin\.json.*sudo rm"):
            tick(one, 0, Idp(shop="ready"))
    assert sent.mail == []


def test_a_retired_realms_key_is_dropped_without_a_notice(two, sent):
    idp = Idp(shop="store_too_new", forum="store_too_new")
    tick(two, 0, idp)
    tick(two, 5, idp)
    save_realms(two, shop=("auth.shop.test", ["shop-app", "shop-docs"]), **{"-forum": ("auth.forum.test", [])})
    idp.states.pop("forum")
    tick(two, 10, idp)
    assert set(record(two)) == {"realm:shop"} and len(sent.mail) == 1


def test_an_unchanged_look_writes_no_record(one, sent, monkeypatch):
    idp = Idp(shop="store_too_new")
    tick(one, 0, idp)
    tick(one, 5, idp)
    tick(one, 10, idp)     # the count stops at four looks and the alert stands: nothing to write now
    tick(one, 15, idp)
    tick(one, 20, idp)
    writes = []
    monkeypatch.setattr(signin_alert, "write_json", lambda *a: writes.append(a))
    tick(one, 25, idp)
    assert writes == [] and len(sent.mail) == 1
