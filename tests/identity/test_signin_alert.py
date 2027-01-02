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

from boxmunge.identity import host_paths, maintenance, realms, signin_alert, signin_record
from boxmunge.identity.admin_client import IdentityRefusal
from boxmunge.state import StateError

SIGNER, ADMIN, FRONT = host_paths.CONTAINERS
T0 = datetime(2026, 12, 27, 3, 0, tzinfo=timezone.utc)
UP = dict.fromkeys(host_paths.CONTAINERS, "running")


class Ctl:
    def __init__(self, enabled=True, state="active"):
        self.enabled, self.state = enabled, state

    def __call__(self, *args):
        if args[0] == "show":
            return subprocess.CompletedProcess(args, 0, self.state + "\n", "")
        assert args[0] == "is-enabled"
        return subprocess.CompletedProcess(args, 0 if self.enabled else 1, "", "")


class Idp:
    """The identity service's `health`: each realm's state, and whether it answers."""

    def __init__(self, **states):
        self.states, self.answers, self.warnings = states, True, []
        self.realm_warnings = [{"code": "store_unsettled", "message": "read failed"}]

    def call(self, op, args):
        assert op == "health"
        if not self.answers:
            raise IdentityRefusal("connect", "internal", None, "Can't reach the identity service.", "Check it.")
        return {"warnings": self.warnings, "realms": [
            {"realm": n, "state": s, "warnings": self.realm_warnings if s == "starting" else []}
            for n, s in self.states.items()]}


class Sent:
    def __init__(self):
        self.mail, self.delivers, self.raises_on = [], True, None

    def __call__(self, paths, title, body, *, component, project=None, priority=0):
        self.mail.append({"title": title, "body": body, "component": component, "priority": priority})
        if len(self.mail) == self.raises_on:
            raise RuntimeError("the channel broke")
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


def tick(box, minutes, idp, *, statuses=UP, enabled=True, unit="active", seconds=0, unfinished=lambda paths: set()):
    signin_alert.tick(box, now=T0 + timedelta(minutes=minutes, seconds=seconds), systemctl=Ctl(enabled, unit),
                      statuses=statuses if callable(statuses) else (lambda: statuses), client=idp,
                      unfinished=unfinished)


def record(box) -> dict:
    return json.loads((box.upgrade_root / signin_record.RECORD).read_text())["outages"]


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
    assert sent.mail == [] and not (one.upgrade_root / signin_record.RECORD).exists()


def test_a_box_with_no_live_realm_does_nothing(box, sent):
    save_realms(box, **{"-old": ("auth.old.test", [])})
    tick(box, 0, None, statuses=dict.fromkeys(host_paths.CONTAINERS, "exited"))
    tick(box, 5, None, statuses=dict.fromkeys(host_paths.CONTAINERS, "exited"))
    assert sent.mail == [] and not (box.upgrade_root / signin_record.RECORD).exists()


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
    path = box.upgrade_root / signin_record.RECORD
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
    (mail,) = sent.mail
    assert "could not be checked" in mail["body"] and "boxmunge-server identity restore shop" in mail["body"]
    assert "by itself" not in mail["body"]      # it may not: its store can't be read


def test_the_service_at_its_start_up_work_is_a_starting_outage_and_realms_are_not_judged(one, sent):
    idp = Idp(shop="starting")
    idp.warnings = [{"code": "admin_starting", "message": "x"}]
    for minutes in (0, 5, 10):
        tick(one, minutes, idp)
    assert sent.mail == []
    tick(one, 15, idp)
    assert "Sign-in goes on for realms whose data is already up to date" in sent.mail[0]["body"]
    assert sent.mail[0]["title"] == "Sign-in may be down" and "Realm shop" not in sent.mail[0]["body"]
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
    assert "gives no usable answer" in mail["body"] and "Can't reach the identity service" in mail["body"]
    assert "systemctl restart" in mail["body"]


def test_a_realm_the_service_does_not_have_is_an_outage(one, sent):
    idp = Idp()
    tick(one, 0, idp)
    tick(one, 5, idp)
    assert "Realm shop is in boxmunge's records but the identity service does not have it." in sent.mail[0]["body"]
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
    (one.upgrade_root / signin_record.RECORD).write_text("{not json")
    with pytest.raises(StateError, match=r"identity-signin\.json.*sudo rm"):
        tick(one, 0, Idp(shop="ready"))
    for bad in ({"outages": {"service": {"looks": "2", "since": "2026-12-27T03:00:00Z", "alerted_at": None}}},
                {"outages": {"service": {"looks": 1, "since": "yesterday", "alerted_at": None}}},
                {"outages": {"service": {"looks": 1}}}, {"outages": []}):
        (one.upgrade_root / signin_record.RECORD).write_text(json.dumps(bad))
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
    monkeypatch.setattr(signin_record, "write_json", lambda *a: writes.append(a))
    tick(one, 25, idp)
    assert writes == [] and len(sent.mail) == 1


SHOP = "auth.shop.test (projects: shop-app, shop-docs)"
FORUM = "auth.forum.test (projects: forum-app)"
MORE = "\n`boxmunge health` shows more."
FRONT_DOWN = {**UP, FRONT: "exited"}
SERVICE_BODY = (f"The identity service is not running: {FRONT} is stopped. Sign-in is down at {{where}} since "
                f"2026-12-27 {{at}} UTC. Nothing to run yet: root's health check restarts the identity service on "
                f"its own (it tries up to 3 times). Check boxmunge health again in a few minutes." + MORE)


def titles(sent):
    return [m["title"] for m in sent.mail]


def test_a_realm_alerted_then_the_service_down_is_not_called_recovered(one, sent):
    idp = Idp(shop="store_too_new")
    for minutes in (0, 5):
        tick(one, minutes, idp)
    for minutes in (10, 15, 20, 25):
        tick(one, minutes, idp, statuses=FRONT_DOWN)
    assert [m["title"] for m in sent.mail] == ["Sign-in is down for realm shop", "Sign-in is down"]
    tick(one, 30, idp)               # the service is back, the realm is still down and was told
    assert set(record(one)) == {"realm:shop"} and len(sent.mail) == 2
    idp.states["shop"] = "ready"
    tick(one, 35, idp)
    assert [(m["title"], m["body"]) for m in sent.mail] == [
        ("Sign-in is down for realm shop",
         "Realm shop's data is newer than the identity service, so it is not being served. "
         f"Sign-in is down at {SHOP} since 2026-12-27 03:00 UTC. "
         "Run sudo boxmunge-server identity restore shop --pre-upgrade (needs root)." + MORE),
        ("Sign-in is down", SERVICE_BODY.format(where=SHOP, at="03:10")),
        ("Sign-in works again",
         f"Sign-in works again at {SHOP}; it had been down since 2026-12-27 03:00 UTC.")]
    assert record_gone(one)


def test_the_services_notice_waits_for_a_realm_still_down_and_names_only_the_others(two, sent):
    for minutes in (0, 5):
        tick(two, minutes, Idp(shop="ready", forum="ready"), statuses=FRONT_DOWN)
    idp = Idp(shop="ready", forum="store_too_new")
    tick(two, 10, idp)
    assert titles(sent) == ["Sign-in is down"] and "service" in record(two)
    tick(two, 15, idp)
    assert [(m["title"], m["body"]) for m in sent.mail[1:]] == [
        ("Sign-in is down for realm forum",
         "Realm forum's data is newer than the identity service, so it is not being served. "
         f"Sign-in is down at {FORUM} since 2026-12-27 03:10 UTC. "
         "Run sudo boxmunge-server identity restore forum --pre-upgrade (needs root)." + MORE),
        ("Sign-in works again", f"Sign-in works again at {SHOP}; it had been down since 2026-12-27 03:00 UTC.")]
    assert set(record(two)) == {"realm:forum"}


def test_the_service_back_with_its_only_realm_down_gives_no_notice_of_its_own(one, sent):
    for minutes in (0, 5):
        tick(one, minutes, Idp(shop="ready"), statuses=FRONT_DOWN)
    idp = Idp(shop="store_too_new")
    tick(one, 10, idp)
    tick(one, 15, idp)
    assert titles(sent) == ["Sign-in is down", "Sign-in is down for realm shop"]
    assert set(record(one)) == {"realm:shop"}
    idp.states["shop"] = "ready"
    tick(one, 20, idp)
    assert titles(sent)[2:] == ["Sign-in works again"]


def test_the_service_back_with_a_realm_starting_that_becomes_ready_is_told_once(one, sent):
    for minutes in (0, 5):
        tick(one, minutes, Idp(shop="ready"), statuses=FRONT_DOWN)
    idp = Idp(shop="starting")
    tick(one, 10, idp)
    tick(one, 15, idp)
    assert titles(sent) == ["Sign-in is down"]       # held: the realm is not told yet, and is not served
    idp.states["shop"] = "ready"
    tick(one, 20, idp)
    tick(one, 25, idp)
    assert [(m["title"]) for m in sent.mail] == ["Sign-in is down", "Sign-in works again"]
    assert sent.mail[1]["body"] == f"Sign-in works again at {SHOP}; it had been down since 2026-12-27 03:00 UTC."


def test_a_notice_that_fails_cannot_make_the_alert_repeat(two, sent):
    for minutes in (0, 5):
        tick(two, minutes, Idp(shop="ready", forum="ready"), statuses=FRONT_DOWN)
    idp = Idp(shop="ready", forum="store_too_new")
    tick(two, 10, idp)

    sent.raises_on = 3           # the notice after the delivered alert
    with pytest.raises(RuntimeError):
        tick(two, 15, idp)
    assert record(two)["realm:forum"]["alerted_at"] is not None
    sent.delivers = True
    tick(two, 20, idp)
    assert titles(sent).count("Sign-in is down for realm forum") == 1


STATES = [
    ("awaiting_finalise", "Realm shop is awaiting finalise, but no restore of it was started on this box: the "
                          "identity service does not accept its data as it is, so it is not serving sign-ins."),
    ("store_too_new", "Realm shop's data is newer than the identity service, so it is not being served."),
    ("store_not_migrated", "Sign-in for realm shop is paused: its data upgrade failed at start-up. The identity "
                           "service tries again at every start."),
    ("journal_too_new", "Realm shop's journal is newer than the identity service, so it is not being served."),
    ("start_up_failed", "Realm shop is set aside: the identity service stopped twice while it was starting this "
                        "realm. Its data is kept, visitors see a maintenance page, and the other realms go on."),
    ("starting", "Realm shop's data could not be checked at several checks in a row. Until it can, deploys and admin "
                 "changes in this realm are refused and it gets no new snapshot. Sign-ins go on for now, but may stop "
                 "with a maintenance page. It says: read failed"),
]


@pytest.mark.parametrize("state, sentence", STATES)
def test_the_alert_says_each_not_serving_state_in_plain_words(one, sent, state, sentence):
    idp = Idp(shop=state)
    for minutes in range(0, 20, 5):
        tick(one, minutes, idp)
    (mail,) = sent.mail
    down = "may be" if state == "starting" else "is"
    assert mail["body"].startswith(f"{sentence} Sign-in {down} down at auth.shop.test")
    assert mail["title"] == f"Sign-in {down} down for realm shop"
    assert state not in mail["body"] or state == "starting"
    assert "Fix:" not in mail["body"] and mail["body"].count(f"Sign-in {down} down at") == 1


# ---- the review round ---------------------------------------------------------------------------

def test_docker_that_does_not_answer_is_a_service_outage_within_the_short_time_limit(one, sent, monkeypatch):
    import subprocess as sp
    from boxmunge.identity.service import ServiceError
    seen = []

    def hung(argv, **kw):
        seen.append(kw["timeout"])
        raise sp.TimeoutExpired(argv, kw["timeout"])

    monkeypatch.setattr("boxmunge.identity.service.subprocess.run", hung)
    monkeypatch.setattr("boxmunge.docker_run.docker_env", lambda: {})
    with pytest.raises(ServiceError, match="did not finish in 10 s"):
        signin_alert._statuses()
    assert seen == [10]          # the first container ends the look
    answer = lambda: signin_alert._statuses()
    tick(one, 0, Idp(shop="ready"), statuses=answer)
    tick(one, 5, Idp(shop="ready"), statuses=answer)
    (mail,) = sent.mail
    assert "Docker does not answer for the identity service" in mail["body"]
    assert "Check that Docker and systemd answer; the next check tries again." in mail["body"]
    assert set(record(one)) == {"service"}


def test_a_restore_finishing_takes_three_looks_without_a_word_and_the_fourth_alerts(one, sent):
    idp = Idp(shop="awaiting_finalise")
    for minutes in (0, 5, 10):
        tick(one, minutes, idp, unfinished=lambda paths: {"shop"})
    assert sent.mail == []
    tick(one, 15, idp, unfinished=lambda paths: {"shop"})
    (mail,) = sent.mail
    assert "If the restore is still running, let it finish; otherwise run the restore again:" in mail["body"]
    assert "a restore of it isn't finished" in mail["body"]


def test_a_realm_awaiting_finalise_with_no_restore_of_it_alerts_after_two_looks(one, sent):
    idp = Idp(shop="awaiting_finalise")
    tick(one, 0, idp, unfinished=lambda paths: set())
    tick(one, 5, idp, unfinished=lambda paths: set())
    assert "no restore of it was started on this box" in sent.mail[0]["body"]


def test_an_unreadable_restore_record_is_the_slow_path_with_the_neutral_sentence(box, sent):
    save_realms(box, shop=("auth.shop.test", ["shop-app"]))
    idp = Idp(shop="awaiting_finalise")
    for minutes in (0, 5, 10):
        tick(box, minutes, idp, unfinished=lambda paths: None)
    assert sent.mail == []
    tick(box, 15, idp, unfinished=lambda paths: None)
    assert "its data is not accepted as it is" in sent.mail[0]["body"]
    assert "let it finish" not in sent.mail[0]["body"]


def test_two_runs_seconds_apart_count_as_one_look(one, sent):
    idp = Idp(shop="store_too_new")
    tick(one, 0, idp)
    tick(one, 0, idp, seconds=10)
    assert record(one)["realm:shop"]["looks"] == 1 and sent.mail == []
    tick(one, 5, idp)
    assert record(one)["realm:shop"]["looks"] == 2 and len(sent.mail) == 1


def test_an_alert_time_in_the_future_is_due(one, sent):
    idp = Idp(shop="store_too_new")
    tick(one, 0, idp)
    tick(one, 5, idp)
    entry = record(one)["realm:shop"] | {"alerted_at": "2028-01-01T00:00:00Z"}
    (one.upgrade_root / signin_record.RECORD).write_text(json.dumps({"outages": {"realm:shop": entry}}))
    tick(one, 10, idp)
    tick(one, 15, idp)
    assert len(sent.mail) == 2


def test_a_look_time_in_the_future_counts(one, sent):
    idp = Idp(shop="store_too_new")
    tick(one, 0, idp)
    entry = record(one)["realm:shop"]
    entry["looked_at"] = "2027-01-01T00:00:00Z"
    (one.upgrade_root / signin_record.RECORD).write_text(json.dumps({"outages": {"realm:shop": entry}}))
    tick(one, 1, idp)
    assert record(one)["realm:shop"]["looks"] == 2 and len(sent.mail) == 1


def test_a_slow_restart_that_finishes_is_silent(one, sent):
    for minutes in (0, 5, 10):
        tick(one, minutes, Idp(shop="ready"), statuses=FRONT_DOWN, unit="activating")
    tick(one, 15, Idp(shop="ready"))
    assert sent.mail == [] and record_gone(one)


def test_a_unit_stuck_activating_alerts_after_four_looks(one, sent):
    for minutes in (0, 5, 10):
        tick(one, minutes, Idp(shop="ready"), statuses=FRONT_DOWN, unit="activating")
    assert sent.mail == []
    tick(one, 15, Idp(shop="ready"), statuses=FRONT_DOWN, unit="activating")
    (mail,) = sent.mail
    assert mail["body"].startswith("The identity service is being started or restarted.")
    assert "journalctl -u boxmunge-idp.service" in mail["body"]


def test_an_outage_that_comes_back_before_its_notice_was_delivered_alerts_again(one, sent):
    idp = Idp(shop="store_too_new")
    tick(one, 0, idp)
    tick(one, 5, idp)
    idp.states["shop"] = "ready"
    sent.delivers = False
    tick(one, 10, idp)                    # the notice is not delivered: the entry waits for it
    assert "ended_at" in record(one)["realm:shop"]
    sent.delivers = True
    idp.states["shop"] = "store_too_new"
    tick(one, 15, idp)
    assert len(sent.mail) == 2 and record(one)["realm:shop"]["looks"] == 1
    tick(one, 20, idp)                    # two looks of the new outage: its alert, not held back for a day
    assert [m["title"] for m in sent.mail[2:]] == ["Sign-in is down for realm shop"]
    assert "since 2026-12-27 03:15 UTC" in sent.mail[2]["body"]
    assert "ended_at" not in record(one)["realm:shop"]


def test_an_outage_that_ends_again_before_the_new_alert_still_gets_its_notice(one, sent):
    idp = Idp(shop="store_too_new")
    tick(one, 0, idp)
    tick(one, 5, idp)
    idp.states["shop"] = "ready"
    sent.delivers = False
    tick(one, 10, idp)
    sent.delivers = True
    idp.states["shop"] = "store_too_new"
    tick(one, 15, idp)
    idp.states["shop"] = "ready"
    tick(one, 20, idp)
    assert [m["title"] for m in sent.mail[2:]] == ["Sign-in works again"]
    assert record_gone(one)


def test_two_short_outages_after_an_undelivered_notice_are_not_two_looks_in_a_row(one, sent):
    idp = Idp(shop="store_too_new")
    tick(one, 0, idp)
    tick(one, 5, idp)
    sent.delivers = False
    for minutes, state in ((10, "ready"), (15, "store_too_new"), (20, "ready"), (25, "store_too_new")):
        idp.states["shop"] = state
        tick(one, minutes, idp)
    assert [m["title"] for m in sent.mail[1:]] == ["Sign-in works again"] * 2
    assert record(one)["realm:shop"]["looks"] == 1
    sent.delivers = True
    tick(one, 30, idp)
    assert sent.mail[-1]["title"] == "Sign-in is down for realm shop"
    assert "since 2026-12-27 03:25 UTC" in sent.mail[-1]["body"]


def test_a_marker_that_cannot_be_read_is_a_service_outage_with_its_message(one, sent):
    (host_paths.identity_root(one) / maintenance.MARKER_NAME).write_text("{")
    tick(one, 0, Idp(shop="ready"))
    tick(one, 5, Idp(shop="ready"))
    assert "left-stopped.json can't be read" in sent.mail[0]["body"]


def test_an_answer_that_breaks_the_contract_is_a_service_outage(one, sent):
    class Breach(Idp):
        def call(self, op, args):
            raise IdentityRefusal(op, "internal", "/realms", "The identity service's answer to health breaks "
                                  "contract v2: /realms is not a list.", "Check it.")

    for minutes in (0, 5):
        tick(one, minutes, Breach())
    assert "gives no usable answer (The identity service's answer to health breaks contract v2" in sent.mail[0]["body"]
    assert set(record(one)) == {"service"}


def test_a_state_the_text_does_not_know_is_said_plainly_and_does_not_crash_the_health_row():
    from boxmunge.health_checks.identity import not_serving
    assert not_serving("shop", "later_state")[0] == "Realm shop is later state and is not serving sign-ins."


@pytest.mark.parametrize("code, says", [
    ("store_unreadable", "It says: m"), ("store_not_read_in_time", "which says nothing about the data")])
def test_a_realm_that_stays_starting_says_what_the_service_says(one, sent, code, says):
    idp = Idp(shop="starting")
    idp.realm_warnings = [{"code": code, "message": "m"}]
    for minutes in range(0, 20, 5):
        tick(one, minutes, idp)
    (mail,) = sent.mail
    assert says in mail["body"] and ("identity restore" in mail["body"]) == (code == "store_unreadable")


def _start_up() -> Idp:
    idp = Idp(shop="starting")
    idp.warnings = [{"code": "admin_starting", "message": "the last try failed"}]
    return idp


def _told_of_a_start_up(box, sent) -> None:
    for minutes in range(0, 20, 5):
        tick(box, minutes, _start_up())
    assert titles(sent) == ["Sign-in may be down"]
    assert "the last try failed" in sent.mail[0]["body"] and "by itself" not in sent.mail[0]["body"]


def test_a_service_that_stops_after_a_start_up_alert_is_told_after_two_looks_and_then_daily(one, sent):
    _told_of_a_start_up(one, sent)
    tick(one, 20, _start_up(), statuses=FRONT_DOWN)
    assert len(sent.mail) == 1
    tick(one, 20, _start_up(), statuses=FRONT_DOWN, seconds=30)     # the same look, run twice
    assert len(sent.mail) == 1
    for minutes in range(25, 23 * 60, 5):
        tick(one, minutes, _start_up(), statuses=FRONT_DOWN)
    assert titles(sent)[1:] == ["Sign-in is down"]
    assert not {"partial", "worse_since"} & set(record(one)["service"])
    tick(one, 25 + 24 * 60, _start_up(), statuses=FRONT_DOWN)
    assert titles(sent)[2:] == ["Sign-in is still down"]


@pytest.mark.parametrize("down", [{"statuses": FRONT_DOWN}, {"statuses": FRONT_DOWN, "unit": "activating"}])
def test_a_restart_that_the_start_up_alert_advised_sends_nothing(one, sent, down):
    _told_of_a_start_up(one, sent)
    tick(one, 20, _start_up(), **down)
    tick(one, 25, _start_up())
    tick(one, 30, _start_up(), **down)      # a second restart: the count starts again
    assert titles(sent) == ["Sign-in may be down"]
    tick(one, 35, Idp(shop="ready"))
    assert titles(sent)[1:] == ["Sign-in works again"] and "it may have been down" in sent.mail[1]["body"]


def test_a_restart_that_hangs_after_a_start_up_alert_is_told_after_four_looks(one, sent):
    _told_of_a_start_up(one, sent)
    for minutes in (20, 25, 30):
        tick(one, minutes, _start_up(), statuses=FRONT_DOWN, unit="activating")
    assert len(sent.mail) == 1
    tick(one, 35, _start_up(), statuses=FRONT_DOWN, unit="activating")
    assert titles(sent)[1:] == ["Sign-in is down"]


def test_a_realm_that_goes_from_starting_to_not_served_is_told_after_two_looks(one, sent):
    for minutes in range(0, 20, 5):
        tick(one, minutes, Idp(shop="starting"))
    sent.delivers = False
    tick(one, 20, Idp(shop="store_not_migrated"))
    assert len(sent.mail) == 1
    tick(one, 25, Idp(shop="store_not_migrated"))
    sent.delivers = True
    tick(one, 30, Idp(shop="store_not_migrated"))
    tick(one, 35, Idp(shop="store_not_migrated"))
    assert titles(sent) == ["Sign-in may be down for realm shop", *["Sign-in is down for realm shop"] * 2]


def test_a_full_outage_that_becomes_a_start_up_is_not_told_again(one, sent):
    for minutes in (0, 5):
        tick(one, minutes, Idp(shop="ready"), statuses=FRONT_DOWN)
    for minutes in range(10, 60, 5):
        tick(one, minutes, _start_up())
    tick(one, 60, Idp(shop="ready"))
    assert titles(sent) == ["Sign-in is down", "Sign-in works again"] and "it had been down since" in sent.mail[1]["body"]


def test_the_notice_after_a_start_up_alert_does_not_say_sign_in_was_down(one, sent):
    _told_of_a_start_up(one, sent)
    tick(one, 20, Idp(shop="ready"))
    assert titles(sent)[1:] == ["Sign-in works again"]
    assert "it may have been down since 2026-12-27 03:00 UTC" in sent.mail[1]["body"]
    assert "had been" not in sent.mail[1]["body"]


def test_a_realm_down_and_one_starting_are_named_apart(two, sent):
    for minutes in (0, 5):
        tick(two, minutes, Idp(shop="ready", forum="starting"))
    for minutes in (10, 15):
        tick(two, minutes, Idp(shop="store_too_new", forum="starting"))
    assert titles(sent) == ["Sign-in is down for realm shop and may be down for realm forum"]


def test_a_record_from_before_partial_was_kept_counts_as_a_full_alert(one, sent):
    for minutes in (0, 5):
        tick(one, minutes, Idp(shop="store_too_new"))
    assert "partial" not in record(one)["realm:shop"]
    tick(one, 10, Idp(shop="store_not_migrated"))
    tick(one, 15, Idp(shop="ready"))
    assert titles(sent) == ["Sign-in is down for realm shop", "Sign-in works again"]
    assert "it had been down since" in sent.mail[1]["body"]
