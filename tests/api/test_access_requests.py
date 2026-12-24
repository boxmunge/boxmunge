# SPDX-License-Identifier: Apache-2.0
"""A request for access: asked, shown, decided once, and never carried out twice."""
from __future__ import annotations

import os
from datetime import timedelta

import pytest

from boxmunge.access import approving, asking, granting, keys_file, requests, store
from boxmunge.access.approving import Approver, Stale
from boxmunge.access.ids import AccessFileError
from boxmunge.access.requests import RequestError
from tests.access_helpers import AGENT, AGENT_GRANT, AGENT_KEY, OWNER, OWNER_KEY, make_document
from tests.access_p5_helpers import actor, agent, audit_lines, key_values, make_box, owner, written_keys
from tests.txn_helpers import crash_at

SUPERVISOR = Approver("supervisor")
PASSKEY = Approver("gate", "passkey-1")
BLOG = {"project": "blog", "preset": "observe", "expires_at": None}


@pytest.fixture
def box(paths, monkeypatch):
    make_box(paths)
    sent = []
    monkeypatch.setattr("boxmunge.notify.notify", lambda paths, title, body, **k: sent.append((title, body)))
    paths.sent, paths.keys = sent, written_keys(monkeypatch)
    return paths


def ask_blog(paths, **changes):
    return asking.ask(paths, agent(paths), "project", BLOG | changes)["id"]


def sent(paths):
    """The titles of the notices, but for the one that a request is waiting."""
    return [title for title, _ in paths.sent if title != f"boxmunge: {asking.WAITING}"]


def decide(paths, id, approver=SUPERVISOR):
    shown = approving.show(paths, id)
    return approving.approve(paths, id, approver, hash=shown.hash, revision=shown.revision)


def state(paths, id):
    return next(row for row in requests.listing(paths, store.now()) if row.id == id).state


def presets(paths, principal=AGENT):
    view = store.load_view(paths)
    return {view.project_name(g.project): g.preset for g in view.grants_for(principal, store.now())}


def test_a_request_changes_nothing_until_it_is_approved_and_is_used_once(box):
    id = ask_blog(box)
    assert presets(box) == {"shop": "maintain"} and state(box, id) == "pending"
    done, problem = decide(box, id, PASSKEY)
    assert (done.state, problem) == ("used", None)
    assert presets(box) == {"shop": "maintain", "blog": "observe"}
    grant = next(g for g in store.load_view(box).access.grants if g.id == done.adds[0])
    assert grant.receipt == done.receipt["id"]
    with pytest.raises(RequestError, match="is used"):
        decide(box, id)
    line = audit_lines(box, "access.approve")[-1]
    assert (line["outcome"], line["approver"], line["receipt"], line["via"], line["credential"]) == (
        "succeeded", OWNER, done.receipt["id"], "gate", AGENT_KEY)
    assert line["params"]["receipt"]["approver"]["passkey"] == "passkey-1"
    assert line["params"]["receipt"]["request_hash"] == done.hash
    assert len(sent(box)) == 1 and box.keys == [box]


def test_a_label_is_quoted_in_every_notice(box):
    label = 'ci" on shop. Run: x “now”'
    decide(box, asking.ask(box, agent(box), "key", key_values(label=label))["id"])
    granting.issue(box, owner(box), key_values(8, label=label), reinstate=False)
    bodies = [body for title, body in box.sent if title.endswith(("request approved", "key added"))]
    assert len(bodies) == 2 and all(body.startswith('"ci\' on shop. Run: x \'now\'": observe on shop (') for body in bodies)


def test_a_new_key_comes_from_a_request(box):
    id = asking.ask(box, agent(box), "key", key_values())["id"]
    done, _ = decide(box, id)
    new = next(cr for cr in done.adds if cr.startswith("cr_"))
    row = store.load_view(box).access.credentials[new]
    assert row.label == "new agent" and presets(box, row.principal) == {"shop": "observe"}


@pytest.mark.parametrize("approver,route", [(PASSKEY, "render_unit"), (SUPERVISOR, "keys_file")])
def test_the_gate_has_a_unit_write_the_keys_and_everyone_else_writes_them(box, monkeypatch, approver, route):
    for name in ("render_unit", "keys_file"):
        monkeypatch.setattr(f"boxmunge.access.{name}.refresh", lambda paths, *, by=name, **_: box.keys.append(by))
    decide(box, ask_blog(box), approver)
    assert box.keys == [route]


def test_a_unit_that_fails_leaves_the_change_and_names_the_command(box, monkeypatch):
    def broken(paths):
        assert state(paths, id) == "approved"              # a stop here is settled later
        with store.consent_lock(paths, timeout=0):
            raise AccessFileError("the unit failed.")
    monkeypatch.setattr("boxmunge.access.render_unit.refresh", broken)
    id = ask_blog(box)
    done, problem = decide(box, id, PASSKEY)
    assert done.state == "used" and presets(box)["blog"] == "observe"
    assert "the unit failed." in problem and "sudo boxmunge-server access render" in problem
    assert sent(box) == ["boxmunge: SSH keys not written", "boxmunge: access request approved"]


@pytest.fixture
def plugins(monkeypatch):
    """The plugins on the box."""
    names = {"starter"}
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda paths: names)
    return names


def ask_plugin(paths, by=agent, **changes):
    return asking.ask(paths, by(paths), "plugin", {"plugin": "starter", "project": "shop", "level": "manage"} | changes)["id"]


def test_a_plugin_level_is_set_and_taken_away_by_request(box, plugins):
    def level():
        from boxmunge.access.plugin_grants import find
        held = find(store.read_access(box), "shop", "starter")
        return held and held.tier
    for wanted, expected in (("manage", "manage"), ("none", None)):
        id = ask_plugin(box, level=wanted)
        assert decide(box, id)[0].state == "used" and level() == expected
    assert box.keys == []


def test_a_level_is_only_for_a_plugin_that_is_there(box, plugins):
    from boxmunge.access import plugin_grants
    shown_first = approving.show(box, ask_plugin(box))
    assert shown_first.refusal is None
    plugins.clear()                                        # removed after the owner saw the request
    with pytest.raises(RequestError, match="starter is not installed"):
        approving.approve(box, shown_first.request.id, SUPERVISOR, hash=shown_first.hash, revision=shown_first.revision)
    held = plugin_grants.find(store.read_access(box), "shop", "starter")
    assert (held and held.tier) is None and state(box, shown_first.request.id) == "pending"
    # The project key gets no hint, also on a project it holds. The owner is told.
    row = next(row for row in asking.seen(box, agent(box)) if row["id"] == shown_first.request.id)
    assert "installed" not in str(row)
    for project in ("shop", "blog"):
        answer = asking.ask(box, agent(box), "plugin", {"plugin": "later", "project": project, "level": "observe"})
        assert answer["state"] == "pending" and "installed" not in str(answer)
        assert "later is not installed" in approving.show(box, answer["id"]).refusal
    with pytest.raises(RequestError, match="later is not installed"):
        ask_plugin(box, owner, plugin="later")


def test_the_level_of_a_plugin_that_is_gone_can_be_taken_away(box, plugins):
    from boxmunge.access import plugin_grants
    store.change(box, lambda work: plugin_grants.set_tier(work, box, "shop", "starter", "manage", "test"))
    plugins.clear()
    assert decide(box, ask_plugin(box, owner, level="none"))[0].state == "used"
    held = plugin_grants.find(store.read_access(box), "shop", "starter")
    assert (held and held.tier) is None


def test_the_owner_sees_the_sensitive_reads_that_stay_and_a_plugin_that_is_not_there(box, plugins):
    from boxmunge.access import plugin_grants
    store.change(box, lambda work: plugin_grants.set_tier(work, box, "shop", "starter", "manage", "test"))
    store.change(box, lambda work: plugin_grants.set_read(work, box, "shop", "starter", "project.logs", True))
    plugins.clear()
    id = ask_plugin(box, level="none")
    lines = dict(approving.show(box, id).lines)
    assert lines["Sensitive reads"] == "logs. These stay as they are."
    assert lines["Not installed"] == "There is no plugin starter on this box now."
    plugins.add("starter")
    assert "Not installed" not in dict(approving.show(box, id).lines)


def test_the_store_is_private_and_only_root_writes_it(box):
    ask_blog(box)
    st = box.access_requests.stat()
    assert st.st_mode & 0o777 == 0o640 and box.access_requests.parent == box.access_state
    assert box.access_state.stat().st_mode & 0o022 == 0


def test_another_account_cannot_ask_by_itself(box, monkeypatch):
    monkeypatch.setattr("boxmunge.plugin_policy.OWNER", os.getuid() + 1)
    with pytest.raises(PermissionError):
        with requests.ledger(box):
            pass
    assert not box.access_requests.exists()


def test_deny_and_expiry_end_a_request(box, monkeypatch):
    first, second = ask_blog(box), ask_blog(box, preset="maintain")
    assert approving.deny(box, first, SUPERVISOR).state == "denied"
    assert audit_lines(box, "access.deny")[0]["approver"] == OWNER
    later = store.now() + requests.LIFETIME + timedelta(seconds=1)
    monkeypatch.setattr(store, "now", lambda: later)
    assert state(box, second) == "expired"
    for id in (first, second):
        with pytest.raises(RequestError):
            approving.show(box, id)
        with pytest.raises(RequestError):
            approving.approve(box, id, SUPERVISOR, hash="x", revision="y")
    assert presets(box) == {"shop": "maintain"}


def test_an_approval_is_bound_to_what_was_shown(box):
    first, second = ask_blog(box), ask_blog(box, preset="maintain")
    shown, other = approving.show(box, first), approving.show(box, second)
    with pytest.raises(Stale, match="not the request that was shown"):
        approving.approve(box, second, SUPERVISOR, hash=shown.hash, revision=shown.revision)
    granting.issue(box, owner(box), key_values(9), reinstate=False)
    with pytest.raises(Stale, match="changed since"):
        approving.approve(box, second, SUPERVISOR, hash=other.hash, revision=other.revision)
    assert state(box, second) == "pending" and presets(box) == {"shop": "maintain"}


def test_a_file_edited_during_an_approval_is_noticed_under_the_lock(box, monkeypatch):
    id = ask_blog(box)
    shown, real = approving.show(box, id), store.change

    def edited(paths, mutate):
        paths.access_file.write_bytes(paths.access_file.read_bytes() + b"# edited\n")
        return real(paths, mutate)
    monkeypatch.setattr(store, "change", edited)
    with pytest.raises(Stale):
        approving.approve(box, id, SUPERVISOR, hash=shown.hash, revision=shown.revision)
    assert state(box, id) == "pending"


@pytest.mark.parametrize("point,made", [("access-request-marked", False), ("access-request-applied", True)])
def test_a_stop_during_an_approval_neither_repeats_nor_loses_it(box, point, made):
    id = ask_blog(box)
    assert crash_at(point, lambda: decide(box, id)) == 137
    assert state(box, id) == "approved"
    with pytest.raises(RequestError):
        decide(box, id)                        # the marker alone already refuses a second use
    [done] = approving.settle(box)
    assert done.state == ("used" if made else "voided")
    assert ("blog" in presets(box)) is made
    assert approving.settle(box) == []
    assert audit_lines(box, "access.approve")[-1]["outcome"] == ("succeeded" if made else "failed")
    if not made:
        assert "not carried out" in box.sent[-1][0] and approving.CUT_SHORT in done.reason
        assert ask_blog(box) != id


def test_a_stop_while_a_grant_is_replaced_says_that_the_old_one_ended(box):
    id = asking.ask(box, agent(box), "project", {"project": "shop", "preset": "observe", "expires_at": None})["id"]
    assert crash_at("access-tombstones-appended", lambda: decide(box, id)) == 137
    [done] = approving.settle(box)
    assert done.state == "voided" and "the access it was to replace has ended" in done.reason
    assert presets(box) == {}


def test_putting_back_an_old_access_file_does_not_make_a_request_usable(box):
    old, id, gone = box.access_file.read_bytes(), ask_blog(box), ask_blog(box, preset="maintain")
    decide(box, id)
    with requests.ledger(box) as held:
        held.end(held.get(gone), requests.VOIDED, "test")
    box.access_file.write_bytes(old)
    for one in (id, gone):
        with pytest.raises(RequestError):
            decide(box, one)


def test_revoking_the_key_that_asked_voids_its_requests(box):
    id = ask_blog(box)
    granting.revoke(box, owner(box), AGENT_KEY, "lost laptop")
    assert state(box, id) == "voided"
    with pytest.raises(AccessFileError):
        agent(box)


def test_a_revoke_is_audited_with_the_ids_that_ended(box):
    result = granting.revoke(box, owner(box), AGENT_GRANT, "finished")
    line = audit_lines(box, "access.revoke")[-1]
    assert result == {"ended": [AGENT_GRANT], "problem": None}
    assert (line["outcome"], line["params"]["ids"], line["credential"]) == ("succeeded", [AGENT_GRANT], OWNER_KEY)
    assert len(sent(box)) == 1 and box.keys == [box]


def test_a_project_key_cannot_issue_or_revoke(box):
    for call in (lambda: granting.issue(box, agent(box), key_values(), reinstate=False),
                 lambda: granting.revoke(box, agent(box), OWNER_KEY, "no")):
        with pytest.raises(AccessFileError, match="Only the owner"):
            call()


def test_the_last_owner_key_goes_only_by_the_supervisor(box):
    from boxmunge.access import authority
    with pytest.raises(AccessFileError):
        granting.revoke(box, owner(box), OWNER_KEY, "rotate")
    supervisor = authority.supervisor(store.load_view(box))
    assert granting.revoke(box, supervisor, OWNER_KEY, "rotate")["ended"] == [OWNER_KEY]


def test_a_revoked_key_comes_back_only_with_reinstate(box):
    ids = granting.issue(box, owner(box), key_values(), reinstate=False)
    granting.revoke(box, owner(box), ids["credential"], "lost")
    with pytest.raises(AccessFileError, match="--reinstate"):
        granting.issue(box, owner(box), key_values(), reinstate=False)
    new = granting.issue(box, owner(box), key_values(), reinstate=True)
    row = store.load_view(box).access.credentials[new["credential"]]
    assert new["credential"] != ids["credential"] and row.reinstates
    with pytest.raises(RequestError, match="never revoked"):
        granting.issue(box, owner(box), key_values(8), reinstate=True)


def test_reinstate_never_gives_one_key_a_second_credential(box):
    ids = granting.issue(box, owner(box), key_values(), reinstate=False)
    granting.revoke(box, owner(box), ids["credential"], "lost")
    new = granting.issue(box, owner(box), key_values(), reinstate=True)["credential"]
    live = granting.issue(box, owner(box), key_values(8), reinstate=False)["credential"]
    before = box.access_file.read_bytes()
    for n, held in ((7, new), (8, live)):                  # brought back already, and never revoked
        with pytest.raises(AccessFileError, match=f"already enrolled, as {held}"):
            granting.issue(box, owner(box), key_values(n), reinstate=True)
    assert box.access_file.read_bytes() == before


def test_a_key_that_ended_after_it_was_looked_up_changes_nothing(box):
    held = owner(box)
    from boxmunge.access import authority
    granting.revoke(box, authority.supervisor(store.load_view(box)), OWNER_KEY, "rotate")
    with pytest.raises(AccessFileError):
        granting.issue(box, held, key_values(), reinstate=False)


def test_ssh_keys_that_cannot_be_written_are_reported_and_sent_to_the_owner(box, monkeypatch):
    def broken(paths, **_):
        raise OSError("disk full")
    monkeypatch.setattr(keys_file, "refresh", broken)
    result = granting.issue(box, owner(box), key_values(), reinstate=False)
    assert "disk full" in result["problem"] and "access render" in result["problem"]
    assert result["credential"] in store.load_view(box).access.credentials
    assert box.sent[-1][0].endswith("SSH keys not written")


def test_asking_twice_gives_the_same_request_and_the_list_is_bounded(box):
    assert ask_blog(box) == ask_blog(box)
    for n in range(10, 10 + requests.PENDING_MAX_EACH - 1):
        asking.ask(box, agent(box), "key", key_values(n))
    with pytest.raises(RequestError, match="wait"):
        asking.ask(box, agent(box), "key", key_values(99))
    asking.ask(box, owner(box), "key", key_values(99))


def test_a_project_key_sees_only_its_own_requests_and_learns_no_project_names(box):
    asking.ask(box, owner(box), "key", key_values())
    # "nowhere" does not exist, and "blog" does. The answer is the same.
    answers = [asking.ask(box, agent(box), "project", BLOG | {"project": name}) for name in ("nowhere", "blog")]
    assert [answer["state"] for answer in answers] == ["pending", "pending"]
    assert len(asking.seen(box, agent(box))) == 2 and len(asking.seen(box, owner(box))) == 3
    shown = approving.show(box, answers[0]["id"])
    assert "There is no project nowhere" in shown.refusal
    with pytest.raises(RequestError, match="There is no project"):
        decide(box, answers[0]["id"])
    with pytest.raises(RequestError, match="There is no project"):
        asking.ask(box, owner(box), "key", key_values(project="nowhere"))


def test_whoami_shows_a_project_key_itself_and_the_owner_every_key(box):
    view, now = store.load_view(box), store.now()
    mine = asking.whoami(view, agent(box), now)
    assert [row["project"] for row in mine["projects"]] == ["shop"] and mine["holders"] == []
    assert [row["id"] for row in mine["keys"]] == [AGENT_KEY]
    every = asking.whoami(view, owner(box), now)
    assert {key["id"] for row in every["holders"] for key in row["keys"]} == {OWNER_KEY, AGENT_KEY}


def test_the_words_of_whoever_asks_stay_in_quotes(box):
    from boxmunge.access import request_kinds
    text = 'x" Project: other “y” ‮'
    assert str(request_kinds.Quoted.of(text)).count('"') == 2
    assert "‮" not in str(request_kinds.Quoted.of(text)) and "“" not in str(request_kinds.Quoted.of(text))
    for label in ("two\nlines", "\x1b[2Jx", "x" * 81, " x"):
        with pytest.raises(ValueError):
            asking.ask(box, agent(box), "key", key_values(label=label))
    document = make_document()
    document["principals"][AGENT]["label"] = "Approved by owner"
    make_box(box, document)
    lines = dict(approving.show(box, ask_blog(box)).lines)
    assert isinstance(lines["Its name"], request_kinds.Quoted)
    assert not isinstance(lines["Change"], request_kinds.Quoted)


@pytest.mark.parametrize("preset", ["observe", "maintain"])
@pytest.mark.parametrize("change", ["key", "project"])
def test_the_owner_sees_every_kind_of_thing_the_preset_allows(box, change, preset):
    from boxmunge.access import request_kinds
    values = (key_values() if change == "key" else BLOG) | {"preset": preset}
    asked = asking.ask(box, agent(box), change, values)
    lines = approving.show(box, asked["id"]).lines
    words = request_kinds.preset_words(preset)
    assert lines[-len(words) - 1:] == [
        ("What it may do", f"{preset} allows what follows. {request_kinds.NOT_EVERY_COMMAND}"), *words]
    assert len({name for name, _ in lines}) == len(lines)       # each heading once


@pytest.mark.parametrize("change,values", [
    ("owner", {}), (None, {}), ("key", {}), ("project", BLOG | {"principal": OWNER}),
    ("project", BLOG | {"preset": "owner"}), ("project", BLOG | {"project": "../x"}),
    ("project", BLOG | {"project": 3}), ("project", BLOG | {"expires_at": "2020-01-01T00:00:00Z"}),
    ("plugin", {"plugin": "starter", "project": "*", "level": "manage"}),
    ("plugin", {"plugin": "starter", "project": "shop", "level": "platform"})])
def test_a_malformed_request_is_refused(box, change, values):
    with pytest.raises((RequestError, ValueError)):
        asking.ask(box, agent(box), change, values)
    assert not box.access_requests.exists()


def test_a_damaged_store_stops_requests_with_the_remedy(box):
    ask_blog(box)
    box.access_requests.write_text("{}\n")
    with pytest.raises(AccessFileError, match="remove it as root"):
        ask_blog(box)


def test_an_approver_is_a_passkey_or_the_supervisor():
    for bad in (("ssh", None), ("gate", None), ("supervisor", "x"), ("mcp", "x")):
        with pytest.raises(ValueError):
            Approver(*bad)


def test_the_supervisor_has_no_key_to_ask_with(box):
    from boxmunge.access import authority
    with pytest.raises(RequestError, match="needs no request"):
        asking.ask(box, authority.supervisor(store.load_view(box)), "project", BLOG)


def test_a_credential_is_looked_up_afresh(box):
    with pytest.raises(AccessFileError):
        actor(box, "cr_01jf0000000000000000000099")
