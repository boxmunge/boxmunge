# SPDX-License-Identifier: Apache-2.0
"""What was revoked, reinstated or has expired, and so what is in force."""
from __future__ import annotations

import copy
import json
from datetime import timedelta

import pytest

from boxmunge.access import edit, ids, tombstones
from boxmunge.access.ids import AccessFileError, parse_time
from boxmunge.access.tombstones import GENESIS, next_tombstone, read_ledger
from tests.access_helpers import (
    AGENT, AGENT_GRANT, AGENT_KEY, BLOG, BOX_GRANT, NOW, OWNER, OWNER_KEY, PLUGIN, PLUGIN_GRANT, SHOP, T, changed,
    credential_row, later_chain, make_chain, make_document, make_id, make_key, make_view, next_entry, key_fields,
)

# --- tombstones -------------------------------------------------------------

THREE = ({}, {"kind": "grant", "id": PLUGIN_GRANT}, {"kind": "project", "id": BLOG, "by": "svc:gate"})


def _assert_closed(view, *named):
    """Project keys, plugins and pairings are refused; the owner is not."""
    reason = view.credential_refusal(AGENT_KEY, NOW)
    assert "Project keys are refused" in reason and tombstones.REPAIR_COMMAND in reason
    assert all(name in reason for name in named)
    assert view.credential_refusal(OWNER_KEY, NOW) is None and view.grants_for(OWNER, NOW) == ()
    assert view.pairing_refusal(view.access.pairings[0], NOW) == view.ledger.fault
    assert all(view.grant_refusal(grant, NOW) == view.ledger.fault for grant in view.access.grants)
    for call in (lambda: view.grants_for(PLUGIN, NOW), lambda: view.security_view(PLUGIN)):
        with pytest.raises(AccessFileError, match="access verify --repair"):
            call()


def test_a_line_is_canonical_json_with_every_field():
    data, entries = make_chain(*THREE)
    lines = [json.loads(line) for line in data.splitlines()]
    assert [line["seq"] for line in lines] == [1, 2, 3]
    assert lines[0] == {"seq": 1, "kind": "credential", "id": AGENT_KEY, **key_fields(2),
                        "revoked_at": "2026-06-01T12:00:00Z", "by": OWNER, "reason": "lost laptop",
                        "prev": GENESIS, "hash": entries[0].hash}
    assert "fingerprint" not in lines[1] and lines[1]["prev"] == lines[0]["hash"]


def test_missing_file_with_a_genesis_head_means_nothing_was_revoked():
    view = make_view(None, GENESIS)
    assert view.ledger.fault is None and view.ledger.head == GENESIS
    assert view.credential_refusal(AGENT_KEY, NOW) is None
    assert [grant.id for grant in view.grants_for(AGENT, NOW)] == [AGENT_GRANT]
    assert len(view.grants_for(PLUGIN, NOW)) == 2 and view.security_view(PLUGIN)
    assert view.pairing_refusal(view.access.pairings[0], NOW) is None
    assert read_ledger(b"", GENESIS).fault is None


def test_file_and_head_that_agree():
    data, entries = make_chain(*THREE)
    view = make_view(data, entries[-1].hash)
    assert (view.ledger.fault, view.ledger.pending) == (None, 0)
    assert "lost laptop" in view.credential_refusal(AGENT_KEY, NOW)
    assert [grant.id for grant in view.grants_for(PLUGIN, NOW)] == [BOX_GRANT]
    assert view.project_name(BLOG) is None and view.project_name(SHOP) == "shop"
    assert BLOG in view.pairing_refusal(view.access.pairings[0], NOW)


@pytest.mark.parametrize("known", [0, 1, 2])
def test_file_ahead_of_the_head_is_accepted_and_every_entry_applies(known):
    data, entries = make_chain(*THREE)
    view = make_view(data, [GENESIS, *(entry.hash for entry in entries)][known])
    assert (view.ledger.fault, view.ledger.pending) == (None, 3 - known)
    assert view.ledger.head == entries[-1].hash
    assert "revoked" in view.credential_refusal(AGENT_KEY, NOW) and view.project_name(BLOG) is None


@pytest.mark.parametrize("head_known", [False, True])
def test_unreadable_file_fails_closed(head_known):
    data, entries = make_chain(*THREE)
    head = entries[-1].hash if head_known else GENESIS
    _assert_closed(make_view(None, head, unreadable="Permission denied"), tombstones.TOMBSTONES_FILE, "Permission denied")


def test_missing_file_with_a_later_head_fails_closed():
    _data, entries = make_chain(*THREE)
    _assert_closed(make_view(None, entries[-1].hash), tombstones.TOMBSTONES_FILE, "is missing")


@pytest.mark.parametrize("cut", [0, 1, 2])
def test_a_chain_shorter_than_the_head_fails_closed(cut):
    data, entries = make_chain({"kind": "grant", "id": PLUGIN_GRANT}, *THREE[2:], {"kind": "grant", "id": BOX_GRANT})
    short = b"".join(data.splitlines(keepends=True)[:cut])
    _assert_closed(make_view(short, entries[-1].hash), ids.ACCESS_FILE, tombstones.TOMBSTONES_FILE, "do not match")


def test_a_head_from_another_chain_fails_closed():
    data, _entries = make_chain({"kind": "grant", "id": PLUGIN_GRANT})
    _assert_closed(make_view(data, "sha256:" + "a" * 64), ids.ACCESS_FILE, tombstones.TOMBSTONES_FILE)


def _edited(line, **fields):
    return json.dumps(json.loads(line) | fields, sort_keys=True, separators=(",", ":")).encode() + b"\n"


@pytest.mark.parametrize("damage", [
    lambda a, b, c: a + _edited(b, reason="other") + c, lambda a, b, c: a + c, lambda a, b, c: a + c + b,
    lambda a, b, c: a + b"\n" + b + c, lambda a, b, c: a + b"not json\n", lambda a, b, c: a + b"[]\n",
    lambda a, b, c: a + b + c[:-1], lambda a, b, c: a + b[:20], lambda a, b, c: a + b.replace(b",", b", ") + c,
    lambda a, b, c: a + b"\xff\n", lambda a, b, c: a + _edited(b, extra=1),
    lambda a, b, c: a + b"[" * 60_000,
    lambda a, b, c: a + b.replace(b"\n", b"\r\n") + c, lambda a, b, c: a + _edited(b, hash=5),
])
@pytest.mark.parametrize("recorded", [0, 1, 3])
def test_corrupt_file_fails_closed_and_keeps_what_verified(damage, recorded):
    data, entries = make_chain({"kind": "project", "id": BLOG}, *THREE[1:2], {"kind": "grant", "id": BOX_GRANT})
    lines = data.splitlines(keepends=True)
    view = make_view(damage(*lines), [GENESIS, *(entry.hash for entry in entries)][recorded])
    _assert_closed(view, tombstones.TOMBSTONES_FILE, "corrupt at line")
    assert view.project_name(BLOG) is None        # line 1 verified, so it applies


def test_an_oversized_file_fails_closed():
    _assert_closed(make_view(b"\n" * (tombstones.TOMBSTONES_MAX_BYTES + 1), GENESIS), tombstones.TOMBSTONES_FILE, "is over")


@pytest.mark.parametrize("options, message", [
    ({"kind": "request", "id": make_id("rq", 1)}, "kind must be"), ({"id": AGENT_KEY.upper()}, "id must be"),
    ({"kind": "grant", "id": AGENT_KEY}, "id must be a grant id"), ({"by": "root"}, "by must be"),
    ({"reason": " "}, "reason must be"), ({"reason": "a\nb"}, "reason must be"),
])
def test_a_wrong_revocation_is_refused(options, message):
    with pytest.raises(ValueError, match=message):
        next_entry(read_ledger(None, GENESIS), **options)


def test_the_key_belongs_to_a_credential_only():
    ledger = read_ledger(None, GENESIS)
    common = {"by": OWNER, "reason": "x", "revoked_at": NOW}
    for name, value in key_fields(2).items():
        rest = {other: kept for other, kept in key_fields(2).items() if other != name}
        with pytest.raises(ValueError, match=name):
            next_tombstone(ledger, kind="credential", id=AGENT_KEY, **rest, **common)
        with pytest.raises(ValueError, match="belong to a credential only"):
            next_tombstone(ledger, kind="grant", id=AGENT_GRANT, **{name: value}, **common)


def test_nothing_is_added_twice_or_behind_a_fault():
    data, entries = make_chain({})
    with pytest.raises(AccessFileError, match="already revoked"):
        next_entry(read_ledger(data, entries[0].hash))
    with pytest.raises(AccessFileError, match="Nothing was revoked"):
        next_entry(read_ledger(None, entries[0].hash), kind="grant", id=AGENT_GRANT)


@pytest.mark.parametrize("kind, id", [("credential", AGENT_KEY), ("principal", AGENT)])
def test_a_revoked_key_or_principal_is_refused(kind, id):
    data, entries = make_chain({"kind": kind, "id": id})
    assert f"{id} was revoked at 2026-06-01" in make_view(data, entries[-1].hash).credential_refusal(AGENT_KEY, NOW)


@pytest.mark.parametrize("kind, id", [("grant", AGENT_GRANT), ("principal", AGENT), ("project", SHOP)])
def test_a_grant_ends_with_itself_its_principal_or_its_project(kind, id):
    data, entries = make_chain({"kind": kind, "id": id})
    assert make_view(data, entries[-1].hash).grants_for(AGENT, NOW) == ()


def test_a_revoked_owner_key_stays_revoked_even_behind_a_fault():
    data, _entries = make_chain({"id": OWNER_KEY, "key": 1})
    for head in (GENESIS, "sha256:" + "a" * 64):
        assert "was revoked" in make_view(data, head).credential_refusal(OWNER_KEY, NOW)


def test_a_revoked_key_under_a_new_id_is_refused():
    data, entries = make_chain({"id": make_id("cr", 9)})
    assert "this key was revoked" in make_view(data, entries[0].hash).credential_refusal(AGENT_KEY, NOW)


@pytest.mark.parametrize("other", [{"fingerprint": "SHA3:later form"}, {"public_key": "ssh-ed25519-v2 AAAA"}])
def test_either_the_fingerprint_or_the_key_text_is_enough_to_refuse_a_key(other):
    data, head = later_chain({"kind": "credential", "id": make_id("cr", 9)} | key_fields(2) | other)
    view = make_view(data, head)
    assert "this key was revoked" in view.credential_refusal(AGENT_KEY, NOW)
    assert view.credential_refusal(OWNER_KEY, NOW) is None
    left = edit.remove_credential(view.access, AGENT_KEY)
    with pytest.raises(AccessFileError, match="must say that it is reinstated"):
        edit.add_credential(left, view.ledger, make_id("cr", 8), view.access.credentials[AGENT_KEY])


# --- reinstating ------------------------------------------------------------

NEW_KEY = make_id("cr", 3)


def _reinstated(hash, principal=AGENT, key=2, replaces=AGENT_KEY):
    document = make_document()
    del document["credentials"][replaces]
    document["credentials"][NEW_KEY] = credential_row(principal, key, reinstates=hash)
    return document


def test_a_reinstated_key_works_until_it_is_revoked_again():
    data, (first,) = make_chain({})
    document = _reinstated(first.hash)
    assert make_view(data, first.hash, document).credential_refusal(NEW_KEY, NOW) is None
    data, entries = make_chain({}, {"id": NEW_KEY})
    assert f"{NEW_KEY} was revoked" in make_view(data, entries[-1].hash, document).credential_refusal(NEW_KEY, NOW)
    # A third id needs the newest tombstone, not the first.
    document["credentials"][make_id("cr", 4)] = document["credentials"].pop(NEW_KEY)
    assert "not the newest" in make_view(data, entries[-1].hash, document).credential_refusal(make_id("cr", 4), NOW)
    document["credentials"][make_id("cr", 4)]["reinstates"] = entries[-1].hash
    assert make_view(data, entries[-1].hash, document).credential_refusal(make_id("cr", 4), NOW) is None


def test_an_older_restored_file_does_not_bring_a_key_back():
    data, _entries = make_chain({})
    assert "was revoked" in make_view(data, GENESIS).credential_refusal(AGENT_KEY, NOW)
    # Restored from between the reinstatement and the second revocation.
    data, (first, _second) = make_chain({}, {"id": NEW_KEY})
    view = make_view(data, first.hash, _reinstated(first.hash))
    assert view.ledger.pending == 1 and "was revoked" in view.credential_refusal(NEW_KEY, NOW)


def test_reinstating_never_lifts_a_tombstone_that_names_the_id():
    data, (first,) = make_chain({})
    document = changed(["credentials", AGENT_KEY, "reinstates"], first.hash)
    assert f"{AGENT_KEY} was revoked" in make_view(data, first.hash, document).credential_refusal(AGENT_KEY, NOW)


def test_a_wrong_reinstatement_leaves_the_key_out_and_the_file_usable():
    data, entries = make_chain({}, {"id": make_id("cr", 8), "key": 8})
    for wrong in ("sha256:" + "a" * 64, entries[1].hash, GENESIS):
        view = make_view(data, entries[-1].hash, _reinstated(wrong))
        assert "not the newest" in view.credential_refusal(NEW_KEY, NOW)
        assert view.credential_refusal(OWNER_KEY, NOW) is None
    # The same holds when nothing was ever revoked, and for an owner key.
    assert "not the newest" in make_view(None, GENESIS, _reinstated(GENESIS)).credential_refusal(NEW_KEY, NOW)
    owner = _reinstated("sha256:" + "a" * 64, OWNER, 1, OWNER_KEY)
    assert "not the newest" in make_view(None, GENESIS, owner).credential_refusal(NEW_KEY, NOW)


def test_a_reinstated_owner_key_works_behind_a_fault():
    data, entries = make_chain({"id": OWNER_KEY, "key": 1})
    document = _reinstated(entries[0].hash, OWNER, 1, OWNER_KEY)
    for bytes_ in (None, b"damaged\n"):
        view = make_view(bytes_, entries[0].hash, copy.deepcopy(document))
        assert view.ledger.fault and view.credential_refusal(NEW_KEY, NOW) is None


# --- expiry and lookups -----------------------------------------------------

def test_expiry_is_exact():
    document = changed(["credentials", AGENT_KEY, "expires_at"], "2026-06-01T12:00:00Z")
    document["grants"][0]["expires_at"] = document["pairings"][0]["expires_at"] = "2026-06-01T12:00:00Z"
    view, before = make_view(None, GENESIS, document), NOW - timedelta(seconds=1)
    assert view.credential_refusal(AGENT_KEY, before) is None and view.grants_for(AGENT, before)
    assert "expired at 2026-06-01T12:00:00Z" in view.credential_refusal(AGENT_KEY, NOW)
    assert view.grants_for(AGENT, NOW) == ()
    assert "expired" in view.pairing_refusal(view.access.pairings[0], NOW)


def test_an_expiring_key_or_grant_waits_for_a_clock_that_is_behind():
    document = changed(["credentials", AGENT_KEY, "expires_at"], "2027-01-01T00:00:00Z")
    document["grants"][0]["expires_at"] = "2027-01-01T00:00:00Z"
    view, edge = make_view(None, GENESIS, document), parse_time(T) - timedelta(minutes=5)
    assert view.credential_refusal(AGENT_KEY, edge) is None and view.grants_for(AGENT, edge)
    early = edge - timedelta(seconds=1)
    for what, refusal in ((AGENT_KEY, view.credential_refusal(AGENT_KEY, early)),
                          (AGENT_GRANT, view.grant_refusal(view.access.grants[0], early))):
        assert "The box's clock is behind" in refusal and f"{what} was added at {T}" in refusal
        assert "Correct the clock" in refusal and "revoke it and add it again" in refusal
        assert "was revoked" not in refusal and "expired" not in refusal
    assert view.grants_for(AGENT, early) == ()


def test_the_clock_check_is_for_expiring_project_rows_only():
    early = parse_time(T) - timedelta(days=400)
    view = make_view(None, GENESIS, changed(["credentials", OWNER_KEY, "expires_at"], "2026-06-01T12:00:00Z"))
    assert view.credential_refusal(OWNER_KEY, early) is None        # the owner's, even with an expiry
    assert "expired" in view.credential_refusal(OWNER_KEY, NOW)
    assert view.credential_refusal(AGENT_KEY, early) is None and view.grants_for(AGENT, early)    # no expiry


def test_a_key_is_found_by_its_fingerprint():
    view = make_view(None, GENESIS)
    assert view.credential_for_key(make_key(2).fingerprint) == AGENT_KEY
    assert view.credential_for_key(make_key(7).fingerprint) is None
    assert "not an enrolled key" in view.credential_refusal(make_id("cr", 9), NOW)
    assert not view.security_view(AGENT)
