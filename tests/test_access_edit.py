# SPDX-License-Identifier: Apache-2.0
"""Changing the access file: what goes with a row, what is revoked, what is refused."""
from __future__ import annotations

from datetime import timedelta

import pytest

from boxmunge.access import edit, tombstones
from boxmunge.access.ids import AccessFileError
from boxmunge.access.schema import (
    AgentPrincipal, Credential, Flags, OwnerPrincipal, PluginPrincipal, PresetGrant, Project,
    parse_access, render_access, replace,
)
from boxmunge.access.tombstones import GENESIS, Ledger, read_ledger
from boxmunge.access.view import AccessView
from tests.access_helpers import (
    AGENT, AGENT_GRANT, AGENT_KEY, BLOG, BOX_GRANT, NOW, OWNER, OWNER_KEY, PAIRING, PLUGIN, PLUGIN_GRANT, SHOP, T,
    WORKLOAD, changed, credential_row, make_chain, make_document, make_id, make_key, parse_document,
)

EMPTY = read_ledger(None, GENESIS)
SECOND = make_id("cr", 5)
HOW = {"by": OWNER, "reason": "lost laptop", "now": NOW}


def _access(document=None):
    return parse_document(document or make_document())


def _key_row(principal, n, **fields):
    return Credential(**credential_row(principal, n, **fields))


def _two_owner_keys(**fields):
    document = make_document()
    document["credentials"][SECOND] = credential_row(OWNER, 5, **fields)
    return _access(document)


def _file(entries):
    return b"".join(entry.line for entry in entries)


def _ids(access):
    return {entry.id for entry in edit._entries(access)}


# --- adding and removing ----------------------------------------------------

def test_each_kind_of_row_is_added_and_removed():
    start = _access()
    pr, cr, gr, pj = (make_id(prefix, 9) for prefix in ("pr", "cr", "gr", "pj"))
    access = edit.add_project(start, "third", Project(pj, T, "project-add"))
    access = edit.add_principal(access, pr, AgentPrincipal("agent", T, OWNER, None))
    access = edit.add_credential(access, EMPTY, cr, _key_row(pr, 9))
    access = edit.add_grant(access, PresetGrant(gr, pr, pj, "observe", T, OWNER, None, None))
    assert parse_access(render_access(access)) == access and _ids(access) - _ids(start) == {pr, cr, gr, pj}
    assert AccessView(access, EMPTY).grants_for(pr, NOW) == (access.grants[-1],)
    assert edit.credentials_of(access, pr) == (cr,) and edit.credentials_of(access, PLUGIN) == ()
    assert _ids(edit.remove_grant(access, gr)) == _ids(access) - {gr}
    assert _ids(edit.remove_credential(access, cr)) == _ids(access) - {cr}
    assert _ids(edit.remove_principal(access, pr)) == _ids(access) - {pr, cr, gr}
    assert edit.remove_project(edit.remove_principal(access, pr), pj) == start


def test_what_is_already_there_is_not_added():
    access = _access()
    for call, message in (
            (lambda: edit.add_project(access, "shop", Project(make_id("pj", 9), T, "x")), "already in the projects"),
            (lambda: edit.add_project(access, "new", Project(SHOP, T, "x")), "twice"),
            (lambda: edit.add_principal(access, AGENT, access.principals[AGENT]), "already in the principals"),
            (lambda: edit.add_principal(access, make_id("pr", 9), OwnerPrincipal("two", T)), "exactly one owner"),
            (lambda: edit.add_credential(access, EMPTY, SECOND, _key_row(OWNER, 2)), f"as {AGENT_KEY}"),
            (lambda: edit.add_credential(access, EMPTY, AGENT_KEY, _key_row(OWNER, 5)), "already in the credentials"),
            (lambda: edit.add_credential(access, EMPTY, SECOND, _key_row(PLUGIN, 5)), "of type owner"),
            (lambda: edit.add_grant(access, replace(access.grants[0], id=make_id("gr", 9))), "grants has principal")):
        with pytest.raises(AccessFileError, match=message):
            call()


def test_a_kept_row_blocks_one_that_would_clash_with_it_later():
    document = changed(["principals", PLUGIN, "colour"], 1)
    document["grants"][0]["colour"] = document["projects"]["blog"]["colour"] = 1
    access = _access(document)
    for call in (
            lambda: edit.add_principal(access, make_id("pr", 9), PluginPrincipal("x", "starter", None)),
            lambda: edit.add_grant(access, PresetGrant(make_id("gr", 9), AGENT, SHOP, "observe", T, OWNER, None, None)),
            lambda: edit.set_flags(access, PLUGIN, Flags(True)),
            lambda: edit.add_project(access, "blog", Project(make_id("pj", 9), T, "x"))):
        with pytest.raises(AccessFileError, match="kept but not in force|already in the projects"):
            call()


def test_flags_are_set_for_a_plugin_only():
    access = edit.set_flags(_access(), PLUGIN, Flags(False))
    assert not AccessView(access, EMPTY).security_view(PLUGIN)
    with pytest.raises(AccessFileError, match="of type plugin"):
        edit.set_flags(access, AGENT, Flags(True))


def test_removing_a_project_takes_what_belongs_to_it():
    access = edit.remove_project(_access(), SHOP)
    assert _ids(access) == {OWNER, AGENT, PLUGIN, BLOG, OWNER_KEY, AGENT_KEY, BOX_GRANT}
    assert edit.remove_project(_access(), BLOG).pairings == ()


@pytest.mark.parametrize("call", [
    lambda access: edit.remove_principal(access, OWNER), lambda access: edit.remove_credential(access, OWNER_KEY),
    lambda access: edit.revoke_principal(access, EMPTY, OWNER, **HOW)])
def test_the_owner_is_never_removed(call):
    with pytest.raises(AccessFileError, match="owner"):
        call(_two_owner_keys())


def test_an_id_of_another_kind_or_not_in_the_file_is_refused():
    access = _access()
    for id in (AGENT, PLUGIN_GRANT, make_id("cr", 9)):
        with pytest.raises(AccessFileError, match="is not in the credentials"):
            edit.revoke_credential(access, EMPTY, id, **HOW)
    with pytest.raises(AccessFileError, match="is not in the grants"):
        edit.remove_grant(access, AGENT)


# --- revoking ---------------------------------------------------------------

def test_revoking_a_principal_ends_every_key_it_has():
    document = make_document()
    document["credentials"][SECOND] = credential_row(AGENT, 5)
    access, entries = edit.revoke_principal(_access(document), EMPTY, AGENT, **HOW)
    assert [(entry.kind, entry.id, entry.fingerprint) for entry in entries] == [
        ("principal", AGENT, None), ("credential", AGENT_KEY, make_key(2).fingerprint),
        ("credential", SECOND, make_key(5).fingerprint)]
    assert {(entry.by, entry.reason, entry.revoked_at) for entry in entries} == {
        (OWNER, "lost laptop", "2026-06-01T12:00:00Z")}
    assert _ids(access) == _ids(_access()) - {AGENT, AGENT_KEY, AGENT_GRANT}
    ledger = read_ledger(_file(entries), access.head)
    assert (ledger.fault, ledger.pending, ledger.entries) == (None, 0, entries)
    # Neither key comes back under another principal unless that is said.
    other = make_id("pr", 9)
    access = edit.add_principal(access, other, AgentPrincipal("other", T, OWNER, None))
    for n in (2, 5):
        with pytest.raises(AccessFileError, match="must say that it is reinstated"):
            edit.add_credential(access, ledger, make_id("cr", 9), _key_row(other, n))
    for wrong in (GENESIS, entries[2].hash):
        with pytest.raises(AccessFileError, match="must name the newest"):
            edit.add_credential(access, ledger, make_id("cr", 9), _key_row(other, 2, reinstates=wrong))
    access = edit.add_credential(access, ledger, make_id("cr", 9), _key_row(other, 2, reinstates=entries[1].hash))
    assert AccessView(access, ledger).credential_refusal(make_id("cr", 9), NOW) is None


@pytest.mark.parametrize("revoke, id, kind, gone", [
    (edit.revoke_credential, AGENT_KEY, "credential", {AGENT_KEY}), (edit.revoke_grant, AGENT_GRANT, "grant", {AGENT_GRANT}),
    (edit.revoke_principal, PLUGIN, "principal", {PLUGIN, PLUGIN_GRANT, BOX_GRANT}),
    (edit.revoke_principal, WORKLOAD, "principal", {WORKLOAD, PAIRING})])
def test_revoking_one_thing_writes_one_tombstone(revoke, id, kind, gone):
    data, (first,) = make_chain({"kind": "grant", "id": make_id("gr", 8)})
    ledger = read_ledger(data, GENESIS)            # ahead of the file: the new head covers it too
    access, (entry,) = revoke(_access(), ledger, id, **HOW)
    assert (entry.kind, entry.id, entry.seq, entry.prev) == (kind, id, 2, first.hash)
    assert _ids(access) == _ids(_access()) - gone and access.head == entry.hash
    assert read_ledger(data + entry.line, access.head).fault is None


def test_revoking_a_project_ends_its_grants():
    access, entries = edit.revoke_project(_access(), EMPTY, SHOP, **HOW | {"by": "svc:gate"})
    assert [(entry.kind, entry.id) for entry in entries] == [
        ("project", SHOP), ("grant", AGENT_GRANT), ("grant", PLUGIN_GRANT)]
    assert _ids(access) == {OWNER, AGENT, PLUGIN, BLOG, OWNER_KEY, AGENT_KEY, BOX_GRANT}
    old = AccessView(replace(_access(), head=access.head), read_ledger(_file(entries), access.head))
    assert old.grants_for(AGENT, NOW) == () and old.pairing_refusal(old.access.pairings[0], NOW)


def test_a_row_that_is_not_in_force_is_revoked_the_same_way():
    access = _access(changed(["principals", AGENT, "type"], "operator"))
    assert edit.credentials_of(access, AGENT) == (AGENT_KEY,)
    left, entries = edit.revoke_principal(access, EMPTY, AGENT, **HOW)
    assert [(entry.kind, entry.fingerprint) for entry in entries] == [
        ("principal", None), ("credential", make_key(2).fingerprint)]
    assert left.inert == () and AGENT not in _ids(left)
    left, (entry,) = edit.revoke_credential(access, EMPTY, AGENT_KEY, **HOW)
    assert entry.fingerprint == make_key(2).fingerprint and len(left.inert) == 2


def _later_key(principal):
    return credential_row(principal, 5, kind="ssh-ed448", public_key="ssh-ed448 AAAA", fingerprint="SHA3:later form")


def test_a_fingerprint_of_a_later_form_is_revoked_as_it_is_written():
    document = make_document()
    document["credentials"][SECOND] = _later_key(AGENT)
    access, entries = edit.revoke_principal(_access(document), EMPTY, AGENT, **HOW)
    assert {entry.id: entry.fingerprint for entry in entries} == {
        AGENT: None, AGENT_KEY: make_key(2).fingerprint, SECOND: "SHA3:later form"}
    ledger = read_ledger(_file(entries), access.head)
    assert (ledger.fault, ledger.entries) == (None, entries)
    # The file as a later release would have it again: the same words, so the same key.
    document["credentials"] = {OWNER_KEY: credential_row(OWNER, 1), make_id("cr", 9): _later_key(OWNER)}
    assert AccessView(_access(document), ledger).newest_for_key("SHA3:later form", "ssh-ed448 AAAA") == next(
        entry for entry in entries if entry.id == SECOND)


def test_an_owner_key_of_an_unknown_type_is_not_one_that_works():
    document = make_document()
    document["credentials"][SECOND] = _later_key(OWNER)
    access = _access(document)
    assert edit.credentials_of(access, OWNER) == (OWNER_KEY, SECOND)
    with pytest.raises(AccessFileError, match="last owner key"):
        edit.revoke_credential(access, EMPTY, OWNER_KEY, **HOW)
    left, (entry,) = edit.revoke_credential(access, EMPTY, SECOND, **HOW)
    assert entry.fingerprint == "SHA3:later form" and left.inert == ()
    left, _entries = edit.revoke_credential(access, EMPTY, OWNER_KEY, **HOW, supervisor_allows_no_owner_key=True)
    assert edit.credentials_of(left, OWNER) == (SECOND,)


@pytest.mark.parametrize("kept", [0, 1, 2])
def test_the_same_call_finishes_after_a_stop_partway(kept):
    """The append reached *kept* lines and the file was never written."""
    whole, entries = edit.revoke_principal(_access(), EMPTY, AGENT, **HOW)
    ledger = read_ledger(_file(entries[:kept]), GENESIS)
    again, rest = edit.revoke_principal(_access(), ledger, AGENT, **HOW)
    assert (again, rest) == (whole, entries[kept:])


def test_a_refused_append_leaves_no_new_file(monkeypatch):
    with pytest.raises(AccessFileError, match="Nothing was revoked"):
        edit.revoke_principal(_access(), Ledger((), 0, "damaged"), AGENT, **HOW)
    _access_after, entries = edit.revoke_principal(_access(), EMPTY, AGENT, **HOW)
    # Room for the principal's line, not for its key's.
    monkeypatch.setattr(tombstones, "TOMBSTONES_MAX_BYTES", len(_file(entries)) - 1)
    with pytest.raises(AccessFileError, match="Nothing was revoked"):
        edit.revoke_principal(_access(), EMPTY, AGENT, **HOW)


def test_no_key_is_added_behind_a_fault():
    with pytest.raises(AccessFileError, match="No key was added. damaged"):
        edit.add_credential(_access(), Ledger((), 0, "damaged"), SECOND, _key_row(OWNER, 5))


def test_the_last_owner_key_that_works_is_kept():
    late = (NOW + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with pytest.raises(AccessFileError, match="last owner key"):
        edit.revoke_credential(_access(), EMPTY, OWNER_KEY, **HOW)
    # A second key counts only while it works.
    access = _two_owner_keys(expires_at=late)
    assert OWNER_KEY not in _ids(edit.revoke_credential(access, EMPTY, OWNER_KEY, **HOW)[0])
    with pytest.raises(AccessFileError, match="last owner key"):
        edit.revoke_credential(access, EMPTY, OWNER_KEY, **HOW | {"now": NOW + timedelta(days=1)})
    data, _entries = make_chain({"id": SECOND, "key": 5})
    with pytest.raises(AccessFileError, match="last owner key"):
        edit.revoke_credential(access, read_ledger(data, GENESIS), OWNER_KEY, **HOW)
    # One that no longer works may always go.
    assert edit.revoke_credential(access, EMPTY, SECOND, **HOW | {"now": NOW + timedelta(days=1)})


def test_the_supervisor_route_may_revoke_the_last_owner_key():
    access, (entry,) = edit.revoke_credential(_access(), EMPTY, OWNER_KEY, **HOW, supervisor_allows_no_owner_key=True)
    assert entry.id == OWNER_KEY and edit.credentials_of(access, OWNER) == ()
    assert parse_access(render_access(access)) == access
