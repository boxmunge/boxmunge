# SPDX-License-Identifier: Apache-2.0
"""What a later release may leave in the access files: kept, reported, never in force."""
from __future__ import annotations

import copy
import logging

import pytest
import yaml

from boxmunge.access import edit
from boxmunge.access.ids import AccessFileError
from boxmunge.access.schema import parse_access, render_access, replace
from boxmunge.access.tombstones import GENESIS, next_tombstone, read_ledger
from boxmunge.access.view import AccessView
from tests.access_helpers import (
    AGENT, AGENT_GRANT, AGENT_KEY, BLOG, BOX_GRANT, NOW, OWNER, OWNER_KEY, PAIRING, PLUGIN, PLUGIN_GRANT, SHOP,
    WORKLOAD, changed, credential_row, document_bytes, key_fields, later_chain, make_document, make_id, make_key, make_view,
    parse_document,
)

ODD = {"deep": [1, 2.5, None, {"when": "2026-01-31"}], "on": "yes", "n": 10 ** 30}


def _inert(access):
    return {(row.section, row.key) for row in access.inert}


def _kept(document):
    """The parsed file, after checking that a rewrite keeps every key and value."""
    access = parse_document(document)
    written = yaml.safe_load(render_access(access))
    for section in ("grants", "pairings"):
        written[section].sort(key=lambda row: row["id"])
        document[section].sort(key=lambda row: row["id"])
    assert repr(_sorted(written)) == repr(_sorted(document))
    again = parse_access(render_access(access))
    assert again.inert == access.inert and render_access(again) == render_access(access)
    return access


def _sorted(document):
    """Rows in key order; what is inside a row keeps its own order."""
    return {name: dict(sorted(value.items())) if name in ("projects", "principals", "credentials", "flags") else value
            for name, value in document.items()}


@pytest.mark.parametrize("path, inert", [
    (["projects", "shop"], {("projects", "shop"), ("principals", WORKLOAD), ("grants", AGENT_GRANT),
                            ("grants", PLUGIN_GRANT), ("pairings", PAIRING)}),
    (["principals", AGENT], {("principals", AGENT), ("credentials", AGENT_KEY), ("grants", AGENT_GRANT)}),
    (["principals", PLUGIN], {("principals", PLUGIN), ("grants", PLUGIN_GRANT), ("grants", BOX_GRANT),
                              ("flags", PLUGIN)}),
    (["principals", WORKLOAD], {("principals", WORKLOAD), ("pairings", PAIRING)}),
    (["credentials", AGENT_KEY], {("credentials", AGENT_KEY)}),
    (["grants", 0], {("grants", AGENT_GRANT)}), (["grants", 1], {("grants", PLUGIN_GRANT)}),
    (["flags", PLUGIN], {("flags", PLUGIN)}), (["pairings", 0], {("pairings", PAIRING)}),
    (["pairings", 0, "consumer"], {("pairings", PAIRING)}), (["pairings", 0, "provider"], {("pairings", PAIRING)}),
])
def test_a_row_with_an_unknown_field_is_kept_and_not_in_force(path, inert, caplog):
    with caplog.at_level(logging.DEBUG):
        access = _kept(changed([*path, "colour"], ODD))
    assert caplog.records == []            # every command reads the file: the caller shows the notices
    assert _inert(access) == inert and len(access.notices) == len(inert)
    assert "(`colour`)" in access.notices[0]
    view = AccessView(access, read_ledger(None, GENESIS))
    assert view.credential_refusal(OWNER_KEY, NOW) is None
    in_force = {("grants", grant.id) for id in (AGENT, PLUGIN) for grant in view.grants_for(id, NOW)}
    assert not in_force & inert
    assert view.security_view(PLUGIN) == (("flags", PLUGIN) not in inert)


@pytest.mark.parametrize("path, value, message", [
    (["principals", AGENT, "label"], "", "label must be"), (["credentials", AGENT_KEY, "added_at"], "now", "added_at"),
    (["credentials", AGENT_KEY, "fingerprint"], "SHA256:x", "fingerprint does not match"),
    (["grants", 0, "granted_at"], 5, "granted_at"), (["grants", 0, "preset"], None, "preset"),
    (["grants", 1, "tier"], "Owner", "tier must be"), (["pairings", 0, "events"], "yes", "events must be"),
    (["projects", "shop", "id"], "shop", "projects.shop.id"), (["flags", PLUGIN, "security_view"], 1, "true or false"),
])
def test_a_wrong_value_in_a_known_field_is_still_refused(path, value, message):
    document = changed(path, value)
    row = document
    for step in path[:-1]:
        row = row[step]
    row["colour"] = "red"
    with pytest.raises(AccessFileError, match=message):
        parse_document(document)


def test_an_unknown_principal_type_takes_its_keys_and_grants_with_it():
    document = make_document()
    document["principals"][AGENT] = {"type": "operator", "team": ODD}
    document["grants"][0] = {"id": AGENT_GRANT, "principal": AGENT, "over": ["shop", "blog"]}
    access = _kept(document)
    assert _inert(access) == {("principals", AGENT), ("credentials", AGENT_KEY), ("grants", AGENT_GRANT)}
    view = AccessView(access, read_ledger(None, GENESIS))
    # Refused by name, never a project key that merely has no grants.
    refusal = view.credential_refusal(AGENT_KEY, NOW)
    assert view.credential_for_key(make_key(2).fingerprint) == AGENT_KEY
    assert f"{AGENT_KEY} is enrolled but not in force: it belongs to {AGENT}" in refusal
    assert view.grants_for(AGENT, NOW) == ()


def test_an_unknown_preset_or_grant_shape_is_kept_and_not_in_force():
    access = _kept(changed(["grants", 0, "preset"], "admin"))
    assert access.notices == (f"grants: {AGENT_GRANT} is kept but not in force: this release does not know preset "
                              "`admin`",)
    for row in ({"preset": "admin", "colour": 1}, {"preset": "maintain", "approvals": "confirm"}, {"over": ["shop"]}):
        document = make_document()
        document["grants"][0] = {"id": AGENT_GRANT, "principal": AGENT} | row
        assert _inert(_kept(document)) == {("grants", AGENT_GRANT)}


LATER_TYPES = ["ssh-ed448", "ssh-mldsa44-ed25519@openssh.com", "ecdsa-sha2-nistp777", "sk-ssh-ed448@openssh.com"]
MALFORMED = ["", " ", "Uppercase", "two words", "a" * 41, "new\nline", "caf\u00e9", "-dash", 5, True, ["x"], {}]


@pytest.mark.parametrize("path, value, what", [
    (["principals", AGENT, "type"], "operator", "principal type `operator`"),
    (["grants", 0, "preset"], "admin", "preset `admin`"), (["grants", 1, "tier"], "audit-only", "tier `audit-only`"),
    (["grants", 1, "reads"], ["logs", "backups"], "read `backups`"), (["grants", 1, "approvals"], "never", "approvals `never`"),
])
def test_an_unknown_value_makes_its_row_inert(path, value, what):
    access = _kept(changed(path, value))
    assert f"is kept but not in force: this release does not know {what}" in access.notices[0]
    row = make_document()[path[0]][path[1]]
    assert (path[0], row.get("id", path[1])) in _inert(access)
    view = AccessView(access, read_ledger(None, GENESIS))
    assert view.credential_refusal(OWNER_KEY, NOW) is None
    in_force = {grant.id for id in (AGENT, PLUGIN) for grant in view.grants_for(id, NOW)}
    assert not in_force & {key for _section, key in _inert(access)} and in_force


@pytest.mark.parametrize("path", [
    ["principals", AGENT, "type"], ["credentials", AGENT_KEY, "kind"], ["credentials", OWNER_KEY, "kind"],
    ["grants", 0, "preset"], ["grants", 1, "tier"], ["grants", 1, "reads"], ["grants", 1, "approvals"]])
@pytest.mark.parametrize("value", MALFORMED)
def test_a_value_no_release_would_write_is_an_error(path, value):
    with pytest.raises(AccessFileError, match=path[-1]):
        parse_document(changed(path, [value] if path[-1] == "reads" else value))


def _later_key(id, holder, kind="ssh-ed448", **fields):
    row = credential_row(holder, 2, kind=kind, public_key=f"{kind} AAAA+/=", fingerprint="SHA3:later form")
    return changed(["credentials", id], row | fields)


@pytest.mark.parametrize("kind", LATER_TYPES)
@pytest.mark.parametrize("principal", [AGENT, OWNER])
def test_a_key_of_an_unknown_type_is_inert_whoever_holds_it(kind, principal):
    access = _kept(_later_key(AGENT_KEY, principal, kind))
    assert _inert(access) == {("credentials", AGENT_KEY)}
    view = AccessView(access, read_ledger(None, GENESIS))
    assert view.credential_for_key("SHA3:later form") == AGENT_KEY
    assert f"does not know key type `{kind}`" in view.credential_refusal(AGENT_KEY, NOW)
    assert view.credential_refusal(OWNER_KEY, NOW) is None


@pytest.mark.parametrize("kind", ["ssh-", "rsa", "sk-ssh-ed448", "ssh-ed448@example.com", "ecdsa-nistp256", "SSH-ED448"])
def test_a_key_type_of_no_known_form_is_an_error(kind):
    with pytest.raises(AccessFileError, match="kind must be"):
        parse_document(_later_key(AGENT_KEY, AGENT, kind))


@pytest.mark.parametrize("principal", [AGENT, OWNER])
@pytest.mark.parametrize("fields, message", [
    ({"public_key": "ssh-ed25519 AAAA"}, "kind does not match"), ({"expires_at": "soon"}, "expires_at"),
    ({"fingerprint": "SHA256:short"}, "fingerprint does not match"), ({"fingerprint": "a\nb"}, "fingerprint must be"),
    ({"fingerprint": "x" * 501}, "fingerprint must be"), ({"principal": "xx_1"}, "principal must be"),
])
def test_the_rest_of_a_key_of_an_unknown_type_is_still_checked(principal, fields, message):
    with pytest.raises(AccessFileError, match=message):
        parse_document(_later_key(AGENT_KEY, principal, **fields))


def test_only_the_key_type_of_an_owner_row_may_be_unknown():
    with pytest.raises(AccessFileError, match="Unknown field"):
        parse_document(_later_key(AGENT_KEY, OWNER, colour="red"))
    with pytest.raises(AccessFileError, match="fingerprint does not match"):
        parse_document(changed(["credentials", OWNER_KEY, "fingerprint"], "SHA3:later form"))
    with pytest.raises(AccessFileError, match="of type owner"):
        parse_document(changed(["principals", OWNER, "type"], "operator"))


def test_a_key_is_taken_whatever_form_its_fingerprint_has():
    document = changed(["credentials", AGENT_KEY, "colour"], 1)
    document["credentials"][AGENT_KEY]["fingerprint"] = "SHA3:later form"
    assert _inert(_kept(document)) == {("credentials", AGENT_KEY)}
    document["credentials"][make_id("cr", 7)] = credential_row(OWNER, 2)
    with pytest.raises(AccessFileError, match="credentials has public_key .* twice"):
        parse_document(document)


def test_a_row_that_names_nothing_in_the_file_is_still_refused():
    for path in (["credentials", AGENT_KEY, "principal"], ["grants", 0, "principal"]):
        with pytest.raises(AccessFileError, match="principal"):
            parse_document(changed(path, make_id("pr", 9)))


def test_the_key_and_ids_of_an_inert_row_stay_taken():
    document = changed(["principals", AGENT, "type"], "operator")
    document["credentials"][make_id("cr", 7)] = credential_row(OWNER, 2)
    with pytest.raises(AccessFileError, match="credentials has fingerprint .* twice"):
        parse_document(document)
    document = changed(["grants", 0, "colour"], 1)
    document["grants"][1]["id"] = AGENT_GRANT
    with pytest.raises(AccessFileError, match="grants has id .* twice"):
        parse_document(document)
    document = changed(["projects", "shop", "colour"], 1)
    document["projects"]["blog"]["id"] = SHOP
    with pytest.raises(AccessFileError, match="projects has id .* twice"):
        parse_document(document)


@pytest.mark.parametrize("first, second, name", [
    (["projects", "shop"], ["projects", "blog"], "id"),
    (["credentials", AGENT_KEY], ["credentials", make_id("cr", 7)], "fingerprint"),
    (["credentials", AGENT_KEY], ["credentials", make_id("cr", 7)], "public_key"),
    (["grants", 0], ["grants", 1], "id"), (["pairings", 0], ["pairings", 1], "id")])
def test_two_rows_that_are_not_in_force_may_share_a_value(first, second, name):
    document = make_document()
    document["credentials"][make_id("cr", 7)] = credential_row(AGENT, 7)
    document["pairings"].append(copy.deepcopy(document["pairings"][0]) | {"id": make_id("pa", 7)})
    rows = [document[section][key] for section, key in (first, second)]
    if first[0] == "credentials":
        rows[0] |= {"kind": "ssh-ed448", "public_key": "ssh-ed448 AAAA", "fingerprint": "SHA3:one"}
        rows[1] |= {"kind": "ssh-ed448", "public_key": "ssh-ed448 BBBB", "fingerprint": "SHA3:two"}
    rows[0]["colour"] = rows[1]["colour"] = 1
    rows[1][name] = rows[0][name]
    access = _kept(document)
    assert any("not in force have the same " + name in notice for notice in access.notices)
    if first[0] != "credentials":
        del rows[1]["colour"]
        with pytest.raises(AccessFileError, match=f"{first[0]} has {name} .* twice"):
            parse_document(document)


def test_rows_that_share_an_id_are_revoked_together():
    document = make_document()
    for grant in document["grants"][:2]:
        grant |= {"id": AGENT_GRANT, "colour": 1}
    access, entries = edit.revoke_project(parse_document(document), read_ledger(None, GENESIS), SHOP, by=OWNER,
                                          reason="ended", now=NOW)
    assert [entry.id for entry in entries] == [SHOP, AGENT_GRANT]
    assert not any(row.key == AGENT_GRANT for row in access.inert)


def test_an_inert_row_that_would_change_is_not_written():
    access = parse_document(changed(["grants", 0, "colour"], 1))
    row = access.inert[0]
    for raw in (dict(row.raw) | {"colour": (1, 2)}, dict(row.raw) | {"colour": object()},
                {name: value for name, value in row.raw.items() if name != "colour"}):
        with pytest.raises(AccessFileError, match="cannot be written"):
            render_access(replace(access, inert=(replace(row, raw=raw),)))
    ordered = document_bytes(make_document()).replace(b"tier: manage", b"tier: manage\n  steps: !!omap [a: 1]")
    with pytest.raises(AccessFileError, match="cannot be written"):
        render_access(parse_access(ordered))


# --- tombstones -------------------------------------------------------------

def test_an_unknown_kind_revokes_by_its_id_and_by_its_fingerprint():
    data, head = later_chain({"kind": "device", "id": AGENT_KEY, "colour": ODD})
    view = make_view(data, head)
    assert view.ledger.fault is None and view.ledger.entries[0].line == data
    assert f"{AGENT_KEY} was revoked" in view.credential_refusal(AGENT_KEY, NOW)
    data, head = later_chain({"kind": "device", "id": "dv_1", "fingerprint": make_key(2).fingerprint})
    assert "this key was revoked" in make_view(data, head).credential_refusal(AGENT_KEY, NOW)
    data, head = later_chain({"kind": "device", "id": BLOG})
    assert make_view(data, head).project_name(BLOG) is None


@pytest.mark.parametrize("fields", [{"colour": ODD}, {"extra": {"a": 1}}, {"fingerprint": None}, {"fingerprint": [1]},
                                    {"by": "svc:portal"}])
def test_fields_a_later_release_added_are_kept_in_the_chain(fields):
    data, head = later_chain({"id": PLUGIN_GRANT} | fields, {})
    ledger = read_ledger(data, head)
    assert ledger.fault is None and b"".join(entry.line for entry in ledger.entries) == data
    assert [grant.id for grant in make_view(data, head).grants_for(PLUGIN, NOW)] == [BOX_GRANT]
    after = next_tombstone(ledger, kind="grant", id=AGENT_GRANT, by=OWNER, reason="x", revoked_at=NOW)
    assert read_ledger(data + after.line, after.hash).fault is None


@pytest.mark.parametrize("fields", [{"id": 5}, {"kind": ""}, {"revoked_at": "now"}, {"by": "root"}, {"reason": None},
                                    {"kind": "credential", "id": AGENT_KEY},
                                    {"kind": "credential", "id": AGENT_KEY} | key_fields(2) | {"fingerprint": "a\nb"},
                                    {"kind": "credential", "id": AGENT_KEY} | key_fields(2) | {"fingerprint": "x" * 501},
                                    {"kind": "credential", "id": AGENT_KEY} | key_fields(2) | {"public_key": " "},
                                    {"kind": "grant", "id": "dv_1"}])
def test_a_wrong_value_that_every_line_has_is_a_fault(fields):
    data, head = later_chain(fields)
    assert "corrupt at line 1" in read_ledger(data, head).fault


def test_this_release_writes_only_the_kinds_and_services_it_knows():
    ledger = read_ledger(None, GENESIS)
    with pytest.raises(ValueError, match="kind must be"):
        next_tombstone(ledger, kind="device", id="dv_1", by=OWNER, reason="x", revoked_at=NOW)
    with pytest.raises(ValueError, match="by must be"):
        next_tombstone(ledger, kind="grant", id=AGENT_GRANT, by="svc:portal", reason="x", revoked_at=NOW)
