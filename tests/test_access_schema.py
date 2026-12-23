# SPDX-License-Identifier: Apache-2.0
"""The access file and its tombstones: what parses, what is written, what is in force."""
from __future__ import annotations

import base64
import copy
import json
import logging
from datetime import date, datetime, timedelta, timezone

import pytest
import yaml

from boxmunge.access import ids, schema, tombstones
from boxmunge.access.ids import AccessFileError, parse_public_key
from boxmunge.access.presets import ACTION_SCOPES, CLASSES, PRESETS, UPLOAD
from boxmunge.access.schema import AccessView, parse_access, render_access
from boxmunge.access.tombstones import GENESIS, next_tombstone, read_ledger

NOW = datetime(2026, 6, 1, 12, tzinfo=timezone.utc)
T = "2026-01-31T09:00:00Z"


def _i(prefix, n):
    return f"{prefix}_01jf{n:022d}"


OWNER, AGENT, PLUGIN, WORKLOAD = (_i("pr", n) for n in range(1, 5))
SHOP, BLOG = _i("pj", 1), _i("pj", 2)
OWNER_KEY, AGENT_KEY = _i("cr", 1), _i("cr", 2)
AGENT_GRANT, PLUGIN_GRANT, BOX_GRANT = (_i("gr", n) for n in range(1, 4))
PAIRING = _i("pa", 1)


def _key(n):
    parts = (b"ssh-ed25519", bytes([n]) * 32)
    return parse_public_key("ssh-ed25519", base64.b64encode(
        b"".join(len(part).to_bytes(4, "big") + part for part in parts)).decode())


def _credential(principal, n, **fields):
    key = _key(n)
    return {"principal": principal, "kind": key.kind, "fingerprint": key.fingerprint, "public_key": key.line,
            "label": "laptop", "added_at": T, "expires_at": None, "origin": "test", "reinstates": None} | fields


def _document():
    return {
        "version": 2, "owner": OWNER,
        "projects": {"shop": {"id": SHOP, "enrolled_at": T, "origin": "upgrade 0.14.1"},
                     "blog": {"id": BLOG, "enrolled_at": T, "origin": "project-add"}},
        "principals": {
            OWNER: {"type": "owner", "label": "owner", "created_at": T},
            AGENT: {"type": "project-agent", "label": "ci agent", "created_at": T, "issued_by": OWNER,
                    "receipt": _i("ap", 1)},
            PLUGIN: {"type": "plugin", "label": "starter", "plugin": "starter", "install_nonce": None},
            WORKLOAD: {"type": "project-workload", "label": "shop app", "created_at": T, "project": SHOP}},
        "credentials": {OWNER_KEY: _credential(OWNER, 1), AGENT_KEY: _credential(AGENT, 2)},
        "grants": [
            {"id": AGENT_GRANT, "principal": AGENT, "project": SHOP, "preset": "maintain", "granted_at": T,
             "granted_by": OWNER, "receipt": None, "expires_at": None},
            {"id": PLUGIN_GRANT, "principal": PLUGIN, "project": SHOP, "tier": None, "reads": ["logs"],
             "origin": "owner", "approvals": "confirm"},
            {"id": BOX_GRANT, "principal": PLUGIN, "project": "*", "tier": "manage", "reads": [],
             "origin": "owner", "approvals": "confirm"}],
        "flags": {PLUGIN: {"security_view": True}},
        "pairings": [{"id": PAIRING, "consumer": {"project": SHOP, "principal": WORKLOAD},
                      "provider": {"project": BLOG}, "data": ["orders_summary"], "events": False,
                      "approved_by": OWNER, "receipt": _i("ap", 2), "created_at": T, "expires_at": None}],
        "tombstones": {"file": "access-tombstones", "head": GENESIS}}


class _NoAliases(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True


def _bytes(document):
    text = yaml.dump(document, Dumper=_NoAliases, sort_keys=False)
    return text.encode()


def _parse(document):
    return parse_access(_bytes(document))


def _changed(path, value):
    document = _document()
    *parents, last = path
    target = document
    for step in parents:
        target = target[step]
    if value is DELETE:
        del target[last]
    else:
        target[last] = value
    return document


DELETE = object()


# --- the file ---------------------------------------------------------------

def test_the_file_round_trips():
    access = _parse(_document())
    data = render_access(access)
    assert parse_access(data) == access and render_access(parse_access(data)) == data
    assert yaml.safe_load(data) == _document()
    assert access.notices == ()


def test_a_v1_or_missing_version_is_refused():
    for value in (1, 3, "2", 2.0, True, DELETE):
        with pytest.raises(AccessFileError, match="version must be 2"):
            _parse(_changed(["version"], value))


@pytest.mark.parametrize("name", ["owner", "projects", "principals", "credentials", "grants", "flags", "pairings",
                                  "tombstones"])
def test_every_section_is_required(name):
    with pytest.raises(AccessFileError, match=f"Missing required section {name}"):
        _parse(_changed([name], DELETE))
    if name not in ("owner", "tombstones"):
        with pytest.raises(AccessFileError, match=name):
            _parse(_changed([name], None))


ROWS = [
    (["projects", "shop"], "projects.shop"), (["principals", OWNER], f"principals.{OWNER}"),
    (["principals", AGENT], f"principals.{AGENT}"), (["principals", PLUGIN], f"principals.{PLUGIN}"),
    (["principals", WORKLOAD], f"principals.{WORKLOAD}"), (["credentials", AGENT_KEY], f"credentials.{AGENT_KEY}"),
    (["grants", 0], "grants[0]"), (["grants", 1], "grants[1]"), (["flags", PLUGIN], f"flags.{PLUGIN}"),
    (["pairings", 0], "pairings[0]"), (["pairings", 0, "consumer"], "pairings[0].consumer"),
    (["pairings", 0, "provider"], "pairings[0].provider"), (["tombstones"], "tombstones")]


@pytest.mark.parametrize("path, named", ROWS)
def test_an_unknown_or_missing_field_in_a_row_is_refused_by_name(path, named):
    with pytest.raises(AccessFileError) as refused:
        _parse(_changed([*path, "colour"], "red"))
    # A long field name is shortened for display; its start still says where.
    assert "Unknown field `" + f"{named}.colour"[:61] in str(refused.value)
    row = _document()
    for step in path:
        row = row[step]
    for name in set(row) - {"type", "approvals"}:
        with pytest.raises(AccessFileError, match=name):
            _parse(_changed([*path, name], DELETE))


@pytest.mark.parametrize("path, value, message", [
    (["owner"], AGENT, "owner must name a principal in this file of type owner"),
    (["owner"], OWNER.upper(), "owner must be a principal id"),
    (["projects", "shop", "id"], BLOG, "projects has id"),
    (["projects", "shop", "id"], SHOP.upper(), "projects.shop.id"),
    (["projects", "Bad Name"], {"id": _i("pj", 9), "enrolled_at": T, "origin": "x"}, "Invalid project name"),
    (["projects", "shop", "enrolled_at"], datetime(2026, 1, 1), "projects.shop.enrolled_at must be a quoted"),
    (["principals", "someone"], {}, "principals key someone"),
    (["principals", _i("pr", 8)], {"type": "owner", "label": "two", "created_at": T}, "exactly one owner"),
    (["principals", _i("pr", 8)], {"type": "plugin", "label": "x", "plugin": "starter", "install_nonce": None},
     "principals has plugin starter twice"),
    (["principals", AGENT, "type"], "operator", "type must be owner or project-agent"),
    (["principals", AGENT, "type"], ["owner"], "type must be owner or project-agent"),
    (["principals", AGENT, "label"], "two\nlines", "label must be one printable line"),
    (["principals", PLUGIN, "plugin"], 5, "plugin: Invalid"),
    (["principals", PLUGIN, "install_nonce"], "A" * 32, "install_nonce must be 32"),
    (["principals", WORKLOAD, "project"], _i("pj", 9), "project that is not enrolled"),
    (["credentials", AGENT_KEY, "principal"], PLUGIN, "principal must name a principal in this file of type owner or project-agent"),
    (["credentials", AGENT_KEY, "principal"], _i("pr", 9), "of type owner or project-agent"),
    (["credentials", AGENT_KEY, "kind"], "ssh-rsa", "kind does not match"),
    (["credentials", AGENT_KEY, "fingerprint"], _key(1).fingerprint, "fingerprint does not match"),
    (["credentials", AGENT_KEY, "public_key"], _key(2).line + " me@host", "not a valid ssh-ed25519"),
    (["credentials", AGENT_KEY], _credential(AGENT, 1), "credentials has fingerprint"),
    (["credentials", AGENT_KEY, "reinstates"], "sha256:short", "reinstates must be sha256"),
    (["grants", 0, "principal"], OWNER, "must be a project-agent or plugin principal"),
    (["grants", 0, "principal"], WORKLOAD, "must be a project-agent or plugin principal"),
    (["grants", 0, "project"], "*", r"grants\[0\].project must be a project id"),
    (["grants", 0, "project"], _i("pj", 9), "not enrolled"),
    (["grants", 0, "preset"], "admin", "preset must be observe or maintain"),
    (["grants", 0, "expires_at"], "soon", "expires_at must be a quoted UTC time"),
    (["grants", 1, "id"], AGENT_GRANT, "grants has id"),
    (["grants", 1, "tier"], "owner", "tier must be observe or operate or manage"),
    (["grants", 1, "reads"], [], "tier may be null only when reads"),
    (["grants", 1, "reads"], ["logs", "logs"], "must not repeat"),
    (["grants", 1, "reads"], ["backups"], r"reads\[0\] must be logs or security"),
    (["grants", 1, "reads"], [["logs"]], r"reads\[0\] must be logs or security"),
    (["grants", 2, "reads"], ["logs"], "reads must be empty on project"),
    (["grants", 1, "approvals"], "never", r"grants\[1\].approvals must be confirm or envelope"),
    (["grants", 1, "approvals"], None, r"grants\[1\].approvals must be confirm or envelope"),
    (["flags", AGENT], {"security_view": True}, "of type plugin"),
    (["flags", PLUGIN, "security_view"], 1, "must be true or false"),
    (["tombstones", "file"], "/elsewhere", "tombstones.file must be access-tombstones"),
    (["tombstones", "head"], None, "tombstones.head must be sha256"),
])
def test_a_wrong_value_is_refused_by_name(path, value, message):
    with pytest.raises(AccessFileError, match=message):
        _parse(_changed(path, value))


def test_two_grants_for_one_principal_and_project_are_refused():
    document = _document()
    document["grants"].append(document["grants"][1] | {"id": _i("gr", 9)})
    with pytest.raises(AccessFileError, match="grants has principal"):
        _parse(document)


@pytest.mark.parametrize("path, value, message", [
    (["consumer", "project"], BLOG, "belongs to another project"),
    (["consumer", "principal"], AGENT, "of type project-workload"),
    (["provider", "project"], SHOP, "two different projects"),
    (["provider", "project"], "*", "provider.project must be a project id"),
    (["provider", "project"], _i("pj", 9), "not enrolled"),
    (["data"], [], "must share data or events"), (["data"], "*", "data must be a list"),
    (["data"], ["*"], r"data\[0\] must name one"), (["data"], ["a", "a"], "must not repeat"),
    (["data"], ["orders-summary"], r"data\[0\] must name one data endpoint: .*underscores"),
    (["events"], "yes", "events must be true or false"), (["receipt"], None, "receipt must be a receipt id"),
    (["approved_by"], "svc:gate", "approved_by must be a principal id"), (["id"], "x", "id must be a pairing id"),
])
def test_a_wrong_pairing_is_refused(path, value, message):
    with pytest.raises(AccessFileError, match=message):
        _parse(_changed(["pairings", 0, *path], value))


@pytest.mark.parametrize("text, message", [
    (b"", "must be a mapping"), (b"[]", "must be a mapping"), (b"a: [", "is not valid"), (b"\xff\xfe", "is not valid"),
    (b"a: 1\na: 2\n", "`a` appears twice"), (b"x: {b: 1, b: 2}", "`b` appears twice"),
    (b"a: &x [1]\nb: *x\n", "aliases"), (b"a: {<<: {b: 1}}", "merge keys"), (b"? [a]\n: 1", "is not valid"),
    (b"a: 2026-99-99", "is not valid"), (b"a: !!python/name:os.system x", "is not valid"),
    (b"a: 1\n---\nb: 2\n", "is not valid"), (b"a: " + b"[" * 60_000, "nested too deeply|is not valid"),
    (b"a: " + b"9" * 5000, "is not valid"),
])
def test_text_that_is_not_one_plain_mapping_is_refused(text, message):
    with pytest.raises(AccessFileError, match=message):
        parse_access(text)


def test_the_size_cap_holds_on_read_and_on_write():
    data = _bytes(_document())
    padded = data + b"#" * (schema.ACCESS_MAX_BYTES - len(data))
    assert parse_access(padded)
    with pytest.raises(AccessFileError, match="over 262144 bytes"):
        parse_access(padded + b"#")
    access = _parse(_document())
    with pytest.raises(AccessFileError, match="over 262144 bytes"):
        render_access(schema.replace(access, extra={"groups": "x" * schema.ACCESS_MAX_BYTES}))


def test_unknown_top_level_keys_survive_a_write_with_value_and_type():
    text = _bytes(_document()) + b"""
groups: {ops: {members: [a, {deep: [1, 2.5, null]}], id: 007}}
stamp: 2026-01-31T09:00:00Z
local: 2026-01-31 09:00:00.123456
offset: 2026-01-31T09:00:00+02:00
day: 2026-01-31
large: 123456789012345678901234567890
words: ["yes", "no", "null", "1e3", "0x10", "2026-01-31", "~", "1:20", " pad ", "", "two\\nlines", "caf\\u00e9"]
truth: [yes, off, true, ~, .inf, .nan, -0.0, 1e+3, 0x10, 1:20]
raw: !!binary aGVsbG8=
many: !!set {a, b}
12: number
true: flag
folded: >
  some folded
  text
"""
    first = parse_access(text)
    kept = dict(first.extra)
    assert kept["large"] == 123456789012345678901234567890 and kept["day"] == date(2026, 1, 31)
    assert kept["words"][0] == "yes" and kept["truth"][0] is True and kept["many"] == {"a", "b"}
    assert kept["stamp"].tzinfo and kept["local"].tzinfo is None
    again = parse_access(render_access(first))
    written = dict(again.extra)
    assert written.pop("many") == kept.pop("many")
    assert repr(written) == repr(kept)            # repr shows order, type, NaN and time zone
    assert render_access(again) == render_access(first)


def test_a_value_that_would_change_is_not_written():
    ordered = parse_access(_bytes(_document()) + b"steps: !!omap [a: 1]\n")
    with pytest.raises(AccessFileError, match="cannot be written"):
        render_access(ordered)
    access = _parse(_document())
    for extra in ({"owner": AGENT}, {"x": object()}, {"x": (1, 2)}):
        with pytest.raises(AccessFileError, match="cannot be written"):
            render_access(schema.replace(access, extra=extra))
    with pytest.raises(AccessFileError, match="owner"):
        render_access(schema.replace(access, owner=AGENT))


# --- approvals --------------------------------------------------------------

def test_approvals_defaults_to_confirm_and_is_written():
    access = _parse(_changed(["grants", 1, "approvals"], DELETE))
    assert access.grants[1].approvals == "confirm"
    assert yaml.safe_load(render_access(access))["grants"][1]["approvals"] == "confirm"


def test_envelope_is_kept_noticed_and_behaves_as_confirm(caplog):
    with caplog.at_level(logging.WARNING, logger="boxmunge"):
        access = _parse(_changed(["grants", 1, "approvals"], "envelope"))
    notice = f"{PLUGIN_GRANT}: approvals: envelope needs 0.14.4; treated as confirm until then"
    assert access.notices == (notice,) and notice in caplog.text
    assert access.grants[1].effective_approvals == "confirm"
    assert yaml.safe_load(render_access(access))["grants"][1]["approvals"] == "envelope"


@pytest.mark.parametrize("preset", ["observe", "maintain"])
def test_approvals_on_a_project_key_grant_is_refused(preset):
    document = _changed(["grants", 0, "preset"], preset)
    document["grants"][0]["approvals"] = "confirm"
    with pytest.raises(AccessFileError, match=r"Unknown field `grants\[0\].approvals`"):
        _parse(document)


# --- tombstones -------------------------------------------------------------

def _revoke(ledger, kind="credential", id=AGENT_KEY, key=2, by=OWNER, reason="lost laptop"):
    return next_tombstone(ledger, kind=kind, id=id, by=by, reason=reason, revoked_at=NOW,
                          fingerprint=_key(key).fingerprint if kind == "credential" else None)


def _chain(*revocations):
    """(file bytes, the entries) for revocations given as _revoke arguments."""
    data = b""
    for revocation in revocations:
        data += _revoke(read_ledger(data or None, GENESIS), **revocation).line
    return data, read_ledger(data or None, GENESIS).entries


THREE = ({}, {"kind": "grant", "id": PLUGIN_GRANT}, {"kind": "project", "id": BLOG, "by": "svc:gate"})


def _view(data, head, document=None, **options):
    document = document or _document()
    document["tombstones"]["head"] = head
    return AccessView(_parse(document), read_ledger(data, head, **options))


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
    data, entries = _chain(*THREE)
    lines = [json.loads(line) for line in data.splitlines()]
    assert [line["seq"] for line in lines] == [1, 2, 3]
    assert lines[0] == {"seq": 1, "kind": "credential", "id": AGENT_KEY, "fingerprint": _key(2).fingerprint,
                        "revoked_at": "2026-06-01T12:00:00Z", "by": OWNER, "reason": "lost laptop",
                        "prev": GENESIS, "hash": entries[0].hash}
    assert "fingerprint" not in lines[1] and lines[1]["prev"] == lines[0]["hash"]


def test_missing_file_with_a_genesis_head_means_nothing_was_revoked():
    view = _view(None, GENESIS)
    assert view.ledger.fault is None and view.ledger.head == GENESIS
    assert view.credential_refusal(AGENT_KEY, NOW) is None
    assert [grant.id for grant in view.grants_for(AGENT, NOW)] == [AGENT_GRANT]
    assert len(view.grants_for(PLUGIN, NOW)) == 2 and view.security_view(PLUGIN)
    assert view.pairing_refusal(view.access.pairings[0], NOW) is None
    assert read_ledger(b"", GENESIS).fault is None


def test_file_and_head_that_agree():
    data, entries = _chain(*THREE)
    view = _view(data, entries[-1].hash)
    assert (view.ledger.fault, view.ledger.pending) == (None, 0)
    assert "lost laptop" in view.credential_refusal(AGENT_KEY, NOW)
    assert [grant.id for grant in view.grants_for(PLUGIN, NOW)] == [BOX_GRANT]
    assert view.project_name(BLOG) is None and view.project_name(SHOP) == "shop"
    assert BLOG in view.pairing_refusal(view.access.pairings[0], NOW)


@pytest.mark.parametrize("known", [0, 1, 2])
def test_file_ahead_of_the_head_is_accepted_and_every_entry_applies(known):
    data, entries = _chain(*THREE)
    view = _view(data, [GENESIS, *(entry.hash for entry in entries)][known])
    assert (view.ledger.fault, view.ledger.pending) == (None, 3 - known)
    assert view.ledger.head == entries[-1].hash
    assert "revoked" in view.credential_refusal(AGENT_KEY, NOW) and view.project_name(BLOG) is None


@pytest.mark.parametrize("head_known", [False, True])
def test_unreadable_file_fails_closed(head_known):
    data, entries = _chain(*THREE)
    head = entries[-1].hash if head_known else GENESIS
    _assert_closed(_view(None, head, unreadable="Permission denied"), tombstones.TOMBSTONES_FILE, "Permission denied")


def test_missing_file_with_a_later_head_fails_closed():
    _data, entries = _chain(*THREE)
    _assert_closed(_view(None, entries[-1].hash), tombstones.TOMBSTONES_FILE, "is missing")


@pytest.mark.parametrize("cut", [0, 1, 2])
def test_a_chain_shorter_than_the_head_fails_closed(cut):
    data, entries = _chain({"kind": "grant", "id": PLUGIN_GRANT}, *THREE[2:], {"kind": "grant", "id": BOX_GRANT})
    short = b"".join(data.splitlines(keepends=True)[:cut])
    _assert_closed(_view(short, entries[-1].hash), ids.ACCESS_FILE, tombstones.TOMBSTONES_FILE, "do not match")


def test_a_head_from_another_chain_fails_closed():
    data, _entries = _chain({"kind": "grant", "id": PLUGIN_GRANT})
    _assert_closed(_view(data, "sha256:" + "a" * 64), ids.ACCESS_FILE, tombstones.TOMBSTONES_FILE)


def _edited(line, **fields):
    return json.dumps(json.loads(line) | fields, sort_keys=True, separators=(",", ":")).encode() + b"\n"


@pytest.mark.parametrize("damage", [
    lambda a, b, c: a + _edited(b, reason="other") + c, lambda a, b, c: a + c, lambda a, b, c: a + c + b,
    lambda a, b, c: a + b"\n" + b + c, lambda a, b, c: a + b"not json\n", lambda a, b, c: a + b"[]\n",
    lambda a, b, c: a + b + c[:-1], lambda a, b, c: a + b[:20], lambda a, b, c: a + b.replace(b",", b", ") + c,
    lambda a, b, c: a + b"\xff\n", lambda a, b, c: a + _edited(b, extra=1), lambda a, b, c: a + b"[" * 60_000,
    lambda a, b, c: a + b.replace(b"\n", b"\r\n") + c, lambda a, b, c: a + _edited(b, hash=5),
])
@pytest.mark.parametrize("recorded", [0, 1, 3])
def test_corrupt_file_fails_closed_and_keeps_what_verified(damage, recorded):
    data, entries = _chain({"kind": "project", "id": BLOG}, *THREE[1:2], {"kind": "grant", "id": BOX_GRANT})
    lines = data.splitlines(keepends=True)
    view = _view(damage(*lines), [GENESIS, *(entry.hash for entry in entries)][recorded])
    _assert_closed(view, tombstones.TOMBSTONES_FILE, "corrupt at line")
    assert view.project_name(BLOG) is None        # line 1 verified, so it applies


def test_an_oversized_file_fails_closed():
    _assert_closed(_view(b"\n" * (tombstones.TOMBSTONES_MAX_BYTES + 1), GENESIS), tombstones.TOMBSTONES_FILE, "is over")


@pytest.mark.parametrize("options, message", [
    ({"kind": "request", "id": _i("rq", 1)}, "kind must be"), ({"id": AGENT_KEY.upper()}, "id must be"),
    ({"kind": "grant", "id": AGENT_KEY}, "id must be a grant id"), ({"by": "root"}, "by must be"),
    ({"reason": " "}, "reason must be"), ({"reason": "a\nb"}, "reason must be"),
])
def test_a_wrong_revocation_is_refused(options, message):
    with pytest.raises(ValueError, match=message):
        _revoke(read_ledger(None, GENESIS), **options)


def test_a_fingerprint_belongs_to_a_credential_only():
    ledger = read_ledger(None, GENESIS)
    common = {"by": OWNER, "reason": "x", "revoked_at": NOW}
    with pytest.raises(ValueError, match="fingerprint"):
        next_tombstone(ledger, kind="credential", id=AGENT_KEY, **common)
    with pytest.raises(ValueError, match="fingerprint"):
        next_tombstone(ledger, kind="grant", id=AGENT_GRANT, fingerprint=_key(2).fingerprint, **common)


def test_nothing_is_added_twice_or_behind_a_fault():
    data, entries = _chain({})
    with pytest.raises(AccessFileError, match="already revoked"):
        _revoke(read_ledger(data, entries[0].hash))
    with pytest.raises(AccessFileError, match="Nothing was revoked"):
        _revoke(read_ledger(None, entries[0].hash), kind="grant", id=AGENT_GRANT)


@pytest.mark.parametrize("kind, id", [("credential", AGENT_KEY), ("principal", AGENT)])
def test_a_revoked_key_or_principal_is_refused(kind, id):
    data, entries = _chain({"kind": kind, "id": id})
    assert f"{id} was revoked at 2026-06-01" in _view(data, entries[-1].hash).credential_refusal(AGENT_KEY, NOW)


@pytest.mark.parametrize("kind, id", [("grant", AGENT_GRANT), ("principal", AGENT), ("project", SHOP)])
def test_a_grant_ends_with_itself_its_principal_or_its_project(kind, id):
    data, entries = _chain({"kind": kind, "id": id})
    assert _view(data, entries[-1].hash).grants_for(AGENT, NOW) == ()


def test_a_revoked_owner_key_stays_revoked_even_behind_a_fault():
    data, _entries = _chain({"id": OWNER_KEY, "key": 1})
    for head in (GENESIS, "sha256:" + "a" * 64):
        assert "was revoked" in _view(data, head).credential_refusal(OWNER_KEY, NOW)


def test_a_revoked_key_under_a_new_id_is_refused():
    data, entries = _chain({"id": _i("cr", 9)})
    assert "this key was revoked" in _view(data, entries[0].hash).credential_refusal(AGENT_KEY, NOW)


# --- reinstating ------------------------------------------------------------

NEW_KEY = _i("cr", 3)


def _reinstated(hash, principal=AGENT, key=2, replaces=AGENT_KEY):
    document = _document()
    del document["credentials"][replaces]
    document["credentials"][NEW_KEY] = _credential(principal, key, reinstates=hash)
    return document


def test_a_reinstated_key_works_until_it_is_revoked_again():
    data, (first,) = _chain({})
    document = _reinstated(first.hash)
    assert _view(data, first.hash, document).credential_refusal(NEW_KEY, NOW) is None
    data, entries = _chain({}, {"id": NEW_KEY})
    assert f"{NEW_KEY} was revoked" in _view(data, entries[-1].hash, document).credential_refusal(NEW_KEY, NOW)
    # A third id needs the newest tombstone, not the first.
    document["credentials"][_i("cr", 4)] = document["credentials"].pop(NEW_KEY)
    assert "not the newest" in _view(data, entries[-1].hash, document).credential_refusal(_i("cr", 4), NOW)
    document["credentials"][_i("cr", 4)]["reinstates"] = entries[-1].hash
    assert _view(data, entries[-1].hash, document).credential_refusal(_i("cr", 4), NOW) is None


def test_an_older_restored_file_does_not_bring_a_key_back():
    data, _entries = _chain({})
    assert "was revoked" in _view(data, GENESIS).credential_refusal(AGENT_KEY, NOW)
    # Restored from between the reinstatement and the second revocation.
    data, (first, _second) = _chain({}, {"id": NEW_KEY})
    view = _view(data, first.hash, _reinstated(first.hash))
    assert view.ledger.pending == 1 and "was revoked" in view.credential_refusal(NEW_KEY, NOW)


def test_reinstating_never_lifts_a_tombstone_that_names_the_id():
    data, (first,) = _chain({})
    document = _changed(["credentials", AGENT_KEY, "reinstates"], first.hash)
    assert f"{AGENT_KEY} was revoked" in _view(data, first.hash, document).credential_refusal(AGENT_KEY, NOW)


def test_a_wrong_reinstatement_leaves_the_key_out_and_the_file_usable():
    data, entries = _chain({}, {"id": _i("cr", 8), "key": 8})
    for wrong in ("sha256:" + "a" * 64, entries[1].hash, GENESIS):
        view = _view(data, entries[-1].hash, _reinstated(wrong))
        assert "not the newest" in view.credential_refusal(NEW_KEY, NOW)
        assert view.credential_refusal(OWNER_KEY, NOW) is None
    # The same holds when nothing was ever revoked, and for an owner key.
    assert "not the newest" in _view(None, GENESIS, _reinstated(GENESIS)).credential_refusal(NEW_KEY, NOW)
    owner = _reinstated("sha256:" + "a" * 64, OWNER, 1, OWNER_KEY)
    assert "not the newest" in _view(None, GENESIS, owner).credential_refusal(NEW_KEY, NOW)


def test_a_reinstated_owner_key_works_behind_a_fault():
    data, entries = _chain({"id": OWNER_KEY, "key": 1})
    document = _reinstated(entries[0].hash, OWNER, 1, OWNER_KEY)
    for bytes_ in (None, b"damaged\n"):
        view = _view(bytes_, entries[0].hash, copy.deepcopy(document))
        assert view.ledger.fault and view.credential_refusal(NEW_KEY, NOW) is None


# --- expiry and lookups -----------------------------------------------------

def test_expiry_is_exact():
    document = _changed(["credentials", AGENT_KEY, "expires_at"], "2026-06-01T12:00:00Z")
    document["grants"][0]["expires_at"] = document["pairings"][0]["expires_at"] = "2026-06-01T12:00:00Z"
    view, before = _view(None, GENESIS, document), NOW - timedelta(seconds=1)
    assert view.credential_refusal(AGENT_KEY, before) is None and view.grants_for(AGENT, before)
    assert "expired at 2026-06-01T12:00:00Z" in view.credential_refusal(AGENT_KEY, NOW)
    assert view.grants_for(AGENT, NOW) == ()
    assert "expired" in view.pairing_refusal(view.access.pairings[0], NOW)


def test_a_key_is_found_by_its_fingerprint():
    view = _view(None, GENESIS)
    assert view.credential_for_key(_key(2).fingerprint) == AGENT_KEY
    assert view.credential_for_key(_key(7).fingerprint) is None
    assert "not an enrolled key" in view.credential_refusal(_i("cr", 9), NOW)
    assert not view.security_view(AGENT)


# --- presets ----------------------------------------------------------------

# Named by the contract, added by later 0.14.1 parcels.
NEW_COMMANDS = {"access", "rehearse"}
NEW_ACTIONS = {"project.rehearse", "access.whoami", "access.request", "access.requests"}


@pytest.mark.guard
def test_the_presets_name_only_real_commands_and_actions():
    from boxmunge.api.actions import build_registry
    from boxmunge.shell import ALLOWED_COMMANDS

    forms = set().union(*(entry.commands for entry in CLASSES.values())) - {UPLOAD}
    assert {form.split()[0] for form in forms} <= ALLOWED_COMMANDS | NEW_COMMANDS
    actions = set().union(*(entry.actions for entry in CLASSES.values()))
    assert actions - NEW_ACTIONS <= {action.name for action in build_registry().actions()}


def test_what_the_two_presets_allow():
    observe, maintain = PRESETS["observe"], PRESETS["maintain"]
    assert set(PRESETS) == {"observe", "maintain"} and observe.classes < maintain.classes == set(CLASSES)
    assert ACTION_SCOPES == {"project", "filtered", "box"}
    for form in ("logs", "status", "access whoami", "access request"):
        assert observe.allows_command(form) and maintain.allows_command(form)
    for form in ("stage", "secrets get", "secrets list", "rehearse", "data chown", "supply-chain pin", UPLOAD):
        assert maintain.allows_command(form) and not observe.allows_command(form)
    for form in ("restore", "project-delete", "project-add", "add-git-project", "recover", "retention",
                 "backup-remote", "backup-key", "upgrade", "ui", "plugin", "secrets", "supply-chain trust",
                 "supply-chain skip-cooldown", "supply-chain accept-drift", "access add", "access revoke",
                 "access approve", "identity invite", "no-such-command", ""):
        assert not maintain.allows_command(form)
    assert observe.allows_action("project.logs") and not observe.allows_action("project.deploy")
    assert maintain.allows_action("project.deploy")
    for action in ("supply_chain.trust", "supply_chain.trust_host", "identity.invite", "settings.set", "app.action",
                   "access.approve"):
        assert not maintain.allows_action(action)
