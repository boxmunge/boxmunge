# SPDX-License-Identifier: Apache-2.0
"""The access file: what parses and what is written."""
from __future__ import annotations

import logging
from datetime import date, datetime

import pytest
import yaml

from boxmunge.access import schema
from boxmunge.access.ids import AccessFileError
from boxmunge.access.schema import parse_access, render_access
from tests.access_helpers import (
    AGENT, AGENT_GRANT, AGENT_KEY, BLOG, DELETE, OWNER, OWNER_KEY, PLUGIN, PLUGIN_GRANT, SHOP, T, WORKLOAD, changed,
    credential_row, document_bytes, make_document, make_id, make_key, parse_document,
)

# --- the file ---------------------------------------------------------------

def test_the_file_round_trips():
    access = parse_document(make_document())
    data = render_access(access)
    assert parse_access(data) == access and render_access(parse_access(data)) == data
    assert yaml.safe_load(data) == make_document()
    assert access.notices == ()


def test_a_v1_or_missing_version_is_refused():
    for value in (1, 3, "2", 2.0, True, DELETE):
        with pytest.raises(AccessFileError, match="version must be 2"):
            parse_document(changed(["version"], value))


@pytest.mark.parametrize("name", ["owner", "projects", "principals", "credentials", "grants", "flags", "pairings",
                                  "tombstones"])
def test_every_section_is_required(name):
    with pytest.raises(AccessFileError, match=f"Missing required section {name}"):
        parse_document(changed([name], DELETE))
    if name not in ("owner", "tombstones"):
        with pytest.raises(AccessFileError, match=name):
            parse_document(changed([name], None))


ROWS = [
    (["projects", "shop"], "projects.shop"), (["principals", OWNER], f"principals.{OWNER}"),
    (["principals", AGENT], f"principals.{AGENT}"), (["principals", PLUGIN], f"principals.{PLUGIN}"),
    (["principals", WORKLOAD], f"principals.{WORKLOAD}"), (["credentials", AGENT_KEY], f"credentials.{AGENT_KEY}"),
    (["grants", 0], "grants[0]"), (["grants", 1], "grants[1]"), (["flags", PLUGIN], f"flags.{PLUGIN}"),
    (["pairings", 0], "pairings[0]"), (["pairings", 0, "consumer"], "pairings[0].consumer"),
    (["pairings", 0, "provider"], "pairings[0].provider"), (["tombstones"], "tombstones")]


@pytest.mark.parametrize("path, named", ROWS)
def test_a_missing_field_in_a_row_is_refused_by_name(path, named):
    row = make_document()
    for step in path:
        row = row[step]
    for name in set(row) - {"type", "approvals"}:
        with pytest.raises(AccessFileError) as refused:
            parse_document(changed([*path, name], DELETE))
        assert named in str(refused.value) and name in str(refused.value)


@pytest.mark.parametrize("path, named", [
    (["principals", OWNER], f"principals.{OWNER}"), (["credentials", OWNER_KEY], f"credentials.{OWNER_KEY}"),
    (["tombstones"], "tombstones")])
def test_an_unknown_field_in_an_owner_row_or_the_pointer_is_refused_by_name(path, named):
    with pytest.raises(AccessFileError) as refused:
        parse_document(changed([*path, "colour"], "red"))
    # A long field name is shortened for display; its start still says where.
    assert "Unknown field `" + f"{named}.colour"[:61] in str(refused.value)


@pytest.mark.parametrize("path, value, message", [
    (["owner"], AGENT, "owner must name a principal in this file of type owner"),
    (["owner"], OWNER.upper(), "owner must be a principal id"),
    (["projects", "shop", "id"], BLOG, "projects has id"),
    (["projects", "shop", "id"], SHOP.upper(), "projects.shop.id"),
    (["projects", "Bad Name"], {"id": make_id("pj", 9), "enrolled_at": T, "origin": "x"}, "Invalid project name"),
    (["projects", "shop", "enrolled_at"], datetime(2026, 1, 1), "projects.shop.enrolled_at must be a quoted"),
    (["principals", "someone"], {}, "principals key someone"),
    (["principals", make_id("pr", 8)], {"type": "owner", "label": "two", "created_at": T}, "exactly one owner"),
    (["principals", make_id("pr", 8)], {"type": "plugin", "label": "x", "plugin": "starter", "install_nonce": None},
     "principals has plugin starter twice"),
    (["principals", OWNER, "type"], "operator", "owner must name a principal in this file of type owner"),
    (["principals", AGENT, "type"], ["owner"], "type must be one printable line"),
    (["principals", AGENT, "type"], DELETE, "type must be one printable line"),
    (["principals", AGENT, "label"], "two\nlines", "label must be one printable line"),
    (["principals", PLUGIN, "plugin"], 5, "plugin: Invalid"),
    (["principals", PLUGIN, "install_nonce"], "A" * 32, "install_nonce must be 32"),
    (["principals", WORKLOAD, "project"], make_id("pj", 9), "project that is not enrolled"),
    (["credentials", AGENT_KEY, "principal"], PLUGIN, "principal must name a principal in this file of type owner or project-agent"),
    (["credentials", AGENT_KEY, "principal"], make_id("pr", 9), "of type owner or project-agent"),
    (["credentials", AGENT_KEY, "kind"], "ssh-rsa", "kind does not match"),
    (["credentials", AGENT_KEY, "fingerprint"], make_key(1).fingerprint, "fingerprint does not match"),
    (["credentials", AGENT_KEY, "public_key"], make_key(2).line + " me@host", "not a valid ssh-ed25519"),
    (["credentials", AGENT_KEY], credential_row(AGENT, 1), "credentials has fingerprint"),
    (["credentials", AGENT_KEY, "reinstates"], "sha256:short", "reinstates must be sha256"),
    (["grants", 0, "principal"], OWNER, "must be a project-agent or plugin principal"),
    (["grants", 0, "principal"], WORKLOAD, "must be a project-agent or plugin principal"),
    (["grants", 0, "project"], "*", r"grants\[0\].project must be a project id"),
    (["grants", 0, "project"], make_id("pj", 9), "not enrolled"),
    (["grants", 0, "preset"], 5, "preset must be one printable line"),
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
        parse_document(changed(path, value))


def test_two_grants_for_one_principal_and_project_are_refused():
    document = make_document()
    document["grants"].append(document["grants"][1] | {"id": make_id("gr", 9)})
    with pytest.raises(AccessFileError, match="grants has principal"):
        parse_document(document)


@pytest.mark.parametrize("path, value, message", [
    (["consumer", "project"], BLOG, "belongs to another project"),
    (["consumer", "principal"], AGENT, "of type project-workload"),
    (["provider", "project"], SHOP, "two different projects"),
    (["provider", "project"], "*", "provider.project must be a project id"),
    (["provider", "project"], make_id("pj", 9), "not enrolled"),
    (["data"], [], "must share data or events"), (["data"], "*", "data must be a list"),
    (["data"], ["*"], r"data\[0\] must name one"), (["data"], ["a", "a"], "must not repeat"),
    (["data"], ["orders-summary"], r"data\[0\] must name one data endpoint: .*underscores"),
    (["events"], "yes", "events must be true or false"), (["receipt"], None, "receipt must be a receipt id"),
    (["approved_by"], "svc:gate", "approved_by must be a principal id"), (["id"], "x", "id must be a pairing id"),
])
def test_a_wrong_pairing_is_refused(path, value, message):
    with pytest.raises(AccessFileError, match=message):
        parse_document(changed(["pairings", 0, *path], value))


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
    data = document_bytes(make_document())
    padded = data + b"#" * (schema.ACCESS_MAX_BYTES - len(data))
    assert parse_access(padded)
    with pytest.raises(AccessFileError, match="over 262144 bytes"):
        parse_access(padded + b"#")
    access = parse_document(make_document())
    with pytest.raises(AccessFileError, match="over 262144 bytes"):
        render_access(schema.replace(access, extra={"groups": "x" * schema.ACCESS_MAX_BYTES}))


def test_unknown_top_level_keys_survive_a_write_with_value_and_type():
    text = document_bytes(make_document()) + b"""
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
    # A set has no order, so only what else is there is written the same way twice.
    ordered = [schema.replace(access, extra={name: value for name, value in access.extra.items() if name != "many"})
               for access in (first, again)]
    assert render_access(ordered[0]) == render_access(ordered[1])


def test_a_value_that_would_change_is_not_written():
    ordered = parse_access(document_bytes(make_document()) + b"steps: !!omap [a: 1]\n")
    with pytest.raises(AccessFileError, match="cannot be written"):
        render_access(ordered)
    access = parse_document(make_document())
    for extra in ({"owner": AGENT}, {"x": object()}, {"x": (1, 2)}):
        with pytest.raises(AccessFileError, match="cannot be written"):
            render_access(schema.replace(access, extra=extra))
    with pytest.raises(AccessFileError, match="owner"):
        render_access(schema.replace(access, owner=AGENT))


# --- approvals --------------------------------------------------------------

def test_approvals_defaults_to_confirm_and_is_written():
    access = parse_document(changed(["grants", 1, "approvals"], DELETE))
    assert access.grants[1].approvals == "confirm"
    assert yaml.safe_load(render_access(access))["grants"][1]["approvals"] == "confirm"


def test_envelope_is_kept_noticed_and_behaves_as_confirm(caplog):
    with caplog.at_level(logging.WARNING, logger="boxmunge"):
        access = parse_document(changed(["grants", 1, "approvals"], "envelope"))
    notice = f"{PLUGIN_GRANT}: approvals: envelope needs 0.14.4; treated as confirm until then"
    assert access.notices == (notice,) and notice in caplog.text
    assert access.grants[1].effective_approvals == "confirm"
    assert yaml.safe_load(render_access(access))["grants"][1]["approvals"] == "envelope"
