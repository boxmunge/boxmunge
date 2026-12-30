# SPDX-License-Identifier: Apache-2.0
"""A journal copy's `journal.started` subject is checked against the vendored schema."""
import json

import pytest

from boxmunge.identity.journal_copies import JournalCopyError, parse

H = "c" * 64


def _line(subject, event="journal.started"):
    return json.dumps({"seq": 5, "event": event, "hash": H, "prev": H, "subject": subject}).encode() + b"\n"


@pytest.mark.parametrize("subject", [
    {"superseded_file": None, "superseded_last_seq": None, "superseded_last_hash": None},
    {"superseded_file": "journal-x.jsonl.superseded-1", "superseded_last_seq": 4, "superseded_last_hash": H},
])
def test_a_valid_journal_started_is_read(subject):
    first = parse(_line(subject), "copy").first
    assert first["superseded_last_seq"] == subject["superseded_last_seq"]


@pytest.mark.parametrize("subject", [
    {"superseded_file": None, "superseded_last_seq": 4, "superseded_last_hash": None},   # links half set
    {"superseded_file": "a/b", "superseded_last_seq": 4, "superseded_last_hash": H},
    {"superseded_file": "x", "superseded_last_seq": 4, "superseded_last_hash": "nothex"},
    {"superseded_file": "x", "superseded_last_seq": 4},
    {},
])
def test_a_malformed_journal_started_subject_is_refused(subject):
    with pytest.raises(JournalCopyError, match="journal.started"):
        parse(_line(subject), "copy")


def test_other_events_subjects_are_not_judged():
    assert parse(_line({"user_id": "u"}, event="user.created"), "copy").last_seq == 5


# ---- every journal line the fakes emit is valid against the vendored line schemas --------------

def _walk_exporting_fake(tmp_path):
    from boxmunge.identity import contract_schema as cs  # noqa: F401
    from tests.identity.backup_fakes import ExportingIdp
    from tests.identity.idp_fixtures import apply_args

    fake = ExportingIdp(tmp_path)

    def go(op, args):
        response = fake.handle_line(json.dumps({"v": 1, "id": "t", "op": op, "actor": "operator:ssh",
                                                "args": args}).encode() + b"\n")
        assert response["ok"], (op, response)
        return response["result"]

    go("realm.apply", apply_args(expected=0, with_brand=False))
    uid = fake.add_user("shop", roles=["admin"], realm_admin=True)
    other = fake.add_user("shop", roles=["admin"], realm_admin=True, name="Ana")
    go("member.disable", {"realm": "shop", "user_id": other})
    go("member.enable", {"realm": "shop", "user_id": other})
    go("export.snapshot", {"realm": "shop"})
    go("realm.apply", apply_args(expected=1, roles=["admin", "member"], retire=["editor"], with_brand=False))
    go("realm.prune", {"realm": "shop"})
    realm_lines = list(fake.realms["shop"].journal)
    go("realm.tombstone", {"realm": "shop", "confirm": "shop"})
    result = go("journal.export", {})
    instance = [json.loads(raw) for f in result["files"] if f["journal"] == "instance"
                for raw in (tmp_path / f["file"]).read_bytes().splitlines()]
    assert uid
    return realm_lines, instance


def test_every_line_the_fakes_emit_is_schema_valid(tmp_path):
    from boxmunge.identity import contract_schema as cs
    realm_lines, instance = _walk_exporting_fake(tmp_path)
    assert {l["event"] for l in realm_lines} >= {"user.created", "user.disabled", "user.enabled",
                                                 "snapshot.taken", "realm.applied", "role.purged"}
    assert [l["event"] for l in instance] == ["realm.tombstoned"]
    for line in realm_lines:
        assert cs.validate(line, "journal.realm_line.json") == [], line["event"]
    for line in instance:
        assert cs.validate(line, "journal.instance_line.json") == [], line["event"]
