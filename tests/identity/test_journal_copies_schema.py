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
