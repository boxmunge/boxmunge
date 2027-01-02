# SPDX-License-Identifier: Apache-2.0
"""Root's health tick finishes an approval that was cut short, and disturbs no other."""
from __future__ import annotations

import pytest

from boxmunge.access import approving, asking, keys_file, requests, store
from tests.access_p5_helpers import agent, audit_lines, key_values
from tests.api.test_access_requests import ask_blog, box, decide, presets, state  # noqa: F401
from tests.txn_helpers import crash_at


def cut_short(paths, point="access-request-applied"):
    id = asking.ask(paths, agent(paths), "key", key_values())["id"]
    paths.sent.clear()
    assert crash_at(point, lambda: decide(paths, id)) == 137
    assert state(paths, id) == "approved" and paths.keys == []
    return id


def test_a_made_change_is_finished_with_its_keys_its_audit_line_and_its_notice(box):  # noqa: F811
    id = cut_short(box)
    approving.tick(box)
    assert state(box, id) == "used" and box.keys == [box]
    assert audit_lines(box, "access.approve")[-1]["outcome"] == "succeeded"
    [(title, body)] = box.sent
    assert title.endswith("access request approved") and id in body
    approving.tick(box)
    assert len(box.sent) == 1 and box.keys == [box]


def test_a_change_that_was_not_made_is_voided_and_told(box):  # noqa: F811
    id = cut_short(box, "access-request-marked")
    approving.tick(box)
    assert state(box, id) == "voided" and box.keys == []
    [(title, _)] = box.sent
    assert title.endswith("not carried out")


def test_nothing_to_settle_takes_no_lock(box, monkeypatch):  # noqa: F811
    ask_blog(box)

    def taken(*_args, **_options):
        raise AssertionError("a lock was taken")
    monkeypatch.setattr(store, "consent_lock", taken)
    approving.tick(box)


@pytest.mark.parametrize("name", [requests.LOCK, "plugin-access.lock"])
def test_a_lock_that_is_held_leaves_it_for_the_next_tick(box, monkeypatch, name):  # noqa: F811
    id = cut_short(box)

    def refresh(paths, *, timeout):
        with store.consent_lock(paths, timeout=timeout):
            paths.keys.append(paths)
    monkeypatch.setattr(keys_file, "refresh", refresh)
    lines = len(audit_lines(box))
    with store.consent_lock(box, name):
        approving.tick(box)
        assert state(box, id) == "approved" and (box.keys, box.sent) == ([], [])
        assert len(audit_lines(box)) == lines
    approving.tick(box)
    assert state(box, id) == "used" and box.keys == [box]


def test_keys_that_cannot_be_written_are_told_once(box, monkeypatch):  # noqa: F811
    id = cut_short(box)

    def broken(paths, **_):
        raise OSError("disk full")
    monkeypatch.setattr(keys_file, "refresh", broken)
    approving.tick(box)
    approving.tick(box)
    assert state(box, id) == "used" and [title.split(": ")[1] for title, _ in box.sent] == [
        "SSH keys not written", "access request approved"]
