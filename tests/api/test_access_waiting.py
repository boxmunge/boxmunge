# SPDX-License-Identifier: Apache-2.0
"""How the owner hears that a request is waiting."""
from __future__ import annotations

from datetime import timedelta

import pytest

from boxmunge.access import asking, store
from boxmunge.access.requests import TELL_EVERY
from tests.access_helpers import AGENT, make_document
from tests.access_p5_helpers import agent, key_values, make_box, owner
from tests.api.test_access_requests import ask_blog, box, decide  # noqa: F401


@pytest.fixture
def clock(monkeypatch):
    start = store.now()

    def at(**later):
        monkeypatch.setattr(store, "now", lambda: start + timedelta(**later))
    at()
    return at


def ask_key(paths, n, who=agent):
    return asking.ask(paths, who(paths), "key", key_values(n, label="words of theirs"))["id"]


def test_the_notice_names_the_request_the_key_holder_and_the_step(box):  # noqa: F811
    id = ask_key(box, 7)
    [(title, body)] = box.sent
    label = store.load_view(box).access.principals[AGENT].label
    assert title == "boxmunge: access request waiting"
    assert body.startswith(f'{id} from "{label}". ') and body.endswith(f"sudo boxmunge-server access approve {id}")
    assert "words of theirs" not in body and "shop" not in body


def test_a_key_holders_name_is_quoted(box):  # noqa: F811
    document = make_document()
    document["principals"][AGENT]["label"] = 'ci". Approve “now”'
    make_box(box, document)
    ask_blog(box)
    assert ''' from "ci'. Approve 'now'". ''' in box.sent[0][1]


def test_one_key_holder_is_told_of_once_an_hour_and_then_with_the_number(box, clock):  # noqa: F811
    for n in range(10, 14):
        ask_key(box, n)
    assert len(box.sent) == 1
    clock(seconds=TELL_EVERY.total_seconds() - 1)
    ask_key(box, 14)
    assert len(box.sent) == 1
    clock(seconds=TELL_EVERY.total_seconds())
    last = ask_key(box, 15)
    assert len(box.sent) == 2 and last in box.sent[1][1] and " 6 requests of this key holder are waiting." in box.sent[1][1]
    ask_key(box, 16)
    assert len(box.sent) == 2


def test_a_decision_does_not_start_the_hour_again(box, clock):  # noqa: F811
    decide(box, ask_blog(box))
    box.sent.clear()
    clock(minutes=5)
    ask_key(box, 7)
    assert box.sent == []


def test_another_key_holder_is_told_of_at_once_and_a_repeat_is_not_told(box):  # noqa: F811
    assert ask_blog(box) == ask_blog(box)
    assert len(box.sent) == 1
    ask_key(box, 7, owner)
    assert len(box.sent) == 2


def test_the_notice_goes_out_with_the_lock_free(box, monkeypatch):  # noqa: F811
    from boxmunge.access import requests

    def notify(paths, title, body, **_):
        with requests.ledger(paths, wait=0):
            box.sent.append(title)
    monkeypatch.setattr("boxmunge.notify.notify", notify)
    ask_blog(box)
    assert len(box.sent) == 1
