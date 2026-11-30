# SPDX-License-Identifier: Apache-2.0
"""A production start runs each approved service at its approved digest
(supply_chain.start_check). The real daemon's half is
tests/integration/test_digest_identity.py."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from boxmunge.image_pins import pin_ref, read_pins
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, update_ledger
from boxmunge.supply_chain.start_check import digest_identity_problem

P = "myapp"
REPO = "docker.io/library/postgres"
TAG = "postgres:16-alpine"
T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)


def _d(n: int) -> str:
    return "sha256:" + f"{n:x}".rjust(64, "0")


APPROVED = f"{REPO}@{_d(1)}"


def _approve(paths, service: str = "db", digest: str = _d(1)) -> None:
    entry = Entry(ref=TAG, repository=REPO, approved=Approval(digest, "deploy", T0),
                  image_id=_d(9), seen=(), last_failed=None, verified=None)
    update_ledger(paths, P, lambda old: Ledger(P, {**old.services, service: entry}, {}))


def _check(paths, runs: dict[str, str], *, switching=False, overlay=True):
    path = paths.project_compose_override(P) if overlay else None
    return digest_identity_problem(paths, P, path, runs, switching=switching)


def test_overlay_without_digest_refused_on_restart(paths) -> None:
    _approve(paths)
    problem = _check(paths, {"db": TAG})
    assert problem is not None
    assert f"runs the tag {TAG} for db, not its approved digest {APPROVED}" in problem
    assert "generated before the approval" in problem
    assert f"prod-deploy {P} --redeploy" in problem


def test_the_approved_digest_starts(paths) -> None:
    _approve(paths)
    assert _check(paths, {"db": APPROVED}) is None


def test_another_digest_is_refused_in_its_own_words(paths) -> None:
    _approve(paths)
    other = f"{REPO}@{_d(2)}"
    problem = _check(paths, {"db": other})
    assert problem is not None
    assert f"runs {other} for db, not its approved digest {APPROVED}" in problem
    assert "tag" not in problem


def test_a_missing_overlay_is_refused_when_digests_are_approved(paths) -> None:
    _approve(paths)
    problem = _check(paths, {"db": TAG}, overlay=False)
    assert problem is not None and "compose.boxmunge.yml" in problem and "missing" in problem


def test_switching_start_may_render_new_digests(paths) -> None:
    _approve(paths)
    assert _check(paths, {"db": f"{REPO}@{_d(2)}"}, switching=True) is None
    assert _check(paths, {"db": TAG}, switching=True) is None
    assert _check(paths, {"db": TAG}, switching=True, overlay=False) is None


def test_pinned_service_is_left_to_pin_check(paths) -> None:
    _approve(paths)
    ref = pin_ref(P, "db", _d(7))
    path = paths.project_image_pins(P)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"version": 1, "pins": [
        {"service": "db", "ref": ref, "image_id": _d(7), "reason": "autofix"}]}))
    assert [pin.service for pin in read_pins(paths, P)] == ["db"]
    assert _check(paths, {"db": ref}) is None


def test_an_unreadable_pins_record_is_the_refusal(paths) -> None:
    _approve(paths)
    path = paths.project_image_pins(P)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"version": 1, "pins": "web"}))
    problem = _check(paths, {"db": APPROVED})
    assert problem is not None and str(path) in problem


def test_a_service_not_starting_is_not_checked(paths) -> None:
    _approve(paths, "db")
    assert _check(paths, {"web": "nginx:1"}) is None


def test_no_ledger_means_nothing_to_check(paths) -> None:
    assert _check(paths, {"db": TAG}) is None


def test_an_unreadable_ledger_is_the_refusal(paths) -> None:
    path = paths.supply_chain_ledger(P)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{not json")
    problem = _check(paths, {"db": APPROVED})
    assert problem is not None and str(path) in problem
