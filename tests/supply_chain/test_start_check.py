# SPDX-License-Identifier: Apache-2.0
"""A production start runs each approved service at its approved digest
(supply_chain.start_check). The real daemon's half is
tests/integration/test_digest_identity.py."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from boxmunge.image_pins import ImagePin, pin_ref
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, update_ledger
from boxmunge.supply_chain.start_check import digest_identity_problem

P = "myapp"
REPO = "docker.io/library/postgres"
T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)


def _d(n: int) -> str:
    return "sha256:" + f"{n:x}".rjust(64, "0")


APPROVED = f"{REPO}@{_d(1)}"


def _approve(paths, service: str = "db", digest: str = _d(1)) -> None:
    entry = Entry(ref="postgres:16-alpine", repository=REPO,
                  approved=Approval(digest, "deploy", T0), image_id=_d(9), seen=(),
                  last_failed=None, verified=None)
    update_ledger(paths, P, lambda old: Ledger(P, {**old.services, service: entry}, {}))


def _overlay(paths, **images: str):
    path = paths.project_compose_override(P)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"services": {svc: {"image": ref}
                                             for svc, ref in images.items()}}))
    return path


def _check(paths, overlay, starting=("db",), *, switching=False):
    return digest_identity_problem(paths, P, overlay, set(starting), switching=switching)


def test_overlay_without_digest_refused_on_restart(paths) -> None:
    _approve(paths)
    problem = _check(paths, _overlay(paths, db="postgres:16-alpine"))
    assert problem is not None
    assert "postgres:16-alpine" in problem and APPROVED in problem
    assert f"prod-deploy {P} --redeploy" in problem


def test_overlay_on_the_approved_digest_starts(paths) -> None:
    _approve(paths)
    assert _check(paths, _overlay(paths, db=APPROVED)) is None


def test_overlay_on_another_digest_is_refused(paths) -> None:
    _approve(paths)
    problem = _check(paths, _overlay(paths, db=f"{REPO}@{_d(2)}"))
    assert problem is not None and APPROVED in problem


def test_a_missing_overlay_is_refused_when_digests_are_approved(paths) -> None:
    _approve(paths)
    problem = _check(paths, None)
    assert problem is not None and "compose.boxmunge.yml" in problem and "missing" in problem


def test_switching_start_may_render_new_digests(paths) -> None:
    _approve(paths)
    assert _check(paths, _overlay(paths, db=f"{REPO}@{_d(2)}"), switching=True) is None
    assert _check(paths, _overlay(paths, db="postgres:16-alpine"), switching=True) is None
    assert _check(paths, None, switching=True) is None


def test_pinned_service_is_left_to_pin_check(paths, monkeypatch) -> None:
    _approve(paths)
    ref = pin_ref(P, "db", _d(7))
    monkeypatch.setattr("boxmunge.supply_chain.start_check.read_pins",
                        lambda _p, _proj: (ImagePin("db", ref, _d(7), "autofix"),))
    assert _check(paths, _overlay(paths, db=ref)) is None


def test_a_service_not_starting_is_not_checked(paths) -> None:
    _approve(paths, "db")
    assert _check(paths, _overlay(paths, web="nginx:1"), starting=("web",)) is None


def test_no_ledger_means_nothing_to_check(paths) -> None:
    assert _check(paths, _overlay(paths, db="postgres:16-alpine")) is None


def test_an_unreadable_ledger_is_the_refusal(paths) -> None:
    path = paths.supply_chain_ledger(P)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{not json")
    problem = _check(paths, _overlay(paths, db=APPROVED))
    assert problem is not None and str(path) in problem


def test_an_unreadable_overlay_is_the_refusal(paths) -> None:
    _approve(paths)
    overlay = paths.project_compose_override(P)
    overlay.parent.mkdir(parents=True, exist_ok=True)
    overlay.write_text("services: [unclosed")
    problem = _check(paths, overlay)
    assert problem is not None and problem.startswith(f"cannot read {overlay}")
