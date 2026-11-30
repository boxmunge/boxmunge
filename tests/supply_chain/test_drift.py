# SPDX-License-Identifier: Apache-2.0
"""Digest drift: a running container that is not its approved digest's image."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from boxmunge.docker_containers import LocalImage, ProjectContainer
from boxmunge.docker_run import DockerError
from boxmunge.image_pins import ImagePin, pin_ref
from boxmunge.supply_chain import drift
from boxmunge.supply_chain.drift import DigestDrift, find_digest_drift
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger

T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)
REPO = "docker.io/library/postgres"


def _d(n: int) -> str:
    return "sha256:" + f"{n:x}".rjust(64, "0")


def _entry(approved: str | None, image_id: str | None = None) -> Entry:
    return Entry(ref="postgres:16-alpine", repository=REPO,
                 approved=None if approved is None else Approval(approved, "deploy", T0),
                 image_id=image_id, seen=(), last_failed=None, verified=None)


def _ledger(**services: Entry) -> Ledger:
    return Ledger(target="myapp", services=services, bases={})


def _container(service: str, image_id: str) -> ProjectContainer:
    return ProjectContainer(name=f"myapp-{service}-1", service=service, image_id=image_id,
                            repo_digests=(), running=True, health=None, oneoff=False,
                            exit_code=None, restart_policy="unless-stopped")


@pytest.fixture
def store(monkeypatch: pytest.MonkeyPatch) -> dict[str, LocalImage]:
    """The local image store: ref -> image. A ref absent from it is absent."""
    images: dict[str, LocalImage] = {}
    monkeypatch.setattr(drift, "local_image", lambda ref: images.get(ref))
    return images


def test_running_other_image_is_drift(store) -> None:
    store[f"{REPO}@{_d(1)}"] = LocalImage(image_id=_d(10), repo_digests=())
    ledger = _ledger(db=_entry(_d(1), _d(10)))
    assert find_digest_drift(ledger, {"db": _container("db", _d(11))}, pins=()) == (
        DigestDrift(service="db", running_image_id=_d(11), approved_digest=_d(1),
                    approved_image_id=_d(10)),)


def test_running_approved_image_is_not_drift(store) -> None:
    store[f"{REPO}@{_d(1)}"] = LocalImage(image_id=_d(10), repo_digests=())
    ledger = _ledger(db=_entry(_d(1), _d(10)))
    assert find_digest_drift(ledger, {"db": _container("db", _d(10))}, pins=()) == ()


def test_autofix_pinned_service_is_not_drift(store) -> None:
    store[f"{REPO}@{_d(1)}"] = LocalImage(image_id=_d(10), repo_digests=())
    pin = ImagePin(service="db", ref=pin_ref("myapp", "db", _d(20)), image_id=_d(20),
                   reason="autofix")
    ledger = _ledger(db=_entry(_d(1), _d(10)))
    assert find_digest_drift(ledger, {"db": _container("db", _d(20))}, pins=(pin,)) == ()


def test_pinned_service_running_neither_image_is_drift(store) -> None:
    store[f"{REPO}@{_d(1)}"] = LocalImage(image_id=_d(10), repo_digests=())
    pin = ImagePin(service="db", ref=pin_ref("myapp", "db", _d(20)), image_id=_d(20),
                   reason="autofix")
    ledger = _ledger(db=_entry(_d(1), _d(10)))
    found = find_digest_drift(ledger, {"db": _container("db", _d(11))}, pins=(pin,))
    assert [d.service for d in found] == ["db"]


def test_unidentified_service_is_not_drift(store) -> None:
    ledger = _ledger(db=_entry(None, _d(10)))
    assert find_digest_drift(ledger, {"db": _container("db", _d(11))}, pins=()) == ()


def test_service_outside_the_ledger_is_not_drift(store) -> None:
    assert find_digest_drift(_ledger(), {"web": _container("web", _d(11))}, pins=()) == ()


def test_missing_approved_image_is_drift(store) -> None:
    ledger = _ledger(db=_entry(_d(1), _d(10)))
    assert find_digest_drift(ledger, {"db": _container("db", _d(10))}, pins=()) == (
        DigestDrift(service="db", running_image_id=_d(10), approved_digest=_d(1),
                    approved_image_id=None),)


def test_docker_failure_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(ref: str) -> LocalImage | None:
        raise DockerError("docker image inspect failed: daemon down")
    monkeypatch.setattr(drift, "local_image", boom)
    ledger = _ledger(db=_entry(_d(1), _d(10)))
    with pytest.raises(DockerError):
        find_digest_drift(ledger, {"db": _container("db", _d(10))}, pins=())


def test_container_keyed_under_another_service_is_refused(store) -> None:
    ledger = _ledger(db=_entry(_d(1), _d(10)))
    with pytest.raises(ValueError, match="db"):
        find_digest_drift(ledger, {"db": _container("web", _d(10))}, pins=())
