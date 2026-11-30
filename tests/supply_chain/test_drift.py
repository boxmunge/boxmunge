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


def _container(service: str, image_id: str, n: int = 1, *, running: bool = True,
               oneoff: bool = False) -> ProjectContainer:
    return ProjectContainer(name=f"myapp-{service}-{n}", service=service, image_id=image_id,
                            repo_digests=(), running=running, health=None, oneoff=oneoff,
                            exit_code=None if running else 1,
                            restart_policy="unless-stopped")


@pytest.fixture
def store(monkeypatch: pytest.MonkeyPatch) -> dict[str, LocalImage]:
    """The local image store: ref -> image. A ref absent from it is absent."""
    images: dict[str, LocalImage] = {}
    monkeypatch.setattr(drift.docker_containers, "local_image", lambda ref: images.get(ref))
    return images


def test_running_other_image_is_drift(store) -> None:
    store[f"{REPO}@{_d(1)}"] = LocalImage(image_id=_d(10), repo_digests=())
    ledger = _ledger(db=_entry(_d(1), _d(10)))
    assert find_digest_drift(ledger, [_container("db", _d(11))], pins=()) == (
        DigestDrift(service="db", container="myapp-db-1", running_image_id=_d(11), approved_digest=_d(1),
                    approved_image_id=_d(10)),)


def test_running_approved_image_is_not_drift(store) -> None:
    store[f"{REPO}@{_d(1)}"] = LocalImage(image_id=_d(10), repo_digests=())
    ledger = _ledger(db=_entry(_d(1), _d(10)))
    assert find_digest_drift(ledger, [_container("db", _d(10))], pins=()) == ()


def test_autofix_pinned_service_is_not_drift(store) -> None:
    store[f"{REPO}@{_d(1)}"] = LocalImage(image_id=_d(10), repo_digests=())
    pin = ImagePin(service="db", ref=pin_ref("myapp", "db", _d(20)), image_id=_d(20),
                   reason="autofix")
    ledger = _ledger(db=_entry(_d(1), _d(10)))
    assert find_digest_drift(ledger, [_container("db", _d(20))], pins=(pin,)) == ()


def test_pinned_service_running_neither_image_is_drift(store) -> None:
    store[f"{REPO}@{_d(1)}"] = LocalImage(image_id=_d(10), repo_digests=())
    pin = ImagePin(service="db", ref=pin_ref("myapp", "db", _d(20)), image_id=_d(20),
                   reason="autofix")
    ledger = _ledger(db=_entry(_d(1), _d(10)))
    found = find_digest_drift(ledger, [_container("db", _d(11))], pins=(pin,))
    assert [d.service for d in found] == ["db"]


def test_unidentified_service_is_not_drift(store) -> None:
    ledger = _ledger(db=_entry(None, _d(10)))
    assert find_digest_drift(ledger, [_container("db", _d(11))], pins=()) == ()


def test_service_outside_the_ledger_is_not_drift(store) -> None:
    assert find_digest_drift(_ledger(), [_container("web", _d(11))], pins=()) == ()


def test_missing_approved_image_is_drift(store) -> None:
    ledger = _ledger(db=_entry(_d(1), _d(10)))
    assert find_digest_drift(ledger, [_container("db", _d(10))], pins=()) == (
        DigestDrift(service="db", container="myapp-db-1", running_image_id=_d(10), approved_digest=_d(1),
                    approved_image_id=None),)


def test_docker_failure_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(ref: str) -> LocalImage | None:
        raise DockerError("docker image inspect failed: daemon down")
    monkeypatch.setattr(drift.docker_containers, "local_image", boom)
    ledger = _ledger(db=_entry(_d(1), _d(10)))
    with pytest.raises(DockerError):
        find_digest_drift(ledger, [_container("db", _d(10))], pins=())


def _db_store(store) -> Ledger:
    store[f"{REPO}@{_d(1)}"] = LocalImage(image_id=_d(10), repo_digests=())
    return _ledger(db=_entry(_d(1), _d(10)))


def test_two_replicas_one_drifted_reports_exactly_that_one(store) -> None:
    ledger = _db_store(store)
    found = find_digest_drift(ledger, [_container("db", _d(10), 1),
                                       _container("db", _d(11), 2)], pins=())
    assert [(d.service, d.container) for d in found] == [("db", "myapp-db-2")]


def test_several_services_only_the_drifted_one_is_reported(store) -> None:
    store[f"{REPO}@{_d(1)}"] = LocalImage(image_id=_d(10), repo_digests=())
    store[f"{REPO}@{_d(2)}"] = LocalImage(image_id=_d(20), repo_digests=())
    ledger = _ledger(db=_entry(_d(1), _d(10)), cache=_entry(_d(2), _d(20)))
    found = find_digest_drift(ledger, [_container("db", _d(10)), _container("cache", _d(21)),
                                       _container("web", _d(30))], pins=())
    assert [(d.service, d.container, d.running_image_id) for d in found] == [
        ("cache", "myapp-cache-1", _d(21))]


def test_stopped_container_on_a_wrong_image_is_reported(store) -> None:
    ledger = _db_store(store)
    found = find_digest_drift(ledger, [_container("db", _d(11), running=False)], pins=())
    assert [d.container for d in found] == ["myapp-db-1"]


def test_oneoff_container_is_not_the_service(store) -> None:
    ledger = _db_store(store)
    assert find_digest_drift(ledger, [_container("db", _d(11), oneoff=True)], pins=()) == ()


def test_the_fleet_lookup_answers_from_the_containers_images() -> None:
    from dataclasses import replace
    from boxmunge.supply_chain.drift import fleet_lookup
    on_tag = replace(_container("db", _d(10)), repo_digests=(f"postgres@{_d(1)}",))
    on_index = _container("cache", _d(2))
    local = fleet_lookup([on_tag, on_index])
    assert local(f"{REPO}@{_d(1)}") == _d(10)
    assert local(f"docker.io/library/redis@{_d(2)}") == _d(2)
    assert local(f"{REPO}@{_d(3)}") is None
    ledger = _ledger(db=_entry(_d(1)), cache=_entry(_d(2)))
    assert find_digest_drift(ledger, [on_tag, on_index], pins=(), local=local) == ()
    moved = _container("db", _d(11), 2)
    assert [d.container for d in find_digest_drift(
        ledger, [on_tag, moved], pins=(), local=fleet_lookup([on_tag, moved]))] == [moved.name]


def test_the_fleet_lookup_refuses_one_reference_on_two_images() -> None:
    from dataclasses import replace
    from boxmunge.supply_chain.drift import fleet_lookup
    a = replace(_container("db", _d(10)), repo_digests=(f"postgres@{_d(1)}",))
    b = replace(_container("db", _d(11), 2), repo_digests=(f"postgres@{_d(1)}",))
    with pytest.raises(DockerError, match="names two local images"):
        fleet_lookup([a, b])
