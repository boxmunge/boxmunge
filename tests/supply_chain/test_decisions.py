# SPDX-License-Identifier: Apache-2.0
"""Supply-chain decision records."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from boxmunge.state import StateError
from boxmunge.supply_chain.decisions import (
    Decision, add_decision, pinned_services, read_decisions, remove_decision,
)
from boxmunge.supply_chain.verify import Identity

T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)
D1 = "sha256:" + "a" * 64
IDENTITY = Identity("https://token.actions.githubusercontent.com",
                    r"^https://github\.com/example/app/.+$", "ghcr.io/example/")
ATTESTATION = "I checked https://github.com/example/app/actions: the workflow that signs is ours."


def _ulid(n: int) -> str:
    return "01J" + str(n).rjust(23, "0")


def _pin(n: int = 1, service: str = "db") -> Decision:
    return Decision(id=_ulid(n), kind="pin", project="myapp", service=service,
                    repository="docker.io/library/postgres", digest=D1, identity=None,
                    reason="hold for the migration", attestation=None, actor="operator",
                    created_at=T0)


def _trust(project: str | None = "myapp", attestation: str | None = ATTESTATION) -> Decision:
    return Decision(id=_ulid(2), kind="trust", project=project, service=None, repository=None,
                    digest=None, identity=IDENTITY, reason="our own images",
                    attestation=attestation, actor="agent:claude", created_at=T0,
                    name="Example")


def test_decision_roundtrip_and_attestation_rule(paths) -> None:
    add_decision(paths, "myapp", _pin())
    add_decision(paths, "myapp", _trust())
    host = _trust(project=None, attestation=None)
    add_decision(paths, None, host)
    assert read_decisions(paths, "myapp") == (_pin(), _trust())
    assert read_decisions(paths, None) == (host,)
    doc = json.loads(paths.supply_chain_decisions("myapp").read_text())
    assert doc["version"] == 1
    assert doc["decisions"][1]["identity"] == {
        "issuer": IDENTITY.issuer, "subject_regexp": IDENTITY.subject_regexp,
        "match_prefix": IDENTITY.match_prefix, "source_repository": None}
    assert doc["decisions"][0]["created_at"] == "2026-12-01T03:10:00Z"
    assert paths.supply_chain_decisions(None).name == ".host.json"
    with pytest.raises(ValueError, match="attestation"):
        _trust(attestation=None)
    with pytest.raises(ValueError, match="attestation"):
        _trust(attestation="too short")
    with pytest.raises(ValueError, match="attestation"):
        _trust(project=None, attestation=ATTESTATION)
    with pytest.raises(ValueError, match="attestation"):
        Decision(**{**_pin().__dict__, "attestation": ATTESTATION})


@pytest.mark.parametrize("change, match", [
    ({"kind": "suppress"}, "kind"), ({"id": "not-a-ulid"}, "ulid"),
    ({"reason": ""}, "reason"), ({"reason": "x" * 501}, "reason"),
    ({"identity": IDENTITY}, "identity"), ({"service": None}, "service"),
    ({"digest": None}, "digest"), ({"project": None}, "project"),
])
def test_decision_refuses_a_bad_field(change, match) -> None:
    with pytest.raises(ValueError, match=match):
        Decision(**{**_pin().__dict__, **change})


def test_decision_file_corrupt_is_state_error(paths) -> None:
    path = paths.supply_chain_decisions("myapp")
    path.parent.mkdir(parents=True)
    path.write_text("{not json")
    with pytest.raises(StateError, match=str(path)):
        read_decisions(paths, "myapp")
    add_decision(paths, "demo", _pin().__class__(**{**_pin().__dict__, "project": "demo"}))
    doc = json.loads(paths.supply_chain_decisions("demo").read_text())
    del doc["decisions"][0]["actor"]
    paths.supply_chain_decisions("demo").write_text(json.dumps(doc))
    with pytest.raises(StateError, match="decisions"):
        read_decisions(paths, "demo")


@pytest.mark.parametrize("subject_regexp", [
    "^https://github.com/example/app/",      # unanchored: no final $
    r"^(?=https://)github\.com/x$",          # a lookahead: not RE2
    r"^https://github\.com/(a)\1$",          # a backreference: not RE2
])
def test_a_stored_identity_cosign_cannot_check_is_state_error(paths, subject_regexp) -> None:
    add_decision(paths, "myapp", _trust())
    path = paths.supply_chain_decisions("myapp")
    doc = json.loads(path.read_text())
    doc["decisions"][0]["identity"]["subject_regexp"] = subject_regexp
    path.write_text(json.dumps(doc))
    with pytest.raises(StateError, match=str(path)):
        read_decisions(paths, "myapp")


def test_a_decision_of_another_project_is_refused(paths) -> None:
    with pytest.raises(ValueError, match="demo"):
        add_decision(paths, "demo", _pin())


def test_remove_and_pinned_services(paths) -> None:
    assert read_decisions(paths, "myapp") == ()
    add_decision(paths, "myapp", _pin(1, "db"))
    add_decision(paths, "myapp", _pin(3, "cache"))
    add_decision(paths, "myapp", _trust())
    with pytest.raises(ValueError, match="already"):
        add_decision(paths, "myapp", _pin(1, "db"))
    assert pinned_services(paths, "myapp") == frozenset({"db", "cache"})
    assert remove_decision(paths, "myapp", _ulid(3)) == _pin(3, "cache")
    assert pinned_services(paths, "myapp") == frozenset({"db"})
    with pytest.raises(KeyError):
        remove_decision(paths, "myapp", _ulid(3))


@pytest.mark.parametrize("kind", ["skip_cooldown", "accept_drift"])
def test_one_shot_decisions_need_project_service_and_digest(kind) -> None:
    Decision(**{**_pin().__dict__, "kind": kind})
    with pytest.raises(ValueError, match="service"):
        Decision(**{**_pin().__dict__, "kind": kind, "service": None})


@pytest.mark.parametrize("change, match", [
    ({"service": "db"}, "service"), ({"digest": D1}, "digest"), ({"identity": None}, "identity"),
])
def test_a_trust_names_no_service_or_digest(change, match) -> None:
    with pytest.raises(ValueError, match=match):
        Decision(**{**_trust().__dict__, **change})


@pytest.mark.parametrize("version", [True, 1.0, 2])
def test_decisions_version_must_be_the_integer(paths, version) -> None:
    add_decision(paths, "myapp", _pin())
    path = paths.supply_chain_decisions("myapp")
    doc = json.loads(path.read_text())
    doc["version"] = version
    path.write_text(json.dumps(doc))
    with pytest.raises(StateError, match="version"):
        read_decisions(paths, "myapp")


def test_concurrent_adds_both_land(paths, monkeypatch) -> None:
    import threading
    import boxmunge.supply_chain.decisions as mod
    real_read = mod.read_decisions
    gate = threading.Barrier(2, timeout=0.5)

    def slow_read(p, project):
        result = real_read(p, project)
        try:
            gate.wait()
        except threading.BrokenBarrierError:
            pass
        return result

    monkeypatch.setattr(mod, "read_decisions", slow_read)
    threads = [threading.Thread(target=add_decision, args=(paths, "myapp", d))
               for d in (_pin(1, "db"), _pin(3, "cache"))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert {d.id for d in real_read(paths, "myapp")} == {_ulid(1), _ulid(3)}
    assert paths.supply_chain_govern("myapp").exists()


def test_add_decision_inside_update_decisions_raises(paths) -> None:
    import threading
    from boxmunge.supply_chain.decisions import update_decisions
    out: dict[str, BaseException] = {}

    def nested() -> None:
        def change(ds):
            add_decision(paths, "myapp", _pin())
            return ds
        try:
            update_decisions(paths, "myapp", change)
        except BaseException as e:  # noqa: BLE001 - compared below
            out["e"] = e
    worker = threading.Thread(target=nested, daemon=True)
    worker.start()
    worker.join(5)
    assert not worker.is_alive(), "update_decisions hung on its own lock"
    assert isinstance(out.get("e"), RuntimeError) and "re-entrant lock" in str(out["e"])
    assert read_decisions(paths, "myapp") == ()


def test_check_then_add_is_atomic(paths) -> None:
    """Two threads each add a pin of db only if db has none: one lands."""
    import threading
    import time
    from boxmunge.supply_chain.decisions import update_decisions
    errors: list[str] = []

    def pin_once(n: int) -> None:
        def change(ds):
            if any(d.kind == "pin" and d.service == "db" for d in ds):
                raise ValueError("db is already pinned")
            time.sleep(0.2)  # without the lock the other thread checks now
            return (*ds, _pin(n, "db"))
        try:
            update_decisions(paths, "myapp", change)
        except ValueError as e:
            errors.append(str(e))

    threads = [threading.Thread(target=pin_once, args=(n,)) for n in (1, 3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(read_decisions(paths, "myapp")) == 1
    assert errors == ["db is already pinned"]


def test_update_decisions_refuses_another_projects_decision(paths) -> None:
    from boxmunge.supply_chain.decisions import update_decisions
    with pytest.raises(ValueError, match="demo"):
        update_decisions(paths, "demo", lambda ds: (_pin(),))
