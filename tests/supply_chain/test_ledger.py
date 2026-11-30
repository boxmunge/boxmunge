# SPDX-License-Identifier: Apache-2.0
"""The per-target digest ledger: its record, observe/approve/fail, the overlay's images."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from boxmunge.paths import InvalidProjectName
from boxmunge.state import StateError
from boxmunge.supply_chain.ledger import (
    SEEN_KEPT, Approval, Entry, Ledger, Seen, Untracked, Verification, approve, fail,
    observe,
    overlay_images, read_ledger, update_ledger,
)

T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)


def _d(n: int) -> str:
    return "sha256:" + f"{n:x}".rjust(64, "0")


def _entry(**kw) -> Entry:
    base = dict(ref="postgres:16-alpine", repository="docker.io/library/postgres",
                approved=None, image_id=None, seen=(), last_failed=None, verified=None)
    return Entry(**{**base, **kw})


TRUST_ID = "01JDQ8V7Z3K4M5N6P7Q8R9S0TV"


@pytest.mark.parametrize("source, decision_id", [
    ("baseline", TRUST_ID), ("project", None), ("host", "not-a-ulid"), ("elsewhere", None)])
def test_verification_source_and_decision_id_agree(source, decision_id) -> None:
    with pytest.raises(ValueError):
        Verification(_d(1), "p", T0, source, decision_id)


def _put(paths, target: str, ledger: Ledger) -> Ledger:
    return update_ledger(paths, target, lambda _old: ledger)


def _full() -> Ledger:
    db = _entry(approved=Approval(_d(1), "deploy", T0), image_id=_d(9),
                seen=(Seen(_d(1), T0, T0), Seen(_d(2), T0 + timedelta(hours=1), T0 + timedelta(hours=1))),
                last_failed=_d(3),
                verified=Verification(_d(1), "postgres", T0, "project", TRUST_ID))
    base = _entry(ref="python:3.13-alpine", repository="docker.io/library/python",
                  approved=Approval(_d(4), "cooldown", T0), seen=(Seen(_d(4), T0, T0),))
    return Ledger(target="myapp", services={"db": db}, bases={"web": {base.ref: base}},
                  untracked={"web": (Untracked("${BASE}", "the build ARG BASE has no value"),)})


def test_roundtrip_every_field(paths) -> None:
    ledger = _full()
    _put(paths, "myapp", ledger)
    assert read_ledger(paths, "myapp") == ledger
    doc = json.loads(paths.supply_chain_ledger("myapp").read_text())
    assert doc["version"] == 1 and doc["target"] == "myapp"
    db = doc["services"]["db"]
    assert db["approved"] == {"digest": _d(1), "how": "deploy", "at": "2026-12-01T03:10:00Z"}
    assert db["seen"][1] == {"digest": _d(2), "first_seen": "2026-12-01T04:10:00Z",
                             "last_seen": "2026-12-01T04:10:00Z"}
    assert db["verified"] == {"digest": _d(1), "publisher": "postgres",
                              "at": "2026-12-01T03:10:00Z", "source": "project",
                              "decision_id": TRUST_ID}
    base = doc["bases"]["web"]["python:3.13-alpine"]
    assert set(base) == {"repository", "approved", "seen", "last_failed", "verified"}
    assert doc["untracked"] == {"web": [{"from": "${BASE}",
                                         "why": "the build ARG BASE has no value"}]}


def test_no_file_is_an_empty_ledger(paths) -> None:
    assert read_ledger(paths, "myapp") == Ledger("myapp", {}, {})


def test_caddy_is_a_target_and_names_are_validated(paths) -> None:
    _put(paths, "caddy", Ledger("caddy", {}, {}))
    assert read_ledger(paths, "caddy") == Ledger("caddy", {}, {})
    with pytest.raises(InvalidProjectName):
        paths.supply_chain_ledger("../x")


def test_missing_field_is_corrupt(paths) -> None:
    _put(paths, "myapp", _full())
    path = paths.supply_chain_ledger("myapp")
    doc = json.loads(path.read_text())
    del doc["services"]["db"]["last_failed"]
    path.write_text(json.dumps(doc))
    with pytest.raises(StateError, match=str(path)):
        read_ledger(paths, "myapp")


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(version=2),
    lambda d: d.update(version=True),
    lambda d: d.update(version=1.0),
    lambda d: d["services"].update({"": d["services"]["db"]}),
    lambda d: d.update(target="other"),
    lambda d: d["services"]["db"]["approved"].update(how="guess"),
    lambda d: d["services"]["db"]["approved"].update(at="2026-12-01T03:10:00"),
    lambda d: d["services"]["db"].update(image_id="nope"),
    lambda d: d["bases"]["web"]["python:3.13-alpine"].update(image_id=None),
    lambda d: d.pop("untracked"),
    lambda d: d["untracked"]["web"][0].pop("why"),
    lambda d: d["untracked"]["web"][0].update(why=""),
    lambda d: d["untracked"].update(web={"from": "x", "why": "y"}),
    lambda d: d["services"]["db"]["seen"][0].pop("last_seen"),     # a ledger from before
    lambda d: d["services"]["db"]["seen"][1].update(last_seen="2026-12-01T03:00:00Z"),
])
def test_a_record_not_in_shape_is_corrupt(paths, mutate) -> None:
    _put(paths, "myapp", _full())
    path = paths.supply_chain_ledger("myapp")
    doc = json.loads(path.read_text())
    mutate(doc)
    path.write_text(json.dumps(doc))
    with pytest.raises(StateError, match="ledger"):
        read_ledger(paths, "myapp")


def test_write_refuses_another_targets_ledger(paths) -> None:
    with pytest.raises(ValueError):
        _put(paths, "demo", _full())


def test_observe_adds_once() -> None:
    entry = observe(_entry(), _d(1), T0)
    assert entry.seen == (Seen(_d(1), T0, T0),)
    again = observe(entry, _d(1), T0 + timedelta(days=1))
    assert again.seen == (Seen(_d(1), T0, T0 + timedelta(days=1)),)
    assert observe(again, _d(1), T0).seen == again.seen     # never moves back


def test_prune_keeps_approved() -> None:
    entry = approve(observe(_entry(), _d(0), T0), _d(0), "deploy", T0, _d(99))
    for n in range(1, 10):
        entry = observe(entry, _d(n), T0 + timedelta(days=n))
    assert len(entry.seen) == SEEN_KEPT + 1 == 9
    assert entry.seen[0].digest == _d(0)
    assert [s.digest for s in entry.seen[1:]] == [_d(n) for n in range(2, 10)]


def test_prune_without_approved_keeps_eight() -> None:
    entry = _entry()
    for n in range(10):
        entry = observe(entry, _d(n), T0 + timedelta(days=n))
    assert [s.digest for s in entry.seen] == [_d(n) for n in range(2, 10)]


def test_approve_clears_last_failed_only_when_the_digest_changes() -> None:
    entry = fail(approve(_entry(), _d(1), "deploy", T0, _d(9)), _d(2))
    assert entry.last_failed == _d(2)
    same = approve(entry, _d(1), "promote", T0, _d(9))
    assert same.last_failed == _d(2) and same.approved == Approval(_d(1), "promote", T0)
    moved = approve(entry, _d(3), "cooldown", T0, _d(8))
    assert moved.last_failed is None and moved.image_id == _d(8)


def test_entry_refuses_a_bad_digest_or_naive_time() -> None:
    with pytest.raises(ValueError):
        Seen("sha256:short", T0, T0)
    with pytest.raises(ValueError):
        Seen(_d(1), datetime(2026, 12, 1), datetime(2026, 12, 1))
    with pytest.raises(ValueError):
        _entry(seen=(Seen(_d(1), T0, T0), Seen(_d(1), T0, T0)))


def test_overlay_images_skips_unidentified() -> None:
    ledger = Ledger("myapp", {
        "db": _entry(approved=Approval(_d(1), "deploy", T0), image_id=_d(9)),
        "cache": _entry(ref="redis:7", repository="docker.io/library/redis", image_id=_d(8)),
    }, {})
    assert overlay_images(ledger) == {"db": f"docker.io/library/postgres@{_d(1)}"}


@pytest.mark.parametrize("bad", ["", "..", "a/b", "system", "shop-staging"])
def test_every_supply_chain_path_validates_the_name(paths, bad) -> None:
    for method in (paths.supply_chain_ledger, paths.supply_chain_decisions,
                   paths.supply_chain_govern):
        with pytest.raises(InvalidProjectName):
            method(bad)
    for method in (paths.supply_chain_decisions, paths.supply_chain_govern):
        with pytest.raises(InvalidProjectName):
            method("caddy")
    assert paths.supply_chain_govern(None) == paths.supply_chain_govern_dir / ".host.lock"
    assert paths.supply_chain_notices("myapp") == paths.supply_chain_dir / "notices" / \
        "myapp.json"


def test_a_pruned_digest_seen_again_starts_its_cooldown_over() -> None:
    entry = _entry()
    for n in range(SEEN_KEPT + 1):
        entry = observe(entry, _d(n), T0 + timedelta(days=n))
    assert _d(0) not in {s.digest for s in entry.seen}
    later = T0 + timedelta(days=30)
    again = observe(entry, _d(0), later)
    assert Seen(_d(0), later, later) in again.seen


def test_ledger_keys_are_named() -> None:
    ledger = _full()
    with pytest.raises(ValueError, match="name"):
        Ledger("myapp", {"": ledger.services["db"]}, {})
    with pytest.raises(ValueError, match="base"):
        Ledger("myapp", {}, {"web": {"other:1": ledger.bases["web"]["python:3.13-alpine"]}})


def test_concurrent_updates_both_land(paths, monkeypatch) -> None:
    """Two writers interleaving read-modify-write: the lock keeps both."""
    import threading
    import boxmunge.supply_chain.ledger as ledger_mod
    real_read = ledger_mod.read_ledger
    gate = threading.Barrier(2, timeout=0.5)

    def slow_read(p, t):
        result = real_read(p, t)
        try:
            gate.wait()  # without the lock both reads happen before either write
        except threading.BrokenBarrierError:
            pass
        return result

    monkeypatch.setattr(ledger_mod, "read_ledger", slow_read)

    def add(service: str) -> None:
        update_ledger(paths, "myapp", lambda old: Ledger(
            "myapp", {**old.services, service: _entry(image_id=_d(7))}, old.bases))

    threads = [threading.Thread(target=add, args=(s,)) for s in ("db", "cache")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert set(real_read(paths, "myapp").services) == {"db", "cache"}
    assert paths.supply_chain_ledger_lock("myapp").exists()
    assert paths.supply_chain_ledger_lock("caddy").name == "caddy.ledger.lock"


def test_update_ledger_inside_its_own_change_raises(paths) -> None:
    """Re-entry fails loudly; it must not wait on itself for ever."""
    import threading
    out: dict[str, BaseException] = {}

    def nested() -> None:
        try:
            update_ledger(paths, "myapp", lambda old: update_ledger(paths, "myapp", lambda o: o))
        except BaseException as e:  # noqa: BLE001 - compared below
            out["e"] = e
    worker = threading.Thread(target=nested, daemon=True)
    worker.start()
    worker.join(5)
    assert not worker.is_alive(), "update_ledger hung on its own lock"
    assert isinstance(out.get("e"), RuntimeError) and "re-entrant lock" in str(out["e"])
    # the lock is released after the failure
    _put(paths, "myapp", Ledger("myapp", {}, {}))


def test_record_times_are_the_action_apis_format() -> None:
    """timestamps.py keeps its own copy of the format (supply_chain does not
    import boxmunge.api); it must not drift from what the API returns."""
    import re as _re
    from boxmunge.api.timefmt import TIMESTAMP_PATTERN, format_utc
    from boxmunge.supply_chain.timestamps import _STORED, parse_z, to_z
    assert _STORED.pattern == TIMESTAMP_PATTERN
    for moment in (T0, T0.replace(microsecond=5),
                   T0.astimezone(timezone(timedelta(hours=5)))):
        assert to_z(moment) == format_utc(moment)
        assert _re.fullmatch(TIMESTAMP_PATTERN, to_z(moment))
        assert parse_z(to_z(moment), "t") == moment
