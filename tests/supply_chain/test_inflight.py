# SPDX-License-Identifier: Apache-2.0
"""The in-flight record of a container update, and the health check that shows it."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from boxmunge.state import StateError
from boxmunge.supply_chain.inflight import (
    InFlight, Pending, clear_inflight, inflight_targets, read_inflight, write_inflight,
)
from boxmunge.supply_chain.ledger import Approval

T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)
D1, D2 = ("sha256:" + c * 64 for c in "12")


def _record(target="myapp") -> InFlight:
    return InFlight(target, T0, {"web": Pending(D2, "cooldown", Approval(D1, "deploy", T0),
                                                D1, None, False),
                                 "db": Pending(D2, "cooldown", None, None, D1, True)})


def test_round_trip_and_clear(paths) -> None:
    assert read_inflight(paths, "myapp") is None
    write_inflight(paths, _record())
    write_inflight(paths, _record("caddy"))
    assert read_inflight(paths, "myapp") == _record()
    assert inflight_targets(paths) == ["caddy", "myapp"]
    clear_inflight(paths, "myapp")
    assert read_inflight(paths, "myapp") is None and inflight_targets(paths) == ["caddy"]


@pytest.mark.parametrize("text", ["{", '{"version": 1}', "[]"])
def test_a_corrupt_record_is_a_state_error_naming_the_file(paths, text) -> None:
    path = paths.supply_chain_inflight("myapp")
    path.parent.mkdir(parents=True)
    path.write_text(text)
    with pytest.raises(StateError, match=str(path)):
        read_inflight(paths, "myapp")


def test_a_link_is_refused(paths, tmp_path) -> None:
    path = paths.supply_chain_inflight("myapp")
    path.parent.mkdir(parents=True)
    path.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(StateError):
        read_inflight(paths, "myapp")


def test_the_health_check_shows_an_interrupted_update(paths) -> None:
    from boxmunge.health_checks.container_updates import check_container_updates
    write_inflight(paths, _record())
    check = check_container_updates(paths)
    assert check.status == "warn"
    assert "an update of myapp was interrupted at 2026-12-01T03:10:00Z" in check.detail
