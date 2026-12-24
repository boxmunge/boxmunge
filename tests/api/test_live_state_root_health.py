# SPDX-License-Identifier: Apache-2.0
"""apid's live-state health never runs root's checks, and always shows root's
record for them, even though apid's worker runs as root (in a sandbox where
those checks would misreport). The CLI run as root still runs all of them."""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import pytest

from boxmunge import root_health
from boxmunge.api.host import LiveHost
from boxmunge.api.live_state.health import HealthTiers
from boxmunge.commands import health_cmd
from boxmunge.commands.health_cmd import HealthCheck, collect_health

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
WALL = "2026-12-18T12:00:00Z"


class _Frozen(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW


@pytest.fixture(autouse=True)
def _as_root_with_trusted_record(monkeypatch):
    """Tests run unprivileged: their record is owned by their uid."""
    monkeypatch.setattr(root_health, "TRUSTED_UID", os.getuid())
    monkeypatch.setattr(root_health, "datetime", _Frozen)


def _write_then_be_root(monkeypatch, paths, checks, at) -> None:
    """Root's record (if any), then claim to be root as apid's worker is (os
    is shared, so the record's own chown must come first)."""
    if checks is not None:
        root_health.write_record(paths, checks, now=at)
    monkeypatch.setattr(health_cmd.os, "geteuid", lambda: 0)


@pytest.fixture
def ran(monkeypatch):
    """The checks that ran: two root-only checks (one per tier) and two others."""
    names: list[str] = []

    def check(name: str):
        def run() -> HealthCheck:
            names.append(name)
            return HealthCheck(name, "ok", f"{name} live")
        return run
    order = ["permissions", "age-key", "docker", "ufw"]
    assert {"age-key", "ufw"} <= root_health.ROOT_CHECKS
    assert {"permissions", "docker"}.isdisjoint(root_health.ROOT_CHECKS)
    monkeypatch.setattr(health_cmd, "_checks", lambda paths: [(n, check(n)) for n in order])
    return names


def _collect(paths) -> dict:
    tiers = HealthTiers(LiveHost(paths), paths)
    for tier in ("fast", "slow"):
        tiers.run(tier, now=0.0, wall=WALL)
    return tiers.answer()


def test_the_collector_runs_no_root_check_and_shows_roots_record_as_root(paths, ran, monkeypatch):
    _write_then_be_root(monkeypatch, paths, [HealthCheck("ufw", "warn", "ufw is inactive"),
                                             HealthCheck("age-key", "ok", "key present")],
                        NOW - timedelta(minutes=2))
    answer = _collect(paths)
    assert sorted(ran) == ["docker", "permissions"]
    assert [c["name"] for c in answer["checks"]] == ["permissions", "age-key", "docker", "ufw"]
    rows = {c["name"]: c for c in answer["checks"]}
    assert rows["ufw"]["status"] == "warn"
    assert rows["ufw"]["detail"] == "ufw is inactive (root's check, 2 min ago)"
    assert rows["ufw"]["tier"] == "root" and rows["ufw"]["checked_at"] is not None
    assert rows["age-key"]["tier"] == "root"
    assert rows["docker"]["tier"] == "slow" and rows["docker"]["detail"] == "docker live"
    assert root_health.NAME not in rows


@pytest.mark.parametrize("age", [None, timedelta(minutes=20)])
def test_the_collector_without_a_fresh_record_shows_one_warn(paths, ran, age, monkeypatch):
    _write_then_be_root(monkeypatch, paths,
                        None if age is None else [HealthCheck("ufw", "ok", "active")],
                        None if age is None else NOW - age)
    answer = _collect(paths)
    assert sorted(ran) == ["docker", "permissions"]
    names = [c["name"] for c in answer["checks"]]
    assert names == ["permissions", "docker", root_health.NAME]
    warn = answer["checks"][-1]
    assert warn["status"] == "warn" and warn["tier"] == "root"
    assert answer["exit_code"] == 1


def test_the_cli_as_root_runs_every_check_live(paths, ran, monkeypatch):
    _write_then_be_root(monkeypatch, paths, [HealthCheck("ufw", "warn", "ufw is inactive")],
                        NOW - timedelta(minutes=2))
    rows = {c.name: c for c in collect_health(paths).checks}
    assert sorted(ran) == ["age-key", "docker", "permissions", "ufw"]
    assert rows["ufw"].detail == "ufw live"
    assert root_health.NAME not in rows
