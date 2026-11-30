# SPDX-License-Identifier: Apache-2.0
"""Caddy goes through the nightly gate like a project.

Caddy's ledger entry starts as install.sh's seed leaves it: the release
floor approved (`how=floor`) with no image ID. Its first container-update
run identifies the image it runs; a new digest then waits out the cooldown,
and its apply re-renders caddy/compose.override.yml before Caddy is
recreated from it, so Caddy runs `docker.io/library/caddy@<approved>`.
"""
from __future__ import annotations

import pytest

from boxmunge.container_update import update_target_locked
from boxmunge.container_update_targets import build_targets
from boxmunge.paths import BoxPaths
from boxmunge.supply_chain import caddy_digest
from boxmunge.supply_chain.gate import StepKind
from boxmunge.supply_chain.ledger import read_ledger
from tests.container_update_fakes import DAY, T0, DigestDocker, digest, image_id

REF = "caddy:2-alpine"
REPO = "docker.io/library/caddy"


@pytest.fixture
def paths(tmp_path):
    p = BoxPaths(root=tmp_path / "bm")
    p.config.mkdir(parents=True)
    p.projects.mkdir(parents=True)
    p.caddy.mkdir(parents=True)
    (p.caddy / "compose.yml").write_text(
        f"services:\n  caddy:\n    image: {REF}\n    container_name: boxmunge-caddy\n")
    return p


@pytest.fixture
def caddy(paths, tmp_path, monkeypatch, fake_containers):
    """Caddy as a fresh install leaves it: the floor seeded and rendered,
    then Caddy started from the override."""
    docker = DigestDocker(monkeypatch, fake_containers, paths, "caddy", {"caddy": REF})
    floor = tmp_path / "floor.yml"
    floor.write_text(f"services:\n  caddy:\n    image: {REF}@{digest(1)}\n")
    caddy_digest.seed(paths, floor, T0 - 10 * DAY)
    docker._create()
    return docker


def _target(paths, *, hours=24, strategy="leave_broken"):
    config = {"container_updates": {"strategy": strategy},
              "security": {"cooldown_hours": hours}}
    (target,) = [t for t in build_targets(paths, config) if t.is_caddy]
    return target


def _entry(paths):
    return read_ledger(paths, "caddy").services["caddy"]


def _override(paths) -> str:
    return (paths.caddy / "compose.override.yml").read_text()


def test_caddy_new_digest_soaks_like_a_project(paths, caddy) -> None:
    seeded = _entry(paths)
    assert (seeded.approved.digest, seeded.approved.how, seeded.image_id) == (
        digest(1), "floor", None)
    caddy.publish(REF, 2)

    result = update_target_locked(paths, _target(paths))
    assert result["status"] == "no_change", result["reason"]
    (step,) = result["plan"]
    assert (step.kind, step.digest) == (StepKind.SOAKING, digest(2))
    assert caddy.pulls() == [] and caddy.ups == 0
    entry = _entry(paths)
    # The first run identifies the image the floor approval runs.
    assert entry.image_id == image_id(1)
    assert entry.approved == seeded.approved
    assert f"{REPO}@{digest(1)}" in _override(paths)

    caddy.now = T0 + DAY
    result = update_target_locked(paths, _target(paths))
    assert result["status"] == "succeeded", result["reason"]
    assert caddy.pulls() == [f"{REPO}@{digest(2)}"]
    assert caddy.running() == {"caddy": image_id(2)}
    entry = _entry(paths)
    assert (entry.approved.digest, entry.approved.how, entry.image_id) == (
        digest(2), "cooldown", image_id(2))
    assert result["previous_digests"] == {"caddy": digest(1)}
    assert result["current_digests"] == {"caddy": digest(2)}


def test_caddy_recreate_runs_override_digest(paths, caddy, monkeypatch) -> None:
    ups: list[tuple[list[str], str | None, str]] = []
    fake_up = caddy._up

    def up(stack_dir, *, compose_files, project_name, **kwargs):
        ups.append((list(compose_files), project_name, _override(paths)))
        fake_up()
    monkeypatch.setattr("boxmunge.compose_guard.compose_up", up)
    target = _target(paths, hours=0, strategy="rollback_to_previous")
    assert target.compose_files == ["compose.yml", "compose.override.yml"]

    caddy.publish(REF, 2)
    caddy.health[image_id(2)] = "unhealthy"
    result = update_target_locked(paths, target)
    assert result["status"] == "failed" and result["rollback_succeeded"] is True
    # Recreated on the new approval, then on the floor's again: each time
    # from both files, with the override already naming what to run.
    assert [(files, name) for files, name, _ in ups] == [
        (["compose.yml", "compose.override.yml"], "caddy")] * 2
    assert f"{REPO}@{digest(2)}" in ups[0][2]
    assert f"{REPO}@{digest(1)}" in ups[1][2]
    assert caddy.running() == {"caddy": image_id(1)}
    entry = _entry(paths)
    assert (entry.approved.digest, entry.approved.how, entry.last_failed) == (
        digest(1), "floor", digest(2))
