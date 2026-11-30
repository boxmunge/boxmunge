# SPDX-License-Identifier: Apache-2.0
"""Every production start runs the digest identity check (supply_chain.start_check).

The approved digests live in production's overlay beside the image pins,
and every production start keeps that overlay as
tests/test_image_pin_start_paths.py places it (that test enumerates the
starts from the source, so a new one is placed there). Each of them that
runs `compose up` goes through compose_guard.compose_up_checked, which
checks the digests with the pins: for production only, under the same
`switching` rule, before Compose runs.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from boxmunge import compose_guard
from boxmunge.compose_guard import ComposeRefused, compose_up_checked
from tests.test_image_pin_start_paths import STAGING, STARTS, _starts

P = "shop"
FILES = ["compose.yml", "compose.boxmunge.yml"]


def test_every_prod_start_path_is_one_the_digest_check_covers() -> None:
    """The starts are the image pins' list: placed there, covered here."""
    assert set(_starts()) == set(STARTS)
    assert any(group != STAGING for group in STARTS.values())


@pytest.fixture
def guarded(paths, monkeypatch):
    """compose_up_checked down to its image checks; records what each was asked."""
    asked: dict[str, list] = {"pins": [], "digests": [], "up": []}
    paths.project_dir(P).mkdir(parents=True)
    paths.project_compose_override(P).write_text("services: {}\n")
    model = {"services": {"db": {"image": "postgres:16-alpine"}}}
    monkeypatch.setattr(compose_guard, "check_start",
                        lambda *a, **kw: SimpleNamespace(model=model))
    monkeypatch.setattr(compose_guard.up_steps, "restore_build_names", lambda *a: None)
    monkeypatch.setattr(compose_guard.docker_containers, "absent_images", lambda images: [])
    monkeypatch.setattr(compose_guard, "staging_target", lambda *a: SimpleNamespace(
        cwd=paths.project_dir(P), project_directory=None, env_file=None, files=FILES,
        project_name=f"{P}-staging"))
    monkeypatch.setattr(compose_guard, "slot_dir", lambda *a: paths.project_dir(P))

    def check(name, answer=None):
        def run(paths_, project, overlay, starting, *, switching):
            asked[name].append((project, overlay, set(starting), switching))
            return answer
        return run
    monkeypatch.setattr(compose_guard, "pinned_image_problem", check("pins"))
    monkeypatch.setattr(compose_guard, "digest_identity_problem", check("digests"))
    monkeypatch.setattr(compose_guard, "compose_up",
                        lambda *a, **kw: asked["up"].append(kw))
    monkeypatch.setattr(compose_guard.up_steps, "recreate_without_image", lambda *a: None)
    monkeypatch.setattr(compose_guard.chown_hold, "after_start", lambda *a: None)
    monkeypatch.setattr(compose_guard.up_steps, "clear_copy_stop", lambda *a: None)
    monkeypatch.setattr(compose_guard.up_steps, "sweep_live_scripts", lambda *a: None)
    asked["check"] = check
    return asked


@pytest.mark.parametrize("kwargs, switching", [
    ({}, False), ({"deploying": True}, True), ({"txn": "01TXN"}, True)],
    ids=["restart", "deploy", "install-resume"])
def test_a_production_start_checks_the_digests_as_the_pins(
        paths, guarded, kwargs, switching) -> None:
    compose_up_checked(paths, P, component="test", compose_files=FILES, **kwargs)
    overlay = paths.project_compose_override(P)
    assert guarded["digests"] == [(P, overlay, {"db"}, switching)]
    assert guarded["digests"] == guarded["pins"]


def test_staging_is_not_checked(paths, guarded) -> None:
    compose_up_checked(paths, P, component="test", staging=True)
    assert guarded["digests"] == [] and guarded["up"]


def test_a_digest_problem_refuses_before_compose_runs(paths, guarded, monkeypatch) -> None:
    monkeypatch.setattr(compose_guard, "digest_identity_problem",
                        guarded["check"]("digests", "the overlay runs a tag"))
    with pytest.raises(ComposeRefused, match="the overlay runs a tag"):
        compose_up_checked(paths, P, component="test", compose_files=FILES)
    assert guarded["up"] == []
