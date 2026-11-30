# SPDX-License-Identifier: Apache-2.0
"""Promote approves what stage ran; rollback restores what its target ran.

Stage records the digests staging runs in the slot (`image-digests.json`)
and promote runs and approves exactly those, resolving nothing: a tag
that moved between the two changes nothing. Every switch records its
release's digests in the deploy state, and the history keeps them, so a
rollback restores its target's digests even when a tag shared across
releases has moved since.
"""
from __future__ import annotations

import json

import pytest
import yaml

from boxmunge.commands import deploy_images as di
from boxmunge.commands.deploy import run_deploy
from boxmunge.commands.promote_cmd import run_promote
from boxmunge.commands.rollback import run_rollback
from boxmunge.commands.stage_cmd import run_stage
from boxmunge.project_registry import add_project
from boxmunge.release_target import DeployRefused, production_target
from boxmunge.staged_release import (
    SLOT_DIGESTS, STAGING_OVERLAY, load_slot_digests, slot_dir, write_slot_digests,
)
from boxmunge.state import StateError, read_state
from boxmunge.supply_chain.ledger import Untracked, read_ledger
from boxmunge.supply_chain.release_digests import ReleaseDigests
from boxmunge.supply_chain.release_record import digests_doc, history_digests, parse_digests
from tests.bundle_helpers import place_bundle
from tests.stage_helpers import V1, V2, staging_docker_off

P = "myapp"
NGINX = "docker.io/library/nginx"


def _d(n: int) -> str:
    return "sha256:" + f"{n:x}".rjust(64, "0")


def _rd(n: int) -> ReleaseDigests:
    return ReleaseDigests({"web": (NGINX, _d(n))}, {}, {"web": "nginx"}, {"web": _d(100 + n)})


class Registry:
    """What the shared `nginx` tag names now; the release step resolves to
    it, unless it is handed the digests a release recorded."""

    def __init__(self) -> None:
        self.tag = _d(1)
        self.calls: list[tuple[str, ReleaseDigests | None]] = []


@pytest.fixture
def registry(monkeypatch) -> Registry:
    reg = Registry()

    def prepare(paths, target, manifest, *, component, pull, render, rollback=False,
                refetch=frozenset(), recorded=None):
        reg.calls.append((component, recorded))
        digests = recorded if recorded is not None else ReleaseDigests(
            {"web": (NGINX, reg.tag)}, {}, {"web": "nginx"}, {"web": _d(99)})
        render(digests)
        return di.ReleasePrep({}, digests)
    monkeypatch.setattr(di, "prepare_release_users", prepare)
    return reg


def _bundles(paths) -> None:
    add_project(P, paths)
    for ts, version in ((V1, "v1"), (V2, "v2")):
        place_bundle(paths, timestamp=ts, files={"VERSION": f"{version}\n"})


def _overlay_image(paths) -> str:
    doc = yaml.safe_load(paths.project_compose_override(P).read_text())
    return doc["services"]["web"]["image"]


def _approved(paths):
    return read_ledger(paths, P).services["web"].approved


def test_promote_runs_exactly_the_staged_digests_even_if_prod_tag_moved(
        paths, registry) -> None:
    _bundles(paths)
    with staging_docker_off():
        assert run_deploy(P, paths, ref=V1) == 0
        registry.tag = _d(2)
        assert run_stage(P, paths, ref=V2) == 0
        staged = load_slot_digests(slot_dir(paths, P))
        assert staged.images == {"web": (NGINX, _d(2))}
        overlay = yaml.safe_load((slot_dir(paths, P) / STAGING_OVERLAY).read_text())
        assert overlay["services"]["web"]["image"] == f"{NGINX}@{_d(2)}"
        registry.tag = _d(3)  # the tag moved after the stage
        assert run_promote(P, paths) == 0
    assert registry.calls[-1] == ("promote", staged)
    approved = _approved(paths)
    assert (approved.digest, approved.how) == (_d(2), "promote")
    assert _overlay_image(paths) == f"{NGINX}@{_d(2)}"


def test_slot_without_digests_refuses_promote_naming_stage(paths, registry, capsys) -> None:
    _bundles(paths)
    with staging_docker_off():
        assert run_deploy(P, paths, ref=V1) == 0
        registry.tag = _d(2)
        assert run_stage(P, paths, ref=V2) == 0
        (slot_dir(paths, P) / SLOT_DIGESTS).unlink()
        assert run_promote(P, paths) == 1
    err = capsys.readouterr().err
    assert SLOT_DIGESTS in err and f"stage {P}" in err
    assert [c for c, _ in registry.calls] == ["deploy", "stage"]
    assert _approved(paths).digest == _d(1)
    assert _overlay_image(paths) == f"{NGINX}@{_d(1)}"


def test_rollback_restores_the_digests_its_target_ran_after_the_shared_tag_moved(
        paths, registry) -> None:
    _bundles(paths)
    with staging_docker_off():
        assert run_deploy(P, paths, ref=V1) == 0
        registry.tag = _d(2)
        assert run_deploy(P, paths, ref=V2) == 0
        state = read_state(paths.project_deploy_state(P))
        assert history_digests(state, f"{P}-{V1}").images == {"web": (NGINX, _d(1))}
        assert history_digests(state, f"{P}-{V2}").images == {"web": (NGINX, _d(2))}
        assert run_rollback(P, paths, yes=True) == 0
    assert all(rec is not None and rec.images["web"] == (NGINX, _d(1))
               for comp, rec in registry.calls if comp == "rollback")
    approved = _approved(paths)
    assert (approved.digest, approved.how) == (_d(1), "deploy")
    assert _overlay_image(paths) == f"{NGINX}@{_d(1)}"


def test_rollback_to_a_release_with_no_recorded_digests_resolves_them_and_says_so(
        paths, registry, capsys) -> None:
    _bundles(paths)
    with staging_docker_off():
        assert run_deploy(P, paths, ref=V1) == 0
        assert run_deploy(P, paths, ref=V2) == 0
        state_path = paths.project_deploy_state(P)
        state = read_state(state_path)
        del state["history"][0]["digests"]  # recorded before digests were
        state_path.write_text(json.dumps(state))
        assert run_rollback(P, paths, yes=True) == 0
    assert "no image digests were recorded" in capsys.readouterr().out
    assert all(rec is None for comp, rec in registry.calls if comp == "rollback")


def test_slot_digests_round_trip_and_a_corrupt_record_is_refused(tmp_path) -> None:
    rd = ReleaseDigests(
        {"web": (NGINX, _d(1))},
        {"app": {"python:3.13": ("docker.io/library/python", _d(2))}},
        {"web": "nginx"}, {"web": _d(3)},
        written=frozenset({("web", None), ("app", "python:3.13")}),
        untracked={"app": (Untracked("$BASE", "an ARG with no value"),)},
        unpinned=frozenset({("app", "python:3.13")}),
        local=frozenset({("app", "alpine")}))
    write_slot_digests(tmp_path, rd)
    assert load_slot_digests(tmp_path) == rd
    assert parse_digests(json.loads(json.dumps(digests_doc(rd)))) == rd
    doc = digests_doc(rd)
    del doc["images"]["web"]["image_id"]
    (tmp_path / SLOT_DIGESTS).write_text(json.dumps(doc))
    with pytest.raises(StateError, match="image_id"):
        load_slot_digests(tmp_path)
    (tmp_path / SLOT_DIGESTS).unlink()
    with pytest.raises(StateError, match="missing"):
        load_slot_digests(tmp_path)


def _project(paths) -> None:
    pdir = paths.project_dir(P)
    pdir.mkdir(parents=True)
    (pdir / "compose.yml").write_text("services:\n  web:\n    image: nginx\n")


def test_build_and_pull_with_recorded_digests_resolves_nothing(paths, monkeypatch) -> None:
    """The recorded digests are rendered before the pull, so a missing
    image is fetched by its digest, never by its moved tag."""
    events: list = []
    monkeypatch.setattr(di, "_run", lambda cmd, **kw: events.append(("run", cmd[-5:])))
    monkeypatch.setattr(di, "resolve_release_digests",
                        lambda *a, **k: pytest.fail("resolved again"))
    _project(paths)
    decided, digests = di.build_and_pull(
        production_target(paths, P), {"web": {"image": "nginx"}}, frozenset({"web"}),
        pull=True, ledger=read_ledger(paths, P), rerun="stage myapp",
        render=lambda rd: events.append(("render", rd)), recorded=_rd(2))
    assert digests == _rd(2)
    assert decided == {"web": f"{NGINX}@{_d(2)}"}
    assert events == [("render", _rd(2)),
                      ("run", ["pull", "--ignore-buildable", "--policy", "missing", "web"])]


def test_recorded_digests_that_do_not_cover_the_release_are_refused(paths, monkeypatch) -> None:
    monkeypatch.setattr(di, "_run", lambda cmd, **kw: pytest.fail("pulled"))
    _project(paths)
    with pytest.raises(DeployRefused, match="stage myapp"):
        di.build_and_pull(
            production_target(paths, P), {"web": {"image": "nginx"}, "db": {"image": "pg"}},
            pull=True, ledger=read_ledger(paths, P), rerun="stage myapp",
            render=lambda rd: None, recorded=_rd(2))
