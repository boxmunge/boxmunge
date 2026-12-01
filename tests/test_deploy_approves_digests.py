# SPDX-License-Identifier: Apache-2.0
"""Deploy, promote and rollback approve the digests they run, at once.

The cooldown holds only unattended changes: an explicit release switch
runs the images it names and records their digests as approved
(`how=deploy`, `promote`), a first deploy included. Its overlay runs the
same digests, so the plain restart after it passes the start's digest
check (supply_chain.start_check). A redeploy pulls only missing images:
it never fetches a moved tag. supply_chain/test_release_digests.py covers
the resolution itself.
"""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from boxmunge.bind_sources import OVERLAY, refresh_control_hash
from boxmunge.commands import deploy_images as di
from boxmunge.commands.deploy import run_deploy
from boxmunge.commands.promote_cmd import run_promote
from boxmunge.commands.rollback import run_rollback
from boxmunge.commands.stage_cmd import run_stage
from boxmunge.compose import render_compose_override
from boxmunge.compose_guard import ComposeRefused, compose_up_checked
from boxmunge.docker_containers import LocalImage
from boxmunge.manifest import load_manifest
from boxmunge.project_registry import add_project
from boxmunge.release_target import production_target
from boxmunge.supply_chain import release_digests
from boxmunge.supply_chain.ledger import Approval, Ledger, read_ledger
from boxmunge.supply_chain.release_digests import ReleaseDigests
from boxmunge.staged_release import STAGING_OVERLAY, slot_dir
from tests.bundle_helpers import place_bundle
from tests.stage_helpers import V1, V2, staging_docker_off

P = "myapp"
NGINX = "docker.io/library/nginx"
FILES = ["compose.yml", "compose.boxmunge.yml"]


def _d(n: int) -> str:
    return "sha256:" + f"{n:x}".rjust(64, "0")


DIGEST = {"v1": _d(1), "v2": _d(2)}


@pytest.fixture
def resolved(monkeypatch) -> list[tuple[str, bool]]:
    """The release step resolves nginx to the digest its VERSION names
    (v1: _d(1), v2: _d(2)) and renders it, as prepare_release_users does
    with Docker; (component, pull) of each call."""
    calls: list[tuple[str, bool]] = []

    def prepare(paths, target, manifest, *, component, pull, render, rollback=False,
                refetch=frozenset(), recorded=None):
        release = target.compose.project_directory or target.compose.cwd
        digest = DIGEST[(release / "VERSION").read_text().strip()]
        digests = recorded or ReleaseDigests({"web": (NGINX, digest)}, {}, {"web": "nginx"},
                                             {"web": _d(9)})
        render(digests)
        calls.append((component, pull))
        return di.ReleasePrep({}, digests)
    monkeypatch.setattr(di, "prepare_release_users", prepare)
    return calls


def _bundles(paths) -> None:
    add_project(P, paths)
    for ts, version in ((V1, "v1"), (V2, "v2")):
        place_bundle(paths, timestamp=ts, files={"VERSION": f"{version}\n"})


def _overlay_image(paths) -> str:
    doc = yaml.safe_load(paths.project_compose_override(P).read_text())
    return doc["services"]["web"]["image"]


def _restart(paths) -> None:
    """A plain production restart: not a switch, so the digest check runs.
    The unit tier's `compose config` reads compose.yml alone, so the
    overlay's images are merged in, as Compose merges them."""
    from boxmunge import docker
    literal = docker.compose_config

    def merged(project_dir, compose_files=None, **kw):
        doc = json.loads(literal(project_dir, compose_files, **kw))
        for name in (compose_files or [])[1:]:
            overlay = yaml.safe_load((Path(project_dir) / name).read_text()) or {}
            for svc, spec in (overlay.get("services") or {}).items():
                if "image" in spec and svc in doc["services"]:
                    doc["services"][svc]["image"] = spec["image"]
        return json.dumps(doc)
    with staging_docker_off() as up, \
            patch.object(docker, "compose_config", merged), \
            patch("boxmunge.compose_guard.docker_containers.absent_images", return_value=[]):
        compose_up_checked(paths, P, component="restart", compose_files=FILES)
    assert up["up"].called


def _approved(paths) -> Approval:
    return read_ledger(paths, P).services["web"].approved


def test_first_deploy_is_never_held(paths, resolved) -> None:
    """A brand-new project under a 24h cooldown runs its images at once."""
    paths.config.mkdir(parents=True, exist_ok=True)
    (paths.config / "boxmunge.yml").write_text("security:\n  cooldown_hours: 24\n")
    _bundles(paths)
    with staging_docker_off() as docker:
        assert run_deploy(P, paths, ref=V1) == 0
    assert docker["up"].called
    approved = _approved(paths)
    assert (approved.digest, approved.how) == (_d(1), "deploy")
    assert _overlay_image(paths) == f"{NGINX}@{_d(1)}"
    _restart(paths)


def test_a_restart_with_an_overlay_rendered_without_the_approval_is_refused(
        paths, resolved) -> None:
    """The check the acceptance tests pass is a real one."""
    _bundles(paths)
    with staging_docker_off():
        assert run_deploy(P, paths, ref=V1) == 0
    user_compose = {"services": {"web": {"image": "nginx"}}}
    paths.project_compose_override(P).write_text(render_compose_override(
        paths, load_manifest(paths.project_manifest(P)), user_compose, installing=True,
        digests={}, bases={}))
    # As a render records its overlay, so only the digest check refuses it.
    refresh_control_hash(paths.project_dir(P), paths.project_bind_record(P), OVERLAY)
    with pytest.raises(ComposeRefused, match="not its approved digest"):
        _restart(paths)


def test_rollback_approves_the_older_release_and_restarts(paths, resolved) -> None:
    _bundles(paths)
    with staging_docker_off():
        assert run_deploy(P, paths, ref=V1) == 0
        assert run_deploy(P, paths, ref=V2) == 0
        assert _approved(paths).digest == _d(2)
        assert run_rollback(P, paths, yes=True) == 0
    approved = _approved(paths)
    assert (approved.digest, approved.how) == (_d(1), "deploy")
    assert _overlay_image(paths) == f"{NGINX}@{_d(1)}"
    _restart(paths)


def test_promote_approves_what_it_runs_and_restarts(paths, resolved) -> None:
    _bundles(paths)
    with staging_docker_off():
        assert run_deploy(P, paths, ref=V1) == 0
        assert run_stage(P, paths, ref=V2) == 0
        # Staging runs its digests; only production's switch approves them.
        assert _approved(paths).digest == _d(1)
        staged = yaml.safe_load((slot_dir(paths, P) / STAGING_OVERLAY).read_text())
        assert staged["services"]["web"]["image"] == f"{NGINX}@{_d(2)}"
        assert run_promote(P, paths) == 0
    approved = _approved(paths)
    assert (approved.digest, approved.how) == (_d(2), "promote")
    _restart(paths)


def test_an_installing_render_must_pass_its_digests(paths) -> None:
    with pytest.raises(ValueError, match="must pass the digests and bases"):
        render_compose_override(paths, {"project": P, "services": {}},
                                {"services": {"web": {"image": "nginx"}}}, installing=True)


def test_redeploy_does_not_fetch_a_moved_tag(paths, monkeypatch) -> None:
    """The registry's tag moved to _d(2); the box has _d(1): the redeploy
    pulls only what is missing, probes no registry image, and approves the
    digest the box has."""
    calls: list[list[str]] = []
    monkeypatch.setattr(di, "_run", lambda cmd, **kw: calls.append(cmd))
    monkeypatch.setattr(release_digests.docker_containers, "local_image",
                        lambda ref: LocalImage(_d(9), (f"{NGINX}@{_d(1)}",)))
    rendered: list[ReleaseDigests] = []
    pdir = paths.project_dir(P)
    pdir.mkdir(parents=True)
    (pdir / "compose.yml").write_text("services:\n  web:\n    image: nginx\n")

    def probe(ref: str) -> str:
        raise AssertionError(f"probed {ref}")
    _decided, digests = di.build_and_pull(
        production_target(paths, P), {"web": {"image": "nginx"}}, pull=True,
        ledger=read_ledger(paths, P), rerun="prod-deploy myapp --redeploy",
        render=rendered.append, probe=probe)
    (pull,) = calls
    assert pull[-6:] == ["pull", "--ignore-buildable", "--policy", "missing", "--", "web"]
    assert digests.images == {"web": (NGINX, _d(1))} and rendered == [digests]


def test_a_rollback_switch_runs_the_digests_its_restore_started(paths, monkeypatch) -> None:
    """The restore started the release on its own resolution; the switch
    runs and records that one, not a second resolution's."""
    from boxmunge.commands import rollback
    from boxmunge.commands.release_config import ReleaseDecision
    restored = ReleaseDigests({"web": (NGINX, _d(1))}, {}, {"web": "nginx"}, {"web": _d(9)})
    again = ReleaseDigests({"web": (NGINX, _d(2))}, {}, {"web": "nginx"}, {"web": _d(8)})
    used: list = []
    monkeypatch.setattr(rollback, "decide_release_users",
                        lambda *a, **k: ReleaseDecision({}, again))
    monkeypatch.setattr(rollback, "generate_release_config",
                        lambda *a: used.append(("config", a[-1])))
    monkeypatch.setattr(rollback, "replace_release",
                        lambda *a, digests, **k: used.append(("switch", digests)) or 0)
    monkeypatch.setattr(rollback, "run_pre_deploy_hook", lambda *a: 0)
    monkeypatch.setattr(rollback, "advance", lambda paths, p, txn, phase: txn)
    monkeypatch.setattr(rollback, "close_txn", lambda *a: None)

    class Txn:
        id, ref = "t1", "r1"

        def reached(self, phase: str) -> bool:
            return False
    target = rollback.RollbackTarget(ref="r1", snapshot="s", tree=None)
    assert rollback.start_rolled_back(P, paths, {}, target, Txn(), restored=restored) == 0
    assert used == [("config", restored), ("switch", restored)]


@pytest.fixture
def nightly(paths, monkeypatch):
    """The real release resolution over a fake image store holding the
    tag nginx on _d(1) (RepoDigests in Docker's familiar form); `apply()` is a nightly update that pulls _d(2) by
    digest and approves it, leaving the tag where it was. Yields
    (apply, [(component, decide_from, digests, recorded given)])."""
    from boxmunge.supply_chain.ledger import approve, update_ledger
    store = {"nginx": LocalImage(_d(9), (f"nginx@{_d(1)}",))}
    monkeypatch.setattr(release_digests.docker_containers, "local_image", store.get)
    monkeypatch.setattr(di, "_run", lambda cmd, **kw: None)
    calls: list[tuple[str, dict[str, str], ReleaseDigests, bool]] = []

    def prepare(paths, target, manifest, *, component, pull, render, rollback=False,
                refetch=frozenset(), recorded=None):
        decide_from, digests = di.build_and_pull(
            target, {"web": {"image": "nginx"}}, pull=pull,
            ledger=read_ledger(paths, P), rerun="prod-deploy myapp --redeploy",
            render=render, probe=lambda ref: pytest.fail(f"probed {ref}"),
            recorded=di._recorded(paths, target, component, recorded))
        calls.append((component, decide_from, digests, recorded is not None))
        di._report_resolution(paths, target, digests, component)
        return di.ReleasePrep({}, digests)
    monkeypatch.setattr(di, "prepare_release_users", prepare)

    def apply() -> None:
        store[f"{NGINX}@{_d(2)}"] = LocalImage(_d(8), (f"nginx@{_d(2)}",))
        update_ledger(paths, P, lambda led: Ledger(P, {"web": approve(
            led.services["web"], _d(2), "cooldown", led.services["web"].approved.at,
            _d(8))}, led.bases))
    _bundles(paths)
    return apply, calls


def test_a_redeploy_keeps_the_digest_the_nightly_applied(paths, nightly, capsys) -> None:
    """The nightly pulled _d(2) by digest and approved it, leaving the tag
    on the deploy-time _d(1): a redeploy runs and approves _d(2), and the
    restart after it passes the digest check."""
    apply, calls = nightly
    with staging_docker_off():
        assert run_deploy(P, paths, ref=V1) == 0
    assert _approved(paths).digest == _d(1)
    assert "service web: resolved from the tag nginx" in capsys.readouterr().out
    apply()
    with staging_docker_off():
        assert run_deploy(P, paths, redeploy=True) == 0
    assert _approved(paths).digest == _d(2)
    assert f"service web: keeps the approved {_d(2)[:19]}" in capsys.readouterr().out
    # Its user is decided from the image it runs, not the tag's.
    assert calls[-1][1] == {"web": f"{NGINX}@{_d(2)}"}
    assert read_ledger(paths, P).services["web"].image_id == _d(8)
    assert _overlay_image(paths) == f"{NGINX}@{_d(2)}"
    _restart(paths)


def test_a_rollback_runs_its_recorded_digests_not_the_keep_rule(paths, nightly) -> None:
    """Deploy V1 (_d(1)), the nightly approves _d(2), deploy V2 (an
    unchanged ref keeps _d(2)), roll back: the rollback runs the digests
    the history recorded for V1 when V2 replaced it, which is _d(2), and
    resolves nothing (no keep-approved Note)."""
    apply, calls = nightly
    with staging_docker_off():
        assert run_deploy(P, paths, ref=V1) == 0
        apply()
        assert run_deploy(P, paths, ref=V2) == 0
        assert _approved(paths).digest == _d(2)
        assert run_rollback(P, paths, yes=True) == 0
    component, _decide, digests, given = calls[-1]
    assert component == "rollback" and given and digests.notes == ()
    assert digests.images == {"web": (NGINX, _d(2))}
    assert _approved(paths).digest == _d(2)
    assert _overlay_image(paths) == f"{NGINX}@{_d(2)}"
    _restart(paths)
