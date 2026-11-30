# SPDX-License-Identifier: Apache-2.0
"""The nightly rebuild of the installed release when an approved base moves.

A tracked `FROM` base is probed nightly (gate.plan_bases), soaks like a
registry digest, and once it moves the installed release is built again on
it through the deploy path (commands/rebuild_bases). The deploy path runs
for real here, with Docker switched off and the release's resolution done
by release_digests against a fake registry; the real build on a moved base
is tests/integration/test_base_moved_rebuild.py.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
import yaml

from boxmunge.commands import deploy_images as di
from boxmunge.commands import rebuild_bases as rb
from boxmunge.commands import security_regression_guard as guard
from boxmunge.commands.deploy import run_deploy
from boxmunge.container_update_targets import UpdateTarget
from boxmunge.docker_run import DockerError
from boxmunge.image_pins import ImagePin, pin_ref, read_pins, write_pins
from boxmunge.project_registry import add_project
from boxmunge.state import read_state
from boxmunge.supply_chain import release_digests
from boxmunge.supply_chain.gate import StepKind, no_publishers_trusted, plan_bases
from boxmunge.supply_chain.ledger import (
    Approval, Entry, Ledger, Untracked, overlay_bases, read_ledger, update_ledger,
)
from boxmunge.supply_chain.rebuild import answers, moved_bases
from tests.bundle_helpers import manifest_text, place_bundle
from tests.stage_helpers import V1, staging_docker_off

P = "myapp"
PY = "docker.io/library/python"
FROM = "python:3.13"
DAY = timedelta(days=1)


def _d(n: int) -> str:
    return "sha256:" + f"{n:x}".rjust(64, "0")


D1, D2, D3 = _d(1), _d(2), _d(3)
COMPOSE = "services:\n  web:\n    build: ./web\n"


class Box:
    """A deployed bundle project with one build service on python:3.13,
    and the registry that serves its tag (`registry[FROM]`)."""

    def __init__(self, paths, monkeypatch) -> None:
        self.paths = paths
        self.registry = {FROM: D1}
        self.build_error: Exception | None = None
        self.built_on: list[dict] = []
        monkeypatch.setattr(di, "prepare_release_users", self._prepare)
        self.notices: list[tuple[str, str]] = []
        monkeypatch.setattr(rb, "notify",
                            lambda paths, title, body, **kw: self.notices.append((title, body)))
        self.now = datetime.now(timezone.utc) + timedelta(hours=1)
        monkeypatch.setattr(rb, "_now", lambda: self.now)

    def _probe(self, ref: str) -> str:
        return self.registry[ref]

    def _prepare(self, paths, target, manifest, *, component, pull, render, rollback=False,
                 refetch=frozenset(), recorded=None):
        assert recorded is None, "a redeploy resolves its digests"
        # The real resolution of the release's bases, as build_and_pull runs it.
        digests = release_digests.resolve_release_digests(
            target, {"web": {"build": "./web"}}, pull=pull, ledger=read_ledger(paths, P),
            rerun=f"prod-deploy {P} --redeploy", probe=self._probe)
        render(digests)
        if self.build_error is not None:
            raise self.build_error
        self.built_on.append(dict(digests.bases["web"]))
        return di.ReleasePrep({}, digests)

    def deploy(self) -> None:
        add_project(P, self.paths)
        place_bundle(self.paths, timestamp=V1, files={
            "manifest.yml": manifest_text(P, image_users=True), "compose.yml": COMPOSE,
            "web/Dockerfile": f"FROM {FROM}\nRUN true\n"})
        with staging_docker_off():
            assert run_deploy(P, self.paths, ref=V1) == 0

    def night(self, *, hours: int = 24) -> tuple[list[str], bool]:
        """One nightly judgement; (its digest lines, whether `up` ran)."""
        target = UpdateTarget(P, self.paths.project_dir(P), ["compose.yml"], "leave_broken",
                              False, hours)
        with staging_docker_off() as docker:
            lines = rb.rebuild_moved_bases(self.paths, target, probe=self._probe)
        return lines, docker["up"].called

    def base(self) -> Entry:
        return read_ledger(self.paths, P).bases["web"][FROM]

    def context(self) -> str:
        doc = yaml.safe_load(self.paths.project_compose_override(P).read_text())
        return doc["services"]["web"]["build"]["additional_contexts"][FROM]


@pytest.fixture
def box(paths, monkeypatch) -> Box:
    return Box(paths, monkeypatch)


def test_moved_base_soaks_then_rebuilds_installed_release(box) -> None:
    box.deploy()
    assert (box.base().approved.digest, box.base().approved.how) == (D1, "deploy")
    box.registry[FROM] = D2

    lines, up = box.night()
    assert not up and box.built_on == [{FROM: (PY, D1)}]
    assert box.base().approved.digest == D1 and box.base().seen[-1].digest == D2
    assert any("soaking" in line for line in lines), lines

    # The tag moved again: D3 is newer but still soaking; D2 has soaked.
    box.registry[FROM] = D3
    box.now += DAY
    lines, up = box.night()
    assert up, lines
    assert box.built_on[-1] == {FROM: (PY, D2)}
    approved = box.base().approved
    assert (approved.digest, approved.how) == (D2, "cooldown")
    assert box.context() == f"docker-image://{PY}@{D2}"
    assert read_state(box.paths.project_deploy_state(P))["current_ref"] == f"{P}-{V1}"
    assert any("rebuilt on web FROM python:3.13" in line for line in lines), lines
    assert box.notices == []


def test_git_project_rebuilds_installed_sha_not_ref(paths, monkeypatch) -> None:
    from boxmunge.commands import deploy, git_deploy
    sha = "a" * 40
    (paths.project_dir(P) / "repo").mkdir(parents=True)
    (paths.project_dir(P) / "manifest.yml").write_text("project: myapp\nref: main\n")
    paths.project_deploy_state(P).parent.mkdir(parents=True, exist_ok=True)
    paths.project_deploy_state(P).write_text(f'{{"current_ref": "{sha}"}}\n')
    update_ledger(paths, P, lambda _: Ledger(P, {}, {"web": {FROM: _base(D1)}}))
    seen: list = []

    def deploy_git(project, paths_, req):
        # Inside the rebuild the build's base resolves to the moved digest.
        seen.append((req.sha, req.pull, release_digests._base_probe(_unasked)(FROM)))
        update_ledger(paths, P, lambda _: Ledger(P, {}, {"web": {FROM: _base(D2)}}))
        return 0
    monkeypatch.setattr(deploy, "deploy_eligible", lambda *a: True)
    monkeypatch.setattr(deploy, "redeploy_installed", _unasked)
    monkeypatch.setattr(git_deploy, "deploy_git_locked", deploy_git)

    assert rb.rebuild_installed_locked(paths, P, {"web": {FROM: D2}},
                                       hows={"web": {FROM: "cooldown"}}) == 0
    assert seen == [(sha, True, D2)]
    approved = read_ledger(paths, P).bases["web"][FROM].approved
    assert (approved.digest, approved.how) == (D2, "cooldown")


def test_rebuild_runs_deploy_guard_and_refuses_on_kev(box, monkeypatch) -> None:
    box.deploy()

    def kev(paths, target, manifest):
        raise guard.SecurityRegressionRefused(
            ["web carries CVE-2026-0001, known exploited (KEV)"], "Nothing was started.")
    monkeypatch.setattr(guard, "guard_release", kev)
    with staging_docker_off() as docker:
        rc = rb.rebuild_installed_locked(box.paths, P, {"web": {FROM: D2}},
                                         hows={"web": {FROM: "cooldown"}})
    assert rc == 1 and not docker["up"].called
    entry = box.base()
    assert (entry.approved.digest, entry.last_failed) == (D1, D2)
    ((title, body),) = box.notices
    assert "rebuild failed" in title
    assert "CVE-2026-0001" in body and f"boxmunge prod-deploy {P} --redeploy" in body


def test_failed_rebuild_marks_last_failed_and_keeps_running_release(box) -> None:
    box.deploy()
    box.registry[FROM] = D2
    box.night(hours=0)    # the cooldown is off: D2 moves at once...
    assert box.base().approved.digest == D2
    box.registry[FROM] = D3
    box.build_error = DockerError("the build failed: RUN true exited 1")
    box.now += timedelta(minutes=1)
    lines, up = box.night(hours=0)
    assert not up
    entry = box.base()
    assert (entry.approved.digest, entry.last_failed) == (D2, D3)
    assert box.context() == f"docker-image://{PY}@{D2}"
    ((_, body),) = box.notices
    assert "RUN true exited 1" in body and "--redeploy" in body
    assert any("failed" in line for line in lines), lines

    # The digest that failed is not tried again.
    box.build_error = None
    lines, up = box.night(hours=0)
    assert not up and box.base().approved.digest == D2


def _base(digest: str, how: str = "deploy", ref: str = FROM) -> Entry:
    return Entry(ref, PY, Approval(digest, how, datetime(2026, 11, 1, tzinfo=timezone.utc)),
                 None, (), None, None)


def _unasked(*args, **kwargs):
    raise AssertionError(f"asked {args}")


def test_pinned_base_is_pending() -> None:
    now = datetime(2026, 12, 2, tzinfo=timezone.utc)
    ledger = Ledger(P, {}, {"web": {FROM: _base(D1)}})
    ledger, _ = plan_bases(ledger, now=now - DAY, hours=24, held=lambda s: s == "web",
                           verified=no_publishers_trusted, probe=lambda ref: D2)
    _, steps = plan_bases(ledger, now=now, hours=24, held=lambda s: s == "web",
                          verified=no_publishers_trusted, probe=lambda ref: D2)
    (step,) = steps
    assert (step.kind, step.base, step.digest) == (StepKind.PENDING, FROM, D2)
    assert moved_bases(steps).digests == {}


def test_unresolved_base_never_triggers() -> None:
    """Bases the box does not pin are never probed and never move: one the
    last release took from the local image store (its entry kept), one
    the Dockerfile or the build's own context pins (`compose`), and one it
    could not resolve (an ARG with no value: not in the ledger at all).
    Outside a release switch none is rendered as a named context."""
    ledger = Ledger(P, {}, {"web": {FROM: _base(D1), "node:22": _base(D2, "compose", "node:22")}},
                    {"web": (Untracked(FROM, "the build takes it from the local store"),
                             Untracked("$BASE", "the build ARG BASE has no value here"))})
    planned, steps = plan_bases(ledger, now=datetime(2026, 12, 2, tzinfo=timezone.utc),
                                hours=0, held=lambda s: False,
                                verified=no_publishers_trusted, probe=_unasked)
    assert steps == () and planned == ledger
    assert overlay_bases(ledger) == {}


def test_rebuild_after_autofix_drops_pins(box) -> None:
    box.deploy()
    image_id = _d(7)
    write_pins(box.paths, P, [ImagePin("web", pin_ref(P, "web", image_id), image_id,
                                       "autofix")])
    assert read_pins(box.paths, P)
    with staging_docker_off():
        assert rb.rebuild_installed_locked(box.paths, P, {"web": {FROM: D2}},
                                           hows={"web": {FROM: "cooldown"}}) == 0
    assert read_pins(box.paths, P) == ()
    assert box.base().approved.digest == D2


def test_a_ref_another_service_holds_back_moves_for_none() -> None:
    now = datetime(2026, 12, 2, tzinfo=timezone.utc)
    ledger = Ledger(P, {}, {"web": {FROM: _base(D1)}, "worker": {FROM: _base(D1)}})
    _, steps = plan_bases(ledger, now=now, hours=0, held=lambda s: s == "worker",
                          verified=no_publishers_trusted, probe=lambda ref: D2)
    moves = moved_bases(steps)
    assert moves.digests == {} and "worker (pending)" in moves.held[0]
    _, steps = plan_bases(ledger, now=now, hours=0, held=lambda s: False,
                          verified=no_publishers_trusted, probe=lambda ref: D2)
    assert moved_bases(steps).digests == {"web": {FROM: D2}, "worker": {FROM: D2}}
    assert answers(ledger, {"web": {FROM: D2}, "worker": {FROM: D2}}) == {FROM: D2}
    with pytest.raises(ValueError, match="one build resolves it once"):
        answers(ledger, {"web": {FROM: D2}})


def test_a_base_probe_failure_judges_nothing() -> None:
    from boxmunge.supply_chain.registry_probe import ProbeError
    ledger = Ledger(P, {}, {"web": {FROM: _base(D1)}})

    def down(ref: str) -> str:
        raise ProbeError("registry unreachable")
    planned, steps = plan_bases(ledger, now=datetime(2026, 12, 2, tzinfo=timezone.utc),
                                hours=0, held=lambda s: False,
                                verified=no_publishers_trusted, probe=down)
    assert planned == ledger and [s.kind for s in steps] == [StepKind.PROBE_FAILED]
    assert moved_bases(steps).digests == {}


@pytest.mark.parametrize("status,until", [("failed", "open"), ("succeeded", None),
                                          ("quarantined", "open"), ("succeeded", "closed")])
def test_the_hook_judges_only_a_finished_update_in_the_window(paths, status, until) -> None:
    now = datetime.now(timezone.utc)
    window = {None: None, "open": now + DAY, "closed": now - DAY}[until]
    target = UpdateTarget(P, paths.project_dir(P), ["compose.yml"], "leave_broken", False, 24)
    with patch.object(rb, "rebuild_moved_bases", _unasked):
        rb.rebuild_after_update(paths, target, {"status": status, "notes": []}, until=window)
