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
from boxmunge.supply_chain.gate import StepKind, plan_bases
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


def unsigned(entry, digest):
    """No trusted publisher covers the base: the cooldown governs."""
    return None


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
        self.notices: list[tuple[str, str, int]] = []

        def notify(paths, title, body, *, component, project=None, priority=0):
            self.notices.append((title, body, priority))
            return True
        monkeypatch.setattr(rb, "notify", notify)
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

    def night(self, *, hours: int = 24, strategy: str = "leave_broken",
              until: datetime | None = None, stance: str = "auto",
              ) -> tuple[list[str], bool]:
        """One nightly judgement; (its digest lines, whether `up` ran). The
        DNS preflight must not run: a rebuild changes no host."""
        target = UpdateTarget(P, self.paths.project_dir(P), ["compose.yml"], strategy,
                              False, hours, update_stance=stance)
        with staging_docker_off() as docker, \
                patch("boxmunge.dns_preflight.check_hosts", _unasked):
            lines = rb.rebuild_moved_bases(self.paths, target, probe=self._probe,
                                           until=until or self.now + timedelta(hours=3))
        return lines, docker["up"].called

    def rebuild(self, digest: str = D2, strategy: str = "leave_broken") -> int:
        with staging_docker_off():
            return rb.rebuild_installed_locked(self.paths, P, {"web": {FROM: digest}},
                                               hows={"web": {FROM: "cooldown"}},
                                               strategy=strategy)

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

    # A day on, the tag still names D2: it has soaked (and stayed published).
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


def test_moved_base_under_manual_is_pending_not_rebuilt(box) -> None:
    """Under the manual update stance a soaked base is a pending bump: the
    nightly says so, builds nothing and approves nothing."""
    box.deploy()
    box.registry[FROM] = D2
    box.night(stance="manual")
    box.now += DAY
    lines, up = box.night(stance="manual")
    assert not up and box.built_on == [{FROM: (PY, D1)}]
    assert box.base().approved.digest == D1
    assert lines == [f"web FROM {FROM}: newer base image {D2.removeprefix('sha256:')[:12]} "
                     f"not rebuilt until approved (manual update stance)"]
    # Under auto the same soaked digest rebuilds: the stance is the only difference.
    lines, up = box.night()
    assert up and box.built_on[-1] == {FROM: (PY, D2)}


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
        seen.append((req.sha, req.pull, release_digests._REBUILD.get()))
        update_ledger(paths, P, lambda _: Ledger(P, {}, {"web": {FROM: _base(D2)}}))
        return 0
    monkeypatch.setattr(deploy, "deploy_eligible", lambda *a: True)
    monkeypatch.setattr(deploy, "redeploy_installed", _unasked)
    monkeypatch.setattr(git_deploy, "deploy_git_locked", deploy_git)

    assert rb.rebuild_installed_locked(paths, P, {"web": {FROM: D2}},
                                       hows={"web": {FROM: "cooldown"}},
                                       strategy="leave_broken") == 0
    assert seen == [(sha, False, {FROM: D2})]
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
                                         hows={"web": {FROM: "cooldown"}},
                                         strategy="rollback_to_previous")
    assert rc == 1 and not docker["up"].called
    entry = box.base()
    assert (entry.approved.digest, entry.last_failed) == (D1, D2)
    ((title, body, priority),) = box.notices
    assert "rebuild failed" in title and priority == 0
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
    ((_, body, _),) = box.notices
    assert "RUN true exited 1" in body and "--redeploy" in body
    assert "a newer digest of the tag will be" in body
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
    ledger, _ = plan_bases(ledger, now=now - DAY, hours=24, held=lambda s: "pinned" if s == "web" else None,
                           verified=unsigned, probe=lambda ref: D2)
    _, steps = plan_bases(ledger, now=now, hours=24, held=lambda s: "pinned" if s == "web" else None,
                          verified=unsigned, probe=lambda ref: D2)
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
                                hours=0, held=lambda s: None,
                                verified=unsigned, probe=_unasked)
    assert steps == () and planned == ledger
    assert overlay_bases(ledger) == {}


def test_rebuild_after_autofix_drops_pins(box) -> None:
    box.deploy()
    image_id = _d(7)
    write_pins(box.paths, P, [ImagePin("web", pin_ref(P, "web", image_id), image_id,
                                       "autofix")])
    assert read_pins(box.paths, P)
    assert box.rebuild() == 0
    assert read_pins(box.paths, P) == ()
    assert box.base().approved.digest == D2


def test_a_ref_another_service_holds_back_moves_for_none() -> None:
    now = datetime(2026, 12, 2, tzinfo=timezone.utc)
    ledger = Ledger(P, {}, {"web": {FROM: _base(D1)}, "worker": {FROM: _base(D1)}})
    _, steps = plan_bases(ledger, now=now, hours=0, held=lambda s: "pinned" if s == "worker" else None,
                          verified=unsigned, probe=lambda ref: D2)
    moves = moved_bases(steps)
    assert moves.digests == {} and "worker (pending)" in moves.held[0]
    _, steps = plan_bases(ledger, now=now, hours=0, held=lambda s: None,
                          verified=unsigned, probe=lambda ref: D2)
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
                                hours=0, held=lambda s: None,
                                verified=unsigned, probe=down)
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


# --- Fix round 1: git installs, failures after the start, open installs,
# untracked bases, pacing, the window, build-only projects.

FILES = ["compose.yml", "compose.boxmunge.yml"]


def _git_box(box, tmp_path):
    """A deployed git project; its web/ is linked in beside compose.yml, as
    git_project links the compose files."""
    from tests.git_project_helpers import git_project
    pdir, _ = git_project(box.paths, tmp_path, compose=COMPOSE, deploy=False,
                          files={"web/Dockerfile": f"FROM {FROM}\nRUN true\n"})
    (pdir / "web").symlink_to(pdir / "repo" / "web")
    with staging_docker_off():
        assert run_deploy(P, box.paths) == 0
    assert box.base().approved.digest == D1


def _start_allowed(paths) -> None:
    """A later plain start is not refused for an open install."""
    from boxmunge.compose_guard import compose_up_checked
    with staging_docker_off() as docker, \
            patch("boxmunge.compose_guard.docker_containers.absent_images", return_value=[]):
        compose_up_checked(paths, P, component="restart", compose_files=FILES)
    assert docker["up"].called


def test_failed_git_rebuild_abandons_its_install(box, tmp_path) -> None:
    from boxmunge.release_txn import load_txn
    _git_box(box, tmp_path)
    box.build_error = DockerError("the build failed: RUN true exited 1")
    assert box.rebuild() == 1
    assert load_txn(box.paths, P) is None
    entry = box.base()
    assert (entry.approved.digest, entry.last_failed) == (D1, D2)
    ((_, body, priority),) = box.notices
    assert priority == 0 and "RUN true exited 1" in body
    box.build_error = None
    _start_allowed(box.paths)


def test_git_rebuild_past_its_hook_stays_open_and_says_so(box, tmp_path, monkeypatch) -> None:
    from boxmunge.commands import deploy_tree
    from boxmunge.release_txn import load_txn
    _git_box(box, tmp_path)
    monkeypatch.setattr(deploy_tree, "run_pre_deploy_hook", lambda *a: 1)
    assert box.rebuild() == 1
    assert load_txn(box.paths, P) is not None
    ((_, body, priority),) = box.notices
    assert priority == 1
    first = body.splitlines()[0]
    assert "starts are refused" in first and f"'rollback {P}'" in first
    with pytest.raises(Exception, match="install"):
        _start_allowed(box.paths)


def test_unhealthy_rebuild_under_rollback_to_previous_goes_back(box, monkeypatch) -> None:
    from boxmunge.commands import deploy
    box.deploy()
    was = box.base().approved
    smoke = iter([False, True])
    monkeypatch.setattr(deploy, "smoke_ok", lambda *a, **k: next(smoke))
    assert box.rebuild(strategy="rollback_to_previous") == 1
    assert box.built_on[-2:] == [{FROM: (PY, D2)}, {FROM: (PY, D1)}]
    entry = box.base()
    assert (entry.approved, entry.last_failed) == (was, D2)
    assert box.context() == f"docker-image://{PY}@{D1}"
    ((_, body, priority),) = box.notices
    assert priority == 1 and "runs them again" in body


def test_unhealthy_rebuild_under_leave_broken_says_the_bad_digest_runs(
        box, monkeypatch) -> None:
    from boxmunge.commands import deploy
    box.deploy()
    monkeypatch.setattr(deploy, "smoke_ok", lambda *a, **k: False)
    assert box.rebuild() == 1
    entry = box.base()
    assert (entry.approved.digest, entry.last_failed) == (D2, D2)
    ((_, body, priority),) = box.notices
    assert priority == 1 and "leave_broken" in body and "will not retry" in body
    assert f"`FROM {FROM}@{D1}`" in body and "Not `prod-deploy --redeploy`" in body


def test_an_operators_open_install_refuses_a_direct_rebuild(
        box, tmp_path, monkeypatch) -> None:
    from boxmunge.commands import deploy_tree
    from boxmunge.release_txn import load_txn
    _git_box(box, tmp_path)
    with monkeypatch.context() as m, staging_docker_off():
        m.setattr(deploy_tree, "run_pre_deploy_hook", lambda *a: 1)
        assert run_deploy(P, box.paths) == 1      # the operator's install, left open
    theirs = load_txn(box.paths, P)
    assert theirs is not None
    assert box.rebuild() == 1
    assert load_txn(box.paths, P) == theirs
    assert box.base().last_failed is None
    ((title, body, _),) = box.notices
    assert "not run" in title and "an install is open" in body


def test_an_open_install_rebuilds_nothing(box, monkeypatch) -> None:
    box.deploy()
    box.registry[FROM] = D2
    monkeypatch.setattr(rb, "open_install_reason", lambda paths, p: "an install of x is open")
    lines, up = box.night(hours=0)
    assert lines == ["not rebuilt: an install is open (an install of x is open)"]
    assert not up and box.base().approved.digest == D1 and box.base().seen == ()


def _resolve_in_rebuild(tmp_path, dockerfile: str, local: dict) -> release_digests.ReleaseDigests:
    from boxmunge.docker_containers import LocalImage
    from boxmunge.release_target import ReleaseTarget
    from boxmunge.staged_release import ComposeTarget
    root = tmp_path / "rel"
    (root / "web").mkdir(parents=True)
    (root / "web" / "Dockerfile").write_text(dockerfile)
    target = ReleaseTarget(P, ComposeTarget(cwd=root, project_name=P, files=FILES))
    with patch.object(release_digests.docker_containers, "local_image",
                      lambda ref: LocalImage(_d(9), ()) if ref in local else None), \
            release_digests.rebuilding_on({FROM: D2}):
        return release_digests.resolve_release_digests(
            target, {"web": {"build": "./web"}}, pull=False, ledger=Ledger(P, {}, {}),
            rerun="(rerun)", probe=_unasked)


def test_a_rebuild_builds_an_untracked_base_only_from_the_local_store(tmp_path) -> None:
    from boxmunge.release_target import DeployRefused
    two = f"FROM node:22 AS tools\nFROM {FROM}\n"
    rd = _resolve_in_rebuild(tmp_path / "a", two, {"node:22"})
    assert rd.bases == {"web": {FROM: (PY, D2)}}
    assert [u.from_ref for u in rd.untracked["web"]] == ["node:22"]
    with pytest.raises(DeployRefused, match="never resolves an untracked base unattended"):
        _resolve_in_rebuild(tmp_path / "b", two, set())
    with pytest.raises(DeployRefused, match="never resolves an untracked base unattended"):
        _resolve_in_rebuild(tmp_path / "c", f"ARG BASE\nFROM $BASE AS b\nFROM {FROM}\n",
                            set())
    with pytest.raises(ValueError, match="without pulling"), \
            release_digests.rebuilding_on({}):
        release_digests.resolve_release_digests(None, {}, pull=True, ledger=Ledger(P, {}, {}),
                                                rerun="(rerun)")


def test_a_probe_failure_pushes_once_per_episode(box) -> None:
    from boxmunge.supply_chain.registry_probe import ProbeError
    box.deploy()

    def down(ref: str) -> str:
        raise ProbeError("registry unreachable")
    box._probe = down
    for _ in range(3):
        box.now += DAY
        box.night()
    assert [t for t, _, _ in box.notices] == [f"{P}: base image probe failed"]
    box._probe = lambda ref: D1        # a night that judges them ends the episode
    box.night()
    box._probe = down
    box.night()
    assert len(box.notices) == 2


def test_no_rebuild_starts_once_the_window_closed(box) -> None:
    box.deploy()
    box.registry[FROM] = D2
    lines, up = box.night(hours=0, until=box.now)
    assert not up and box.base().approved.digest == D1
    assert any("the nightly window closed" in line for line in lines), lines


def test_a_build_only_project_reaches_the_hook(paths, monkeypatch) -> None:
    import boxmunge.container_update as cu
    from boxmunge.commands import container_update_cmd
    add_project(P, paths)
    paths.project_dir(P).mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(cu, "image_services", lambda target: {})
    monkeypatch.setattr(container_update_cmd, "after_update", lambda *a, **k: None)
    judged: list[str] = []
    monkeypatch.setattr(rb, "rebuild_moved_bases",
                        lambda paths, target, **kw: judged.append(target.name) or [])
    target = UpdateTarget(P, paths.project_dir(P), ["compose.yml"], "leave_broken", False, 24)
    result = container_update_cmd.update_project(
        paths, target, False, datetime.now(timezone.utc) + timedelta(hours=1))
    assert result["status"] == "no_change" and judged == [P]


def test_a_failed_rollback_rebuild_says_what_runs_and_how_back(box, monkeypatch) -> None:
    from boxmunge.commands import deploy
    box.deploy()
    prepare = box._prepare

    def second_fails(*args, **kwargs):
        if box.built_on and box.built_on[-1] == {FROM: (PY, D2)}:
            box.build_error = DockerError("the build failed: registry gone")
        return prepare(*args, **kwargs)
    monkeypatch.setattr(di, "prepare_release_users", second_fails)
    monkeypatch.setattr(deploy, "smoke_ok", lambda *a, **k: False)
    assert box.rebuild(strategy="rollback_to_previous") == 1
    entry = box.base()
    assert (entry.approved.digest, entry.last_failed) == (D2, D2)
    ((_, body, priority),) = box.notices
    assert priority == 1 and "still runs" in body and f"`FROM {FROM}@{D1}`" in body
    assert "registry gone" in body
