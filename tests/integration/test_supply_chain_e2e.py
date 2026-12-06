# SPDX-License-Identifier: Apache-2.0
"""The 0.12 supply chain end to end, on a real daemon and a real registry.

One project with a registry service (app) and a build service (web) whose
FROM base is in the same local registry, deployed through prod-deploy and
then taken through five nights of container-update (the command's
per-project path: the gate, then the base rebuild; the nightly autofix is
left out). The clock is injected, never slept:

1. a new digest pushed under app's tag is seen and shown soaking;
2. a day later it has soaked and is applied, by digest;
3. app is moved to another image by hand: the next night blocks the
   project as digest drift and pushes it;
4. the operator (the supervisor account) accepts the drift, which the deploy
   shell may not; the decision is recorded and audited;
5. a new digest of web's base soaks, then the installed release is rebuilt
   on it, and app keeps the digest the operator accepted.
"""
from __future__ import annotations

import subprocess
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

import boxmunge.commands.container_update_cmd as cmd
import boxmunge.commands.rebuild_bases as rb
import boxmunge.container_update as cu
import boxmunge.supply_chain.decide_govern as govern
from boxmunge import container_recreate
from boxmunge.api.principal import SUPERVISOR_VIA, Principal
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.container_update_targets import read_target_state
from boxmunge.supply_chain.decide import updates_target
from boxmunge.supply_chain.decisions import read_decisions
from boxmunge.supply_chain.gate import StepKind
from boxmunge.supply_chain.ledger import read_ledger
from boxmunge.supply_chain.refs import parse_image_ref
from boxmunge.supply_chain.registry_probe import probe_digest
from tests.api.fakes import make_invoker, read_audit
from tests.integration import image_identity_cases as ic
from tests.integration import nonroot_cases as nc
from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]

_HEALTH = {"test": ["CMD-SHELL", "test -e /version"], "interval": "1s", "timeout": "1s",
           "retries": 30}
_ACCEPT = "supply_chain.accept_drift"
_SUPERVISOR = Principal.operator(SUPERVISOR_VIA)   # sudo boxmunge-server


def _docker(*args: str) -> str:
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=300)
    assert result.returncode == 0, f"docker {' '.join(args)}: {result.stderr.strip()}"
    return result.stdout.strip()


def _push(tmp_path: Path, ref: str, path: str, text: str) -> str:
    """Push an image holding `path` with `text` as `ref`; returns its digest.
    The box's local store is left as it was: `ref` names what it named
    before, or nothing. (On the containerd store a deployed image's tag is
    its only name, so losing it would lose `<repository>@<digest>` too.)
    The image `ref` named is held by a second name meanwhile: nameless, the
    containerd store may collect it before it is tagged back."""
    had = subprocess.run(["docker", "image", "inspect", ref], capture_output=True,
                         timeout=60).returncode == 0
    keep = f"{parse_image_ref(ref).repository}:keep-{uuid.uuid4().hex[:8]}"
    if had:
        _docker("tag", ref, keep)
    try:
        d = tmp_path / f"img-{uuid.uuid4().hex[:8]}"
        d.mkdir()
        (d / "Dockerfile").write_text(f"FROM {nc.BUSYBOX}\nRUN echo {text} > {path}\n")
        _docker("build", "-q", "--provenance=false", "--sbom=false", "-t", ref, str(d))
        _docker("push", "-q", ref)
        _docker("image", "rm", ref)
        if had:
            _docker("tag", keep, ref)
    finally:
        if had:
            subprocess.run(["docker", "image", "rm", keep], capture_output=True, timeout=60)
    return probe_digest(ref)


@dataclass
class _Clock:
    now: datetime

    def advance(self, hours: int) -> None:
        self.now += timedelta(hours=hours)


def _read(paths, project: str, service: str, path: str) -> str:
    return nc.compose(paths, project, "exec", "-T", service, "cat", path).strip()


def _night(paths, project: str, clock: _Clock) -> dict:
    """One night of container-update for the project, as the command runs it."""
    target, off = updates_target(paths, project)
    assert target is not None, off
    assert target.cooldown_hours == 24   # the host default
    with patch("boxmunge.commands.deploy.caddy_reload"):
        return cmd.update_project(paths, target, False,
                                  nightly_until=clock.now + timedelta(hours=3))


def _drift_by_hand(paths, project: str, image: str, tmp_path: Path) -> None:
    """Recreate app from `image` the way an operator might, bypassing boxmunge."""
    _docker("pull", "-q", image)
    drift = tmp_path / "drift.yml"
    drift.write_text(f"services:\n  app:\n    image: {image}\n")
    subprocess.run(["docker", "compose", "-p", project, "-f", "compose.yml", "-f",
                    "compose.boxmunge.yml", "-f", str(drift), "up", "-d", "--no-deps", "app"],
                   cwd=paths.project_dir(project), check=True, capture_output=True,
                   text=True, timeout=300)


@pytest.fixture(name="clock")
def clock_fixture(monkeypatch) -> _Clock:
    """Every supply-chain clock the nights read, set by the test."""
    clock = _Clock(datetime.now(timezone.utc))
    for module in (cu, rb, govern):
        monkeypatch.setattr(module, "_now", lambda: clock.now)
    return clock


def test_supply_chain_end_to_end(registry, tmp_path, monkeypatch, clock, capsys) -> None:
    monkeypatch.setattr(container_recreate, "NO_HEALTHCHECK_GRACE_SEC", 0)
    monkeypatch.setattr(container_recreate, "HEALTHCHECK_POLL_INTERVAL_SEC", 1)
    monkeypatch.setattr(cmd, "after_update", lambda *a, **k: None)  # no nightly autofix
    pushes: list[tuple[str, str]] = []
    monkeypatch.setattr(cu, "notify", lambda _p, title, body, **_k: pushes.append((title, body)))

    paths = ic.box_paths(tmp_path / "boxmunge")
    project = ic.project_name()
    repository = f"{registry}/boxmunge-e2e/app{uuid.uuid4().hex[:8]}"
    app_ref = f"{repository}:1"
    base_ref = f"{registry}/boxmunge-e2e/base{uuid.uuid4().hex[:8]}:1"
    d1 = _push(tmp_path, app_ref, "/version", "v1")
    b1 = _push(tmp_path, base_ref, "/base-version", "base1")
    files = nc.bundle(
        project,
        {"app": {"image": app_ref, "command": nc.SLEEP, "healthcheck": _HEALTH},
         "web": {"build": ".", "command": nc.SLEEP}},
        declare={"app": {"user": "1000:1000"}, "web": {"user": "1000:1000"}},
        files={"Dockerfile": f"FROM {base_ref}\nRUN cat /base-version > /seen\n"})
    try:
        rc, out = nc.deploy(paths, project, files, capsys)
        assert rc == 0, out
        ledger = read_ledger(paths, project)
        assert (ledger.services["app"].approved.digest,
                ledger.services["app"].approved.how) == (d1, "deploy")
        assert ledger.bases["web"][base_ref].approved.digest == b1
        assert _read(paths, project, "web", "/seen") == "base1"
        clock.now = datetime.now(timezone.utc) + timedelta(minutes=1)

        # 1. A new digest is seen and soaks; nothing changes.
        d2 = _push(tmp_path, app_ref, "/version", "v2")
        result = _night(paths, project, clock)
        assert result["status"] == "no_change", result
        assert [(s.kind, s.digest) for s in result["plan"] if s.service == "app"] == [
            (StepKind.SOAKING, d2)], result["plan"]
        assert _read(paths, project, "app", "/version") == "v1"

        # 2. A day later it has soaked: applied, by digest.
        clock.advance(24)
        result = _night(paths, project, clock)
        assert result["status"] == "succeeded", result
        assert _read(paths, project, "app", "/version") == "v2"
        approved = read_ledger(paths, project).services["app"].approved
        assert (approved.digest, approved.how) == (d2, "cooldown")
        assert pushes == []

        # 3. Moved by hand to an image the box did not approve: the night blocks.
        d3 = _push(tmp_path, f"{repository}:hotfix", "/version", "hotfix")
        _drift_by_hand(paths, project, f"{repository}@{d3}", tmp_path)
        assert _read(paths, project, "app", "/version") == "hotfix"
        clock.advance(1)
        result = _night(paths, project, clock)
        assert result["status"] == "failed", result
        assert result["reason"].startswith("digest_drift: app: "), result
        assert read_ledger(paths, project).services["app"].approved.digest == d2
        assert [title for title, _ in pushes] == [f"{project}: digest drift"]
        assert f"supply-chain accept-drift {project} app" in pushes[0][1]
        assert read_target_state(paths, project)["drift"] == result["drift"] != []

        # 4. The operator accepts it as the supervisor; the deploy shell may not.
        clock.advance(1)
        params = {"project": project, "service": "app", "reason": "hand-pulled hotfix"}
        invoker = make_invoker(paths)
        with pytest.raises(ActionError) as refused:
            invoker.invoke(_ACCEPT, params, Principal.operator("ssh"))
        assert refused.value.code is ErrorCode.FORBIDDEN
        invoker.invoke(_ACCEPT, params, _SUPERVISOR)
        approved = read_ledger(paths, project).services["app"].approved
        assert (approved.digest, approved.how) == (d3, "accept_drift")
        (decision,) = read_decisions(paths, project)
        assert (decision.kind, decision.service, decision.digest, decision.actor) == (
            "accept_drift", "app", d3, _SUPERVISOR.id)
        assert [r["outcome"] for r in read_audit(paths) if r["action"] == _ACCEPT
                and r["principal"] == _SUPERVISOR.id] == ["accepted", "succeeded"]
        assert _read(paths, project, "app", "/version") == "hotfix"

        # 5. A new base digest soaks, then the installed release is rebuilt on it.
        b2 = _push(tmp_path, base_ref, "/base-version", "base2")
        clock.advance(1)
        result = _night(paths, project, clock)
        assert result["status"] == "no_change", result
        assert any("soaking" in note for note in result.get("notes", [])), result
        assert _read(paths, project, "web", "/seen") == "base1"
        clock.advance(24)
        result = _night(paths, project, clock)
        assert any("rebuilt on web FROM" in note for note in result.get("notes", [])), result
        assert _read(paths, project, "web", "/seen") == "base2"
        ledger = read_ledger(paths, project)
        base = ledger.bases["web"][base_ref].approved
        assert (base.digest, base.how) == (b2, "cooldown")
        assert ledger.services["app"].approved.digest == d3
        assert _read(paths, project, "app", "/version") == "hotfix"
        assert len(pushes) == 1   # the drift was pushed once
    finally:
        nc.teardown(paths, project)
