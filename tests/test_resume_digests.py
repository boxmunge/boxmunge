# SPDX-License-Identifier: Apache-2.0
"""Resume starts the approved digests (supply-chain spec, 2026-11-29
decisions): it pulls each approved registry service as
`<repository>@<approved digest>`, never its tag, and fetches no newer
image. A service not yet identified is not pulled."""
from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import patch

from boxmunge.docker_containers import LocalImage
from boxmunge.paths import BoxPaths
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, update_ledger
from boxmunge.supply_chain.refs import parse_image_ref

T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)
NGINX = "docker.io/library/nginx@sha256:" + "1" * 64


def approve(paths: BoxPaths, project: str, service: str, ref: str, approved: str) -> None:
    """Record `service` (compose ref `ref`) approved at `approved`
    (`<repository>@<digest>`) in the project's ledger."""
    repository, digest = approved.split("@")
    assert parse_image_ref(ref).repository == repository
    entry = Entry(ref=ref, repository=repository, approved=Approval(digest, "deploy", T0),
                  image_id="sha256:" + "9" * 64, seen=(), last_failed=None, verified=None)
    update_ledger(paths, project, lambda old: Ledger(
        project, {**old.services, service: entry}, old.bases, old.untracked))


def _paused(tmp_path):
    from tests.test_commands.test_resume_cmd import _setup_paused
    return _setup_paused(tmp_path)


def _resume(paths, name, argv: list[list[str]], *, local: bool = True, skip: bool = False,
            pull_fails: bool = False, ups: list | None = None):
    from boxmunge.commands.resume_cmd import run_resume

    def run(cmd, **_kw):
        argv.append(list(cmd))
        return type("R", (), {"returncode": 1 if pull_fails else 0, "stdout": "",
                              "stderr": "unauthorized" if pull_fails else ""})()
    # The fake model reads compose.yml without the overlay that runs the
    # approved digest; the start check has its own tests.
    with patch("boxmunge.commands.resume_cmd.prepare_compose_override"), \
            patch("boxmunge.compose_guard.digest_identity_problem", lambda *a, **k: None), \
            patch("boxmunge.commands.resume_cmd.prepare_caddy_config"), \
            patch("boxmunge.compose_guard.compose_up",
                  lambda *a, **k: (ups if ups is not None else []).append(1)), \
            patch("boxmunge.commands.resume_cmd.local_image",
                  lambda ref: LocalImage("sha256:" + "9" * 64, (ref,)) if local else None), \
            patch("boxmunge.commands.resume_cmd.caddy_reload"), \
            patch("boxmunge.commands.resume_cmd.run_smoke", return_value=(True, "ok")), \
            patch("boxmunge.supply_chain.gate.docker_run.run", run), \
            patch("boxmunge.supply_chain.gate.docker_containers.local_image",
                  lambda ref: LocalImage("sha256:" + "9" * 64, (ref,))):
        return run_resume(name, paths, yes=True, skip_security_checks=skip)


def test_resume_pulls_approved_digest_not_tag(tmp_path) -> None:
    paths, name = _paused(tmp_path)          # web: image nginx:1.25
    approve(paths, name, "web", "nginx:1.25", NGINX)
    argv: list[list[str]] = []
    assert _resume(paths, name, argv) == 0
    assert argv == [["docker", "pull", NGINX]]
    assert not any("nginx:1.25" in arg for cmd in argv for arg in cmd)


def test_resume_pulls_no_service_not_yet_identified(tmp_path, capsys) -> None:
    paths, name = _paused(tmp_path)
    argv: list[list[str]] = []
    assert _resume(paths, name, argv) == 0
    assert argv == []
    assert "web is not yet identified" in capsys.readouterr().out


def test_resume_with_an_unreadable_ledger_starts_nothing(tmp_path, capsys) -> None:
    from boxmunge.pause import is_paused
    paths, name = _paused(tmp_path)
    ledger = paths.supply_chain_ledger(name)
    ledger.parent.mkdir(parents=True, exist_ok=True)
    ledger.write_text("{")
    argv: list[list[str]] = []
    assert _resume(paths, name, argv) == 1
    assert argv == [] and is_paused(name, paths)
    assert str(ledger) in capsys.readouterr().err


def test_a_failed_pull_with_every_approved_image_here_offers_the_skip(tmp_path,
                                                                     capsys) -> None:
    paths, name = _paused(tmp_path)
    approve(paths, name, "web", "nginx:1.25", NGINX)
    ups: list = []
    assert _resume(paths, name, [], pull_fails=True, ups=ups) == 1
    err = capsys.readouterr().err
    assert "unauthorized" in err and "--skip-security-checks resumes on them" in err
    assert ups == []


def test_a_failed_pull_of_an_image_not_here_says_the_registry_must_answer(tmp_path,
                                                                         capsys) -> None:
    paths, name = _paused(tmp_path)
    approve(paths, name, "web", "nginx:1.25", NGINX)
    assert _resume(paths, name, [], local=False, pull_fails=True) == 1
    err = capsys.readouterr().err
    assert ("web's approved image is not on the box; the registry must answer: run "
            "`resume myapp` again then.") in err
    assert "--skip-security-checks" not in err


def test_the_skip_with_an_approved_image_not_here_starts_nothing(tmp_path, capsys) -> None:
    paths, name = _paused(tmp_path)
    approve(paths, name, "web", "nginx:1.25", NGINX)
    argv: list[list[str]] = []
    ups: list = []
    assert _resume(paths, name, argv, local=False, skip=True, ups=ups) == 1
    assert argv == [] and ups == []
    assert "web's approved image is not on the box" in capsys.readouterr().err


def test_the_skip_with_every_approved_image_here_starts_without_a_pull(tmp_path) -> None:
    paths, name = _paused(tmp_path)
    approve(paths, name, "web", "nginx:1.25", NGINX)
    argv: list[list[str]] = []
    ups: list = []
    assert _resume(paths, name, argv, skip=True, ups=ups) == 0
    assert argv == [] and ups == [1]
