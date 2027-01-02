"""The periodic health check tells a smoke script it is the periodic check.

Smoke results gate deploy, recover, quarantine lifts, resume and userns
bring-up. A project may want a check that only alerts (the version-check
service's failure-report alert, which anyone can trigger): it runs that
check only when BOXMUNGE_CHECK=periodic, which only check-all's tick sets,
so it can never hold up an operation.
"""
from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml

from boxmunge.commands.check import PERIODIC_ENV, run_check
from boxmunge.commands.check_all import run_check_all
from boxmunge.commands.smoke_result import STARTED, smoke_command
from boxmunge.paths import BoxPaths
from tests.deploy_helpers import mark_deployed

NAME = "myapp"


@pytest.fixture
def paths(tmp_path: Path, fake_containers) -> BoxPaths:
    fake_containers.run(NAME, "web", "sha256:" + "1" * 64)
    p = BoxPaths(root=tmp_path / "bm")
    for d in ["config", f"projects/{NAME}", "state/deploy", "state/health",
              "caddy/sites", "logs"]:
        (p.root / d).mkdir(parents=True, exist_ok=True)
    p.config_file.write_text("hostname: t\n"
                             "pushover:\n  user_key: u\n  app_token: a\n")
    (p.project_dir(NAME) / "manifest.yml").write_text(yaml.dump({
        "schema_version": 1, "id": "01TEST", "project": NAME,
        "source": "bundle", "hosts": [f"{NAME}.test"],
        "services": {"web": {"port": 8080, "smoke": "smoke.sh",
                             "routes": [{"path": "/"}]}},
    }))
    (p.project_dir(NAME) / "compose.yml").write_text("services:\n  web:\n    image: nginx\n")
    mark_deployed(p, NAME)
    return p


class _Exec:
    def __init__(self) -> None:
        self.cmds: list[list[str]] = []

    def __call__(self, cmd, **_kw):
        self.cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")


def test_the_periodic_tick_sets_the_context(paths):
    run = _Exec()
    with patch("boxmunge.service_exec.run_bounded", run), \
         patch("boxmunge.alert_channels.pushover.send_notification", MagicMock(return_value=True)):
        assert run_check_all(paths, read_only=False) == 0
    [cmd] = run.cmds
    assert cmd[:4] == ["docker", "exec", "-e", PERIODIC_ENV]
    assert cmd[-1] == smoke_command("/boxmunge-scripts/smoke.sh", "web")


def test_check_does_not_set_it(paths):
    """`check` (and run_check, which userns commit gates on) is not the tick."""
    run = _Exec()
    with patch("boxmunge.service_exec.run_bounded", run):
        assert run_check(NAME, paths, verbose=False) == 0
    [cmd] = run.cmds
    assert PERIODIC_ENV not in cmd


def test_gating_smoke_runs_do_not_set_it(paths):
    """Deploy, recover, lift, resume and bring-up go through run_smoke."""
    from boxmunge.health_checks.smoke import run_smoke
    run = _Exec()
    with patch("boxmunge.service_exec.run_bounded", run):
        assert run_smoke(NAME, paths)[0]
    [cmd] = run.cmds
    assert PERIODIC_ENV not in cmd


def test_the_variable_is_named_in_the_conventions():
    text = (Path(__file__).parent.parent / "docs" / "on-server" /
            "PROJECT_CONVENTIONS.md").read_text()
    assert PERIODIC_ENV in text


class _Failing(_Exec):
    """A smoke script that ran and failed, every time."""

    def __call__(self, cmd, **_kw):
        self.cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 1, stdout=STARTED + "\n", stderr="not up\n")


def _never_waits():
    return patch("boxmunge.smoke_ready.smoke_when_ready",
                 side_effect=AssertionError("a check must not wait"))


def test_check_all_runs_the_smoke_once_and_does_not_wait(paths) -> None:
    run = _Failing()
    with _never_waits(), patch("boxmunge.service_exec.run_bounded", run), \
         patch("boxmunge.alert_channels.pushover.send_notification", MagicMock(return_value=True)), \
         patch("time.sleep", side_effect=AssertionError("a check must not sleep")):
        run_check_all(paths, read_only=False)
    assert len(run.cmds) == 1


def test_check_runs_the_smoke_once_and_does_not_wait(paths) -> None:
    run = _Failing()
    with _never_waits(), patch("boxmunge.service_exec.run_bounded", run), \
         patch("time.sleep", side_effect=AssertionError("a check must not sleep")):
        assert run_check(NAME, paths, verbose=False) != 0
    assert len(run.cmds) == 1


class _MissingScript(_Exec):
    """`docker exec` of a smoke whose script is not in the container."""

    def __call__(self, cmd, **_kw):
        self.cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 127, stdout="", stderr="smoke script is not there\n")


def _manifest(paths):
    from boxmunge.manifest import load_manifest
    return load_manifest(paths.project_manifest(NAME))


def test_a_missing_script_comes_back_as_could_not_run(paths):
    from boxmunge.commands.check import run_smoke_in_container
    with patch("boxmunge.service_exec.run_bounded", _MissingScript()):
        done = run_smoke_in_container(paths.project_dir(NAME), _manifest(paths), ["compose.yml"])
        unfinished = run_smoke_in_container(paths.project_dir(NAME), _manifest(paths),
                                            ["compose.yml"], finish=False)
    assert done.could_not_run and done.service is None
    assert unfinished.could_not_run and unfinished.service == "web"


def test_a_missing_script_is_not_retried_after_a_start(paths):
    from boxmunge.commands.check import smoke_after_start
    from tests.test_smoke_ready import box
    run = _MissingScript()
    with patch("boxmunge.service_exec.run_bounded", run), \
         patch("boxmunge.smoke_ready.read_containers", lambda project: [box("web")]):
        result = smoke_after_start(paths.project_dir(NAME), _manifest(paths), ["compose.yml"], NAME)
    assert result.could_not_run
    assert len(run.cmds) == 1


def test_could_not_run_holds_only_when_no_script_ran_and_failed():
    from boxmunge.commands.check import _most_severe
    from boxmunge.commands.smoke_result import SmokeResult, cannot_run
    gone, slow, bad = cannot_run("gone"), SmokeResult("warning", "slow"), SmokeResult("critical", "x")
    assert _most_severe([("web", gone), ("web", gone)])[1].could_not_run
    assert not _most_severe([("web", gone), ("web", slow)])[1].could_not_run
    assert not _most_severe([("web", slow), ("web", gone)])[1].could_not_run
    assert not _most_severe([("web", gone), ("web", bad)])[1].could_not_run


def test_the_log_hint_is_read_once_per_returned_result_and_once_per_single_run(paths):
    from boxmunge.commands.check import run_smoke_in_container
    run = _Failing()
    reads: list[str] = []

    def count(message, *_a, **_k):
        reads.append(message)
        return message
    with patch("boxmunge.service_exec.run_bounded", run), \
         patch("boxmunge.writable_diagnostics.smoke_failure_message", count):
        args = (paths.project_dir(NAME), _manifest(paths), ["compose.yml"])
        run_smoke_in_container(*args, finish=False)
        run_smoke_in_container(*args, finish=False)
        assert reads == []
        run_smoke_in_container(*args)
        assert len(reads) == 1
