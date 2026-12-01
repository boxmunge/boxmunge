"""A dump over a stopped service's data runs in a one-off container, offline."""
from __future__ import annotations

import subprocess

import pytest

from boxmunge import backup_offline
from boxmunge.backup import BackupError
from boxmunge.bounded_run import OutputError
from boxmunge.compose_guard import ComposeRefused
from boxmunge.service_exec import OUTPUT_BUDGET, OUTPUT_KEEP


@pytest.fixture
def run(paths, monkeypatch):
    paths.project_dir("shop").mkdir(parents=True)
    seen: dict = {"checks": [], "removed": []}
    monkeypatch.setattr(backup_offline, "check_start",
                        lambda *a, **k: seen["checks"].append(k["compose_files"]))
    monkeypatch.setattr(backup_offline, "resolve_deployed_config",
                        lambda *a, **k: {"services": {"app": {"image": "shop-app:1"}}})
    monkeypatch.setattr(backup_offline, "absent_images", lambda images: [])
    monkeypatch.setattr(backup_offline, "project_containers", lambda p: seen["containers"])
    seen["containers"] = []
    monkeypatch.setattr(backup_offline, "_run",
                        lambda cmd, **k: seen["removed"].append(cmd[-1]))

    def fake_run(cmd, **kwargs):
        assert kwargs["keep"] == OUTPUT_KEEP and kwargs["budget"] == OUTPUT_BUDGET
        if seen.get("output"):
            raise OutputError(cmd, "wrote more than 16777216 bytes on stderr")
        seen["cmd"], seen["stdin"] = cmd, kwargs.get("stdin")
        seen["overlay"] = open(cmd[cmd.index("-f", cmd.index("compose.boxmunge.yml")) + 1]
                               ).read()
        if seen.get("timeout"):
            raise subprocess.TimeoutExpired(cmd, 1)
        return subprocess.CompletedProcess(cmd, 0, b"dump", b"")
    monkeypatch.setattr(backup_offline, "run_bounded", fake_run)
    return seen


def test_the_dump_runs_once_offline_as_the_service_without_starting_it(paths, run) -> None:
    result = backup_offline.run_offline(paths, "shop", "app", "sqlite3 /d/db .dump",
                                        timeout=10, component="data-chown")
    assert result.stdout == b"dump"
    assert run["checks"] == [["compose.yml", "compose.boxmunge.yml"]]
    cmd = run["cmd"]
    tail = cmd[cmd.index("run"):]
    assert tail[:6] == ["run", "--rm", "--no-deps", "-T", "--pull", "never"]
    assert tail[-6:] == ["--entrypoint", "sh", "--", "app", "-c", "sqlite3 /d/db .dump"]
    assert "-u" not in tail and "--user" not in tail      # the service's own user
    assert "network_mode: none" in run["overlay"]
    assert "networks: !reset null" in run["overlay"] and "ports: !reset []" in run["overlay"]
    # A post_start hook would run, as whatever user it names, over the data.
    assert "post_start: !reset []" in run["overlay"] and "pre_stop: !reset []" in run["overlay"]
    assert "image:" not in run["overlay"]
    assert run["stdin"] == subprocess.DEVNULL


def test_the_stopped_containers_image_is_the_one_run(paths, run, monkeypatch) -> None:
    """Its name may point at a newer image since; the stopped container's
    is the one that wrote the data, and is present by definition."""
    from boxmunge.docker_containers import ProjectContainer
    run["containers"] = [ProjectContainer(
        name="shop-app-1", service="app", image_id="sha256:" + "a" * 64, repo_digests=(),
        running=False, health=None, oneoff=False, exit_code=0, restart_policy="always")]
    monkeypatch.setattr(backup_offline, "absent_images", lambda images: pytest.fail("looked"))
    backup_offline.run_offline(paths, "shop", "app", "dump", timeout=10, component="c")
    assert f'image: "sha256:{"a" * 64}"' in run["overlay"]


def test_a_refused_start_check_is_a_backup_error(paths, run, monkeypatch) -> None:
    def refuse(*a, **k):
        raise ComposeRefused("Refused to start shop: an install is open")
    monkeypatch.setattr(backup_offline, "check_start", refuse)
    with pytest.raises(BackupError, match="cannot start: Refused to start shop"):
        backup_offline.run_offline(paths, "shop", "app", "dump", timeout=10, component="c")
    assert "cmd" not in run


def test_a_missing_image_is_refused_not_built(paths, run, monkeypatch) -> None:
    monkeypatch.setattr(backup_offline, "absent_images", lambda images: [("app", "shop-app:1")])
    with pytest.raises(BackupError, match="not in the local image store"):
        backup_offline.run_offline(paths, "shop", "app", "dump", timeout=10, component="c")
    assert "cmd" not in run


def test_an_overrun_removes_the_one_off(paths, run) -> None:
    run["timeout"] = True
    with pytest.raises(BackupError, match="timed out after 10s; its one-off container"):
        backup_offline.run_offline(paths, "shop", "app", "dump", timeout=10, component="c")
    assert len(run["removed"]) == 1 and run["removed"][0].startswith("shop-app-dump-")


def _approved(paths) -> str:
    from datetime import datetime, timezone

    from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, update_ledger
    digest = "sha256:" + "c" * 64
    now = datetime.now(timezone.utc)
    entry = Entry(ref="shop-app:1", repository="docker.io/library/shop-app",
                  approved=Approval(digest, "deploy", now), image_id=None, seen=(),
                  last_failed=None, verified=None)
    update_ledger(paths, "shop", lambda _old: Ledger("shop", {"app": entry}, {}))
    return f"docker.io/library/shop-app@{digest}"


def test_a_one_off_on_the_tag_of_an_approved_service_is_refused(paths, run) -> None:
    """No stopped container: the one-off runs what the name gives, which
    must be the approved digest, not the tag."""
    approved = _approved(paths)
    with pytest.raises(BackupError, match=f"cannot start: .*not its approved digest {approved}"):
        backup_offline.run_offline(paths, "shop", "app", "dump", timeout=10, component="c")
    assert "cmd" not in run


def test_a_one_off_on_the_approved_digest_runs(paths, run, monkeypatch) -> None:
    approved = _approved(paths)
    monkeypatch.setattr(backup_offline, "resolve_deployed_config",
                        lambda *a, **k: {"services": {"app": {"image": approved}}})
    backup_offline.run_offline(paths, "shop", "app", "dump", timeout=10, component="c")
    assert "cmd" in run


def test_a_dump_that_writes_too_much_is_stopped_and_its_one_off_removed(paths, run) -> None:
    run["output"] = True
    with pytest.raises(BackupError, match="output could not be collected.*one-off container"):
        backup_offline.run_offline(paths, "shop", "app", "dump", timeout=10, component="c")
    assert len(run["removed"]) == 1
