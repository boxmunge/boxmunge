"""restore verifies before it stops production, and always restarts it (audit C-09).

Regression for the auditor's probe: a db start that timed out, or a
PermissionError on the root-owned backups/ dir, escaped as a traceback with
production still down; a snapshot that did not decrypt was only discovered
after production had been stopped.

age runs through a fake that maps the system container's /projects paths
back to the host, so temp files must live under the project directory.
"""
from __future__ import annotations

import gzip
import os
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from tests.deploy_helpers import mark_deployed
from tests.fake_system_container import FakeSystemContainer, read_fd
from tests.snapshot_signing_helpers import sign_snapshot, signing_box

from boxmunge.commands.backup_cmd import list_snapshots
from boxmunge.commands.restore import run_restore
from boxmunge.docker_run import DockerError
from boxmunge.paths import BoxPaths
from boxmunge.supply_chain.release_digests import ReleaseDigests

NO_DIGESTS = ReleaseDigests({}, {})
REAL_RUN = subprocess.run   # ssh-keygen checks the snapshot's signature for real


PROJECT = "myapp"
SNAPSHOT = f"{PROJECT}-2026-10-11T181604.tar.gz.age"
MANIFEST = f"""\
schema_version: 1
id: 01TEST
project: {PROJECT}
source: bundle
hosts: [{PROJECT}.example.com]
services:
  web:
    port: 3000
    routes: [{{path: /}}]
backup:
  type: postgres
  service: db
  dump_command: "pg_dump app"
  restore_command: "psql app"
"""


class Box:
    """A project with one snapshot, and fakes for age and docker that log events."""

    def __init__(self, paths: BoxPaths):
        self.paths = paths
        self.events: list[str] = []
        self.plaintext = b"-- SQL dump\nCREATE TABLE t();\n"
        self.decrypt_error: Exception | None = None
        self.dump_rc = 0
        self.start_error: Exception | None = None
        self.inspect_out = "running healthy"
        self.restore_error: Exception | None = None
        self.restore_rc = 0
        self.up_kwargs: list[dict] = []
        pdir = paths.project_dir(PROJECT)
        pdir.mkdir(parents=True)
        (pdir / "manifest.yml").write_text(MANIFEST)
        (pdir / "compose.yml").write_text("services:\n  db:\n    image: postgres\n")
        mark_deployed(paths, PROJECT)
        paths.project_backups(PROJECT).mkdir()
        (paths.project_backups(PROJECT) / SNAPSHOT).write_bytes(b"encrypted")
        sign_snapshot(signing_box(paths), PROJECT, SNAPSHOT)
        paths.backup_key.write_text("# public key: age1test\nAGE-SECRET-KEY-1TEST\n")

    def _host(self, container_path: str) -> Path:
        assert container_path.startswith("/projects/"), container_path
        return self.paths.projects / container_path.removeprefix("/projects/")

    def age(self, cmd: list[str], stdin=None, stdout=None) -> subprocess.CompletedProcess:
        """age piped through descriptors (backup._open_for_age)."""
        read_fd(stdin)
        if "--decrypt" in cmd:
            self.events.append("decrypt")
            if self.decrypt_error:
                raise self.decrypt_error
            os.write(stdout, self.plaintext)
        else:
            self.events.append("encrypt")
            os.write(stdout, b"encrypted safety snapshot")
        return subprocess.CompletedProcess(cmd, 0)

    def dump_run(self, cmd, cwd=None, stdout=None, **_kw):
        self.events.append("dump")
        stdout.write(b"current data")
        return subprocess.CompletedProcess(cmd, self.dump_rc, stderr=b"dump failed")

    def docker_run(self, cmd, cwd=None, stdin=None, stdout=None, **kw):
        """Stands in for subprocess.run (one module object, patched once)."""
        if cmd[0].endswith("ssh-keygen"):
            return REAL_RUN(cmd, cwd=cwd, stdin=stdin, stdout=stdout, **kw)
        if list(cmd) == (["sudo", "-n"] if os.geteuid() != 0 else []) + [
                str(self.paths.bin / "boxmunge-consent-snapshot"), "publish", PROJECT]:
            return subprocess.CompletedProcess(cmd, 0, b"", b"")
        if "boxmunge-stop" in cmd:
            self.events.append("stop-in-container")
            return subprocess.CompletedProcess(cmd, 0, "42\n", "")
        if "exec" in cmd and cmd[-1] == "pg_dump app":
            return self.dump_run(cmd, cwd=cwd, stdout=stdout, **kw)
        if cmd[:2] == ["docker", "inspect"]:
            return subprocess.CompletedProcess(cmd, 0, self.inspect_out, "")
        if "exec" in cmd:
            self.events.append("restore-cmd")
            assert stdin.read() == self.plaintext
            if self.restore_error:
                raise self.restore_error
            return subprocess.CompletedProcess(cmd, self.restore_rc, "", "psql: error")
        raise AssertionError(f"unexpected command {cmd}")

    def compose_up(self, *_args, **kwargs) -> None:
        if kwargs.get("services"):
            self.events.append("start-db")
            if self.start_error:
                raise self.start_error
            return
        self.events.append("up-all")
        self.up_kwargs.append(kwargs)

    def leftovers(self) -> list[str]:
        return sorted(p.name for p in self.paths.project_backups(PROJECT).iterdir()
                      if p.name.startswith("."))


@pytest.fixture
def box(paths: BoxPaths, monkeypatch: pytest.MonkeyPatch):
    b = Box(paths)
    FakeSystemContainer(paths, handler=b.age).install(monkeypatch)
    with patch("boxmunge.commands.restore.subprocess.run", side_effect=b.docker_run), \
         patch("boxmunge.service_exec.run_bounded", side_effect=b.docker_run), \
         patch("boxmunge.commands.restore.time.sleep"), \
         patch("boxmunge.commands.restore.clear_probation_if_active"), \
         patch("boxmunge.commands.restore.compose_down",
               side_effect=lambda *a, **k: b.events.append("down")), \
         patch("boxmunge.compose_guard.compose_up", side_effect=b.compose_up):
        yield b


def _restore(box: Box, **kw) -> int:
    return run_restore(PROJECT, box.paths, snapshot=SNAPSHOT, yes=True, **kw)


class TestVerifiedBeforeStop:
    def test_stale_plaintext_dump_is_swept_under_the_lock(self, box):
        stale = box.paths.project_backups(PROJECT) / ".dump-killed.tar.gz"
        stale.write_bytes(b"plaintext from a SIGKILLed backup")
        assert _restore(box) == 0
        assert not stale.exists()
        assert "Removed stale plaintext dump" in box.paths.log_file.read_text()

    def test_success_order_and_safety_snapshot(self, box):
        assert _restore(box) == 0
        assert box.events == ["decrypt", "dump", "encrypt", "down", "start-db",
                              "restore-cmd", "up-all"]
        safety = [s.name for s in list_snapshots(box.paths, PROJECT) if s.name.endswith("-prerestore.tar.gz.age")]
        assert len(safety) == 1, "safety snapshot is listed for restore"
        assert box.leftovers() == [], "plaintext and dump temp files removed"

    @pytest.mark.parametrize("tamper", ["altered", "no-sidecar"])
    def test_a_snapshot_that_fails_its_signature_check_touches_nothing(self, box, capsys,
                                                                        tamper):
        """No sidecar: refused before age runs. Altered contents: refused as
        age is fed them, its plaintext discarded. Either way before the
        safety dump, any stop, and any new file in backups/."""
        bdir = box.paths.project_backups(PROJECT)
        if tamper == "altered":
            (bdir / SNAPSHOT).write_bytes(b"ENCRYPTED")   # same size, other bytes
        else:
            (bdir / f"{SNAPSHOT}.sig").unlink()
        before = sorted(p.name for p in bdir.iterdir())
        assert _restore(box) == 3
        assert box.events == (["decrypt"] if tamper == "altered" else [])
        assert sorted(p.name for p in bdir.iterdir()) == before
        assert not box.paths.restore_scratch.exists() or not any(
            box.paths.restore_scratch.iterdir())
        assert "This restore stopped nothing and restored nothing" in capsys.readouterr().err

    def test_snapshot_that_does_not_decrypt_leaves_prod_alone(self, box, capsys):
        from boxmunge.backup import BackupError
        box.decrypt_error = BackupError("no identity matched")
        assert _restore(box) == 1
        assert "down" not in box.events and "up-all" not in box.events
        assert "Production was not touched" in capsys.readouterr().err
        assert box.leftovers() == []

    def test_unwritable_scratch_dir_leaves_prod_alone(self, box):
        with patch("boxmunge.backup.mkstemp_beneath",
                   side_effect=PermissionError(13, "Permission denied")):
            assert _restore(box) == 1
        assert box.events == []

    @pytest.mark.parametrize("plaintext", [b"", gzip.compress(bytes(range(256)) * 64, mtime=0)[:-12]],
                             ids=["empty", "truncated"])
    def test_empty_or_truncated_plaintext_leaves_prod_alone(self, box, plaintext, capsys):
        box.plaintext = plaintext
        assert _restore(box) == 1
        assert box.events == ["decrypt"]
        assert "Production was not touched" in capsys.readouterr().err

    def test_valid_gzip_plaintext_passes(self, box):
        box.plaintext = gzip.compress(b"x" * 5000)
        assert _restore(box) == 0

    def test_failed_safety_snapshot_leaves_prod_alone(self, box, capsys):
        box.dump_rc = 1
        assert _restore(box) == 1
        assert "down" not in box.events
        err = capsys.readouterr().err
        assert "safety snapshot" in err and "--no-safety-snapshot" in err

    def test_no_safety_snapshot_skips_the_dump(self, box):
        assert _restore(box, safety_snapshot=False) == 0
        assert "dump" not in box.events


class TestAlwaysRestarted:
    def test_incomplete_stop_refuses_restore_and_still_restarts_prod(self, box, capsys):
        with patch("boxmunge.commands.restore.compose_down",
                   side_effect=DockerError("compose failed; direct container stop completed")):
            assert _restore(box) == 1
        assert "start-db" not in box.events and "restore-cmd" not in box.events
        assert box.events[-1] == "up-all"
        assert "direct container stop completed" in capsys.readouterr().err
        assert box.leftovers() == []

    @pytest.mark.parametrize("attr,value", [
        ("start_error", DockerError("Command timed out after 300s: docker compose up")),
        ("start_error", DockerError("Command failed: docker compose up")),
        ("restore_error", PermissionError(13, "Permission denied")),
        ("restore_error", subprocess.TimeoutExpired(["docker"], 600)),
        ("restore_rc", 1),
        ("inspect_out", "running starting"),
    ])
    def test_failure_after_stop_restarts_prod(self, box, attr, value, capsys):
        setattr(box, attr, value)
        assert _restore(box) == 1
        assert box.events[-1] == "up-all"
        assert box.events.index("down") < box.events.index("up-all")
        if isinstance(value, subprocess.TimeoutExpired) and attr == "restore_error":
            assert "stop-in-container" in box.events, "a timed-out restore is killed in the container"
        err = capsys.readouterr().err
        assert "-prerestore.tar.gz.age" in err, "operator is pointed at the safety snapshot"
        assert box.leftovers() == []

    def test_unexpected_error_still_restarts_and_surfaces(self, box):
        box.restore_error = RuntimeError("bug")
        with pytest.raises(RuntimeError):
            _restore(box)
        assert box.events[-1] == "up-all"
        assert "stop-in-container" in box.events, "an interrupted restore is killed in the container"


class TestRestoredDataIsLoaded:
    """The backup service ran the restore and may still hold the old data open
    (an SQLite file, an in-memory cache); it must start over (issue #3)."""

    @pytest.mark.parametrize("attr,value", [(None, None), ("restore_rc", 1)])
    def test_final_start_recreates_running_containers(self, box, attr, value):
        if attr:
            setattr(box, attr, value)
        _restore(box)
        assert box.events[-1] == "up-all"
        assert box.up_kwargs[-1].get("force_recreate") is True


class TestMonitorStoppedStaysStopped:
    """A project the health monitor stopped comes back only through `recover`
    (or a deploy, rollback or resume), which re-checks it: restore puts the
    data back and leaves the project stopped."""

    @staticmethod
    def _monitor_stop(box: Box) -> None:
        from boxmunge.state import write_state
        write_state(box.paths.project_health_state(PROJECT), {
            "status": "critical_stopped", "failure_reason": "db corrupt",
            "stopped_at": "2026-10-16T10:00:00+00:00",
        })

    def test_data_is_restored_and_the_project_left_stopped(self, box, capsys):
        from boxmunge.commands.health_state import is_monitor_stopped
        self._monitor_stop(box)
        assert _restore(box) == 0
        assert box.events == ["decrypt", "start-db", "dump", "encrypt", "down",
                              "start-db", "restore-cmd", "down"]
        assert "up-all" not in box.events
        assert is_monitor_stopped(PROJECT, box.paths)
        assert f"recover {PROJECT}" in capsys.readouterr().out

    def test_without_a_safety_snapshot_nothing_is_started_first(self, box):
        self._monitor_stop(box)
        assert _restore(box, safety_snapshot=False) == 0
        assert box.events == ["decrypt", "down", "start-db", "restore-cmd", "down"]

    def test_failed_safety_snapshot_stops_the_backup_service_again(self, box, capsys):
        self._monitor_stop(box)
        box.dump_rc = 1
        assert _restore(box) == 1
        assert box.events[-1] == "down"
        assert "up-all" not in box.events and "restore-cmd" not in box.events

    def test_failed_restore_leaves_it_stopped(self, box):
        self._monitor_stop(box)
        box.restore_rc = 1
        assert _restore(box) == 1
        assert box.events[-1] == "down"
        assert "up-all" not in box.events

    def test_incomplete_final_stop_reports_failure_after_restoring(self, box, capsys):
        self._monitor_stop(box)
        with patch("boxmunge.commands.restore.compose_down", side_effect=[
                None, DockerError("compose failed; direct container stop completed")]):
            assert _restore(box, safety_snapshot=False) == 1
        assert "restore-cmd" in box.events and "up-all" not in box.events
        assert "direct container stop completed" in capsys.readouterr().err


class TestPausedRollbackRestore:
    """The restore inside a rollback of a pause handed to a deploy (`resume
    --no-start`): it starts only the backup service, leaves the project
    stopped, and the rollback's own start (the deploy handover) ends the
    pause."""

    @staticmethod
    def _paused_rollback(box: Box, source: str = "rollback") -> str:
        from boxmunge.pause import mark_awaiting_deploy, mark_pause_complete, write_paused_state
        from boxmunge.release import mark_live
        from boxmunge.release_txn import open_txn
        mark_live(box.paths, PROJECT, f"{PROJECT}-v2")
        write_paused_state(PROJECT, box.paths)
        mark_pause_complete(PROJECT, box.paths)
        mark_awaiting_deploy(PROJECT, box.paths)
        return open_txn(box.paths, PROJECT, source=source, ref=f"{PROJECT}-v1",
                        replaced_ref=f"{PROJECT}-v2", staged_id=None, snapshot=SNAPSHOT).id

    def test_compose_down_is_the_last_docker_call_before_the_rollbacks_up(self, box):
        import yaml
        from boxmunge.commands.deploy import replace_release
        from boxmunge.commands.restore import restore_locked
        from boxmunge.pause import is_paused
        txn = self._paused_rollback(box)
        assert restore_locked(PROJECT, box.paths, snapshot=SNAPSHOT, txn=txn) == 0
        assert box.events == ["decrypt", "start-db", "dump", "encrypt", "down",
                              "start-db", "restore-cmd", "down"]
        assert is_paused(PROJECT, box.paths)
        manifest = yaml.safe_load(MANIFEST)
        # The rollback's config generation wrote the release's overlay.
        box.paths.project_compose_override(PROJECT).write_text("services: {}\n")
        with patch("boxmunge.commands.deploy.caddy_reload"), \
                patch("boxmunge.commands.deploy.smoke_ok", return_value=True), \
                patch("boxmunge.commands.deploy_handover.prepare_caddy_config"):
            assert replace_release(PROJECT, box.paths, manifest, f"{PROJECT}-v1", None,
                                   component="rollback", txn=txn, digests=NO_DIGESTS) == 0
        assert box.events[-2:] == ["down", "up-all"]
        assert not is_paused(PROJECT, box.paths)

    @pytest.mark.parametrize("which", ["another install", "a deploy's install"])
    def test_only_the_open_rollback_passes_the_pause(self, box, which, capsys):
        from boxmunge.commands.restore import restore_locked
        txn = self._paused_rollback(box, source="rollback" if which == "another install"
                                    else "bundle")
        other = "01NOTTHEOPENINSTALL0000000" if which == "another install" else txn
        assert restore_locked(PROJECT, box.paths, snapshot=SNAPSHOT, txn=other) == 1
        assert box.events == []
        assert "paused" in capsys.readouterr().err
