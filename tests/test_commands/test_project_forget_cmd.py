# SPDX-License-Identifier: Apache-2.0
"""project-forget: drop a registry entry whose project directory is gone."""
from __future__ import annotations

import fcntl
import os
from types import SimpleNamespace

import pytest

from boxmunge.commands import project_forget_cmd
from boxmunge.commands.project_forget_cmd import cmd_project_forget, run_project_forget
from boxmunge.fileutil import LockError, project_lock
from boxmunge.lock_file import LockFile
from boxmunge.project_registry import (
    add_project, forget_advice, is_registered, missing_among, read_registry,
)
from tests.test_commands.cve_helpers import make_box


@pytest.fixture(autouse=True)
def as_root(monkeypatch):
    monkeypatch.setattr("boxmunge.commands.project_forget_cmd.running_as_root", lambda: True)
    monkeypatch.setattr("boxmunge.docker_containers.project_volumes", lambda p: [])


def _drifted(tmp_path):
    paths = make_box(tmp_path, projects=("alive",))
    with (paths.state / "projects.txt").open("a") as f:
        f.write("gone\n")
    paths.project_scan_state("gone").parent.mkdir(parents=True, exist_ok=True)
    paths.project_scan_state("gone").write_text("{}")
    paths.project_lock_file("gone").write_text("")
    return paths


def test_missing_among_lists_only_names_without_a_directory(tmp_path):
    paths = _drifted(tmp_path)
    assert missing_among(read_registry(paths).names, paths) == ["gone"]
    assert "project-forget gone" in forget_advice("gone")


def test_forget_drops_the_entry_and_its_state_and_keeps_the_others(tmp_path, capsys):
    paths = _drifted(tmp_path)
    assert run_project_forget("gone", paths) == 0
    assert not is_registered("gone", paths) and is_registered("alive", paths)
    assert not paths.project_scan_state("gone").exists()
    assert "forgotten" in capsys.readouterr().out


def test_forget_removes_the_supply_chain_state(tmp_path):
    paths = _drifted(tmp_path)
    left = [paths.supply_chain_ledger("gone"), paths.supply_chain_decisions("gone"),
            paths.supply_chain_inflight("gone")]
    for path in left + [paths.supply_chain_ledger("alive")]:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}\n")
    assert run_project_forget("gone", paths) == 0
    assert [p for p in left if p.exists()] == []
    assert paths.supply_chain_ledger("alive").exists()


def test_forget_refuses_while_the_project_directory_exists(tmp_path, capsys):
    paths = _drifted(tmp_path)
    assert run_project_forget("alive", paths) == 1
    assert is_registered("alive", paths)
    assert "project-delete alive" in capsys.readouterr().err


def test_forget_refuses_while_containers_exist(tmp_path, monkeypatch, capsys):
    paths = _drifted(tmp_path)
    monkeypatch.setattr("boxmunge.docker_containers.project_containers",
                        lambda project: [SimpleNamespace(name="gone-web-1")])
    assert run_project_forget("gone", paths) == 1
    assert is_registered("gone", paths)
    assert "gone-web-1" in capsys.readouterr().err


def test_forget_of_an_unregistered_name_fails(tmp_path, capsys):
    assert run_project_forget("nope", make_box(tmp_path)) == 1
    assert "not registered" in capsys.readouterr().err


def test_cli_entry_exits_with_the_result(tmp_path, monkeypatch):
    paths = _drifted(tmp_path)
    monkeypatch.setattr("boxmunge.commands.project_forget_cmd.BoxPaths", lambda: paths)
    with pytest.raises(SystemExit) as exc:
        cmd_project_forget(["gone"])
    assert exc.value.code == 0


def test_forget_names_the_kept_volumes(tmp_path, monkeypatch, capsys):
    paths = _drifted(tmp_path)
    monkeypatch.setattr("boxmunge.docker_containers.project_volumes",
                        lambda p: ["gone_pgdata"])
    assert run_project_forget("gone", paths) == 0
    assert "Docker volumes are kept: gone_pgdata" in capsys.readouterr().out


def _lock_files(paths):
    return {"project": paths.project_lock_file("gone"),
            "secrets": paths.project_secrets_lock("gone")}


def _try_lock(path) -> int:
    """A new opener's exclusive, non-blocking flock; raises OSError if held."""
    fd = LockFile(path).fd
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise
    return fd


@pytest.mark.parametrize("which", ["project", "secrets"])
def test_a_lock_opened_before_forget_and_taken_after_it_still_excludes(tmp_path, which):
    """F07, with real flocks. A command opened the lock file before forget
    ran and takes the flock after it: the next opener of the name must find
    the same inode, and so be refused."""
    paths = _drifted(tmp_path)
    lock = _lock_files(paths)[which]
    early = LockFile(lock).fd
    try:
        assert run_project_forget("gone", paths) == 0
        fcntl.flock(early, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert lock.stat().st_ino == os.fstat(early).st_ino
        with pytest.raises(OSError):
            _try_lock(lock)
    finally:
        os.close(early)
    os.close(_try_lock(lock))  # released: the next command gets it


def test_a_command_that_locks_as_forget_lets_go_excludes_the_next(tmp_path, monkeypatch):
    """F07, the audit's interleaving: another command takes the project lock
    the moment forget releases it. While it holds, a command for the same
    name (the project re-added, say) is refused, not handed a second lock."""
    paths = _drifted(tmp_path)
    held: list[int] = []
    monkeypatch.setattr(project_forget_cmd, "log_operation",
                        lambda *a, **k: held.append(_try_lock(paths.project_lock_file("gone"))))
    try:
        assert run_project_forget("gone", paths) == 0
        assert len(held) == 1
        add_project("gone", paths)
        with pytest.raises(LockError, match="Another operation is in progress for 'gone'"):
            with project_lock("gone", paths):
                pass
    finally:
        for fd in held:
            os.close(fd)
    with project_lock("gone", paths):  # the holder is done: the next one runs
        pass


def test_forget_as_non_root_fails_cleanly(tmp_path, monkeypatch, capsys):
    paths = _drifted(tmp_path)
    monkeypatch.setattr("boxmunge.commands.project_forget_cmd.running_as_root", lambda: False)
    assert run_project_forget("gone", paths) == 1
    assert "operator-only: run it as root" in capsys.readouterr().err
    assert is_registered("gone", paths)


def test_a_deploy_that_wins_the_race_keeps_the_project(tmp_path, monkeypatch, capsys):
    """The directory appears after the caller's first look, before the lock."""
    paths = _drifted(tmp_path)
    real = project_forget_cmd._refusal
    calls = []

    def racing(project, p):
        calls.append(project)
        p.project_dir(project).mkdir()  # a deploy lands just before the check
        return real(project, p)

    monkeypatch.setattr(project_forget_cmd, "_refusal", racing)
    assert run_project_forget("gone", paths) == 1
    assert is_registered("gone", paths)
    assert paths.project_scan_state("gone").exists()
    assert calls == ["gone"]


def test_an_entry_removed_concurrently_is_a_clear_error_not_a_traceback(tmp_path, monkeypatch, capsys):
    paths = _drifted(tmp_path)

    def gone(project, p):
        raise ValueError(f"Project '{project}' is not registered on this server.")

    monkeypatch.setattr(project_forget_cmd, "remove_project", gone)
    assert run_project_forget("gone", paths) == 1
    assert "is not registered on this server" in capsys.readouterr().err


def test_forget_clears_all_project_consent_directly_as_root(tmp_path, monkeypatch):
    from boxmunge import plugin_policy
    from boxmunge.plugin_access import BoxConsent
    from boxmunge.plugin_root_flags import RootFlags
    paths = _drifted(tmp_path)
    monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid())
    monkeypatch.setattr(plugin_policy, 'GROUP', os.getgid())
    monkeypatch.setenv('SUDO_UID', '1001')
    paths.audit_log.parent.mkdir(parents=True, exist_ok=True)
    paths.audit_log.touch()
    BoxConsent.add(paths, 'gone', 'dashboard', 'manage', 'root')
    RootFlags.grant_sensitive(paths, 'gone', 'dashboard', 'project.logs')
    directory = paths.config / 'plugin-consent'
    directory.mkdir(mode=0o755)
    (directory / 'gone.json').write_text('{}')
    monkeypatch.setattr('boxmunge.consent_snapshot_client.subprocess.run', lambda *a, **kw: pytest.fail('cleanup must use the root library'))
    assert run_project_forget('gone', paths) == 0
    assert not (directory / 'gone.json').exists()
    assert 'gone' not in BoxConsent.load(paths).entries
    assert 'gone' not in RootFlags.load(paths).sensitive


def test_a_forget_that_cannot_end_access_says_so_and_fails(tmp_path, monkeypatch, capsys):
    from boxmunge.commands import project_forget_cmd
    paths = _drifted(tmp_path)
    monkeypatch.setattr(project_forget_cmd, 'end_project_access', lambda *a: (_ for _ in ()).throw(OSError('disk full')))
    assert run_project_forget('gone', paths) == 1
    err = capsys.readouterr().err
    assert 'disk full' in err and "Access to 'gone' has not ended" in err and 'remove gone' in err
