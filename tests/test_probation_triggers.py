# SPDX-License-Identifier: Apache-2.0
"""C-07: only the owner's own backup ends upgrade probation. The nightly
backup-all timer, container-update's pre-update backup and self-test call the
same run_backup and must leave probation (and container-update's probation
gate) in place. So must a backup that a project key asks for."""
from __future__ import annotations

import os
from unittest.mock import patch

import pytest

from boxmunge import shell_scope
from boxmunge.commands.backup_cmd import cmd_backup, run_backup, run_backup_all
from boxmunge.mcp_server import call_tool
from boxmunge.paths import BoxPaths
from boxmunge.probation import clear_probation_if_active
from boxmunge.release_pin import SESSION_VAR
from boxmunge.upgrade_state import read_probation, write_probation
from tests.access_helpers import make_document, open_with_key, put_access
from tests.test_commands.test_backup_cmd import MANIFEST_NO_BACKUP, _setup_project


@pytest.fixture
def on_probation(paths: BoxPaths) -> BoxPaths:
    paths.upgrade_state.mkdir(parents=True, exist_ok=True)
    write_probation(paths, "1.2.3", "b")
    _setup_project(paths, MANIFEST_NO_BACKUP)
    return paths


def test_run_backup_leaves_probation(on_probation: BoxPaths) -> None:
    assert run_backup("myapp", on_probation) == 0
    assert read_probation(on_probation) is not None


def test_backup_all_timer_leaves_probation(on_probation: BoxPaths) -> None:
    run_backup_all(on_probation)
    assert read_probation(on_probation) is not None


def test_operator_backup_ends_probation(on_probation: BoxPaths) -> None:
    with patch("boxmunge.commands.backup_cmd.BoxPaths", return_value=on_probation):
        with pytest.raises(SystemExit) as exc:
            cmd_backup(["myapp"])
    assert exc.value.code == 0
    assert read_probation(on_probation) is None


def test_mcp_backup_ends_probation(on_probation: BoxPaths) -> None:
    from boxmunge.mcp_tools import _tool_backup
    with patch("boxmunge.mcp_tools._get_paths", return_value=on_probation):
        result = _tool_backup("myapp")
    assert result["success"] is True
    assert read_probation(on_probation) is None


@pytest.fixture
def session(on_probation: BoxPaths, monkeypatch, tmp_path):
    """run(key, route): a session that *key* opened backs up its project."""
    monkeypatch.setattr("boxmunge.access.caller.running_as_root", lambda: False)
    for module in ("mcp_server", "mcp_tools"):
        monkeypatch.setattr(f"boxmunge.{module}._get_paths", lambda: on_probation)
    monkeypatch.setattr("boxmunge.commands.backup_cmd.BoxPaths", lambda: on_probation)
    document = make_document()
    document["projects"]["myapp"] = document["projects"].pop("shop")
    put_access(on_probation, document)

    def run(key: int, route: str) -> None:
        open_with_key(monkeypatch, tmp_path, key)
        if route == "mcp":
            assert call_tool("backup", {"project": "myapp"})["success"] is True
            return
        assert shell_scope.open_session(on_probation, "backup", ["myapp"]) is not None
        with pytest.raises(SystemExit) as exc:
            cmd_backup(["myapp"])
        assert exc.value.code == 0
    with patch.dict(os.environ):     # the shell marks its own environment
        yield run


STAYS = "Probation stays active: a project key's backup does not end it"


@pytest.mark.parametrize("route", ["ssh", "mcp"])
def test_a_project_keys_backup_leaves_probation(on_probation: BoxPaths, session, route) -> None:
    session(2, route)
    assert read_probation(on_probation) is not None
    log = (on_probation.logs / "boxmunge.log").read_text()
    assert log.count(STAYS) == 1 and "Probation ended early" not in log


@pytest.mark.parametrize("route", ["ssh", "mcp"])
def test_the_owners_backup_ends_probation(on_probation: BoxPaths, session, route) -> None:
    session(1, route)
    assert read_probation(on_probation) is None
    assert STAYS not in (on_probation.logs / "boxmunge.log").read_text()


@pytest.mark.parametrize("route", ["ssh", "mcp"])
def test_the_supervisors_backup_ends_probation(on_probation: BoxPaths, session, monkeypatch, route) -> None:
    monkeypatch.setattr("boxmunge.access.caller.running_as_root", lambda: True)
    monkeypatch.setattr("boxmunge.access.session.running_as_root", lambda: True)
    session(1, route)
    assert read_probation(on_probation) is None


@pytest.mark.parametrize("route", ["ssh", "mcp"])
def test_a_project_keys_backup_says_nothing_outside_probation(on_probation: BoxPaths, session, route) -> None:
    on_probation.probation.unlink()
    session(2, route)
    log = on_probation.logs / "boxmunge.log"
    assert not log.exists() or STAYS not in log.read_text()


@pytest.mark.parametrize("route", ["ssh", "mcp"])
def test_a_damaged_record_does_not_stop_a_project_keys_backup(on_probation: BoxPaths, session, route) -> None:
    on_probation.probation.write_text("{not json")
    session(2, route)
    assert "its record cannot be read" in (on_probation.logs / "boxmunge.log").read_text()


def test_a_project_keys_release_ends_probation(on_probation: BoxPaths, monkeypatch) -> None:
    """The stash would put the older files back under the new release."""
    monkeypatch.setenv(SESSION_VAR, "1")
    clear_probation_if_active(on_probation, "deploy")
    assert read_probation(on_probation) is None
