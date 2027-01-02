# SPDX-License-Identifier: Apache-2.0
"""`hold`: root only, never the deploy shell; input checked before anything."""
from __future__ import annotations

import json
import sys

import pytest

from boxmunge.commands import hold_cmd
from boxmunge.holds import store
from boxmunge.log_bounds.apply import Outcome
from boxmunge.paths import BoxPaths

pytestmark = pytest.mark.usefixtures("owner_session")


@pytest.fixture
def box(paths, monkeypatch):
    monkeypatch.setattr(BoxPaths.__init__, "__defaults__", (paths.root,))
    monkeypatch.setattr(hold_cmd, "running_as_root", lambda: True)
    monkeypatch.setenv("SUDO_USER", "alice")
    monkeypatch.setenv("SUDO_UID", "1001")
    applied: list[bool] = []
    monkeypatch.setattr("boxmunge.log_bounds.hold_apply.apply_hold_configs",
                        lambda p: applied.append(True) or Outcome(None))
    paths.logs.mkdir(parents=True, exist_ok=True)
    paths.audit_log.touch()
    paths.applied = applied
    return paths


def _run(args: list[str]) -> int:
    with pytest.raises(SystemExit) as e:
        hold_cmd.cmd_hold(args)
    return e.value.code


def _audit(paths) -> list[dict]:
    return [json.loads(line) for line in paths.audit_log.read_text().splitlines()]


def test_start_list_renew_end(box, capsys, monkeypatch) -> None:
    assert _run(["start", "abuse", "report", "42", "--sources", "journal,audit"]) == 0
    out = capsys.readouterr().out
    (hold,) = store.load(box)
    assert hold.reason == "abuse report 42" and hold.sources == ("journal", "audit")
    assert hold.who == {"sudo_user": "alice", "sudo_uid": 1001, "uid": hold.who["uid"]}
    assert f"hold renew {hold.id}." in out and box.applied == [True]
    assert "audit: " in out and "journal: not measured" in out
    assert _run(["list"]) == 0
    assert "abuse report 42" in capsys.readouterr().out
    assert _run(["list", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["holds"][0]["id"] == hold.id
    assert _run(["renew", hold.id]) == 0
    monkeypatch.setattr(sys, "stdin", None)
    assert _run(["end", hold.id]) == 1                     # no terminal: not ended
    assert store.load(box)[0].open
    assert _run(["end", hold.id, "--yes"]) == 0
    assert not store.load(box)[0].open
    actions = [(e["action"], e["outcome"]) for e in _audit(box)]
    assert actions == [(f"retention.hold_{k}", o) for k in ("start", "renew", "end")
                       for o in ("accepted", "succeeded")]
    assert "abuse" not in box.audit_log.read_text()


def test_a_fail2ban_or_crowdsec_hold_warns_what_it_cannot_keep(box, capsys) -> None:
    assert _run(["start", "r", "--sources", "fail2ban,crowdsec"]) == 0
    out = capsys.readouterr().out
    assert "logrotate keeps 4 weekly files" in out and "about 5 weeks" in out
    assert "log_max_age" in out
    assert _run(["list"]) == 0
    assert "fail2ban, partly: Debian's logrotate" in capsys.readouterr().out


def test_a_containers_only_project_hold_does_not_mention_caddy(box, capsys) -> None:
    assert _run(["start", "complaint", "--project", "myapp", "--sources", "containers"]) == 0
    out = capsys.readouterr().out
    assert "container log lines" in out and "Caddy lines" not in out


def test_a_project_hold_says_what_it_keeps(box, capsys) -> None:
    assert _run(["start", "complaint", "--project", "myapp"]) == 0
    captured = capsys.readouterr()
    assert "off-site expiry (backup-sync) deletes none" in captured.out
    assert "its domains' Caddy lines" in captured.out
    assert "not enforced" not in captured.out + captured.err
    assert "WARNING: containers: recreating or removing a container" in captured.out
    assert "WARNING: caddy: recreating Caddy's container" in captured.out
    assert "docker logs --timestamps" in captured.out
    assert _run(["list"]) == 0
    listed = capsys.readouterr().out
    assert "containers, partly: recreating or removing" in listed
    assert "caddy, partly: recreating Caddy's container" in listed
    assert _run(["list", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert set(doc["holds"][0]["partly"]) == {"containers", "caddy"}


def test_start_accepts_a_registered_namespace_project(box) -> None:
    name = "boxmunge-web"
    (box.state / "projects.txt").write_text(name + "\n")
    box.project_dir(name).mkdir()
    assert _run(["start", "complaint", "--project", name]) == 0
    (hold,) = store.load(box)
    assert hold.project == name
    assert box.applied == [True]


@pytest.mark.parametrize("name,registered", [
    ("boxmunge-new", False), ("boxmunge-selftest", False), ("boxmunge-selftest", True),
])
def test_start_refuses_unregistered_namespace_and_self_test_projects(
        box, capsys, name, registered) -> None:
    box.project_dir(name).mkdir()
    if registered:
        (box.state / "projects.txt").write_text(name + "\n")
    assert _run(["start", "complaint", "--project", name]) == 2
    assert "not a project a hold can name" in capsys.readouterr().err
    assert not store.record_path(box).exists()
    assert box.audit_log.read_text() == "" and box.applied == []


def test_a_box_hold_on_the_journal_names_neither_containers_nor_projects(box,
                                                                         capsys) -> None:
    assert _run(["start", "incident", "--sources", "journal"]) == 0
    out = capsys.readouterr().out
    assert "a project hold keeps" not in out and "recreating" not in out


@pytest.mark.parametrize("args", [
    ["start"], ["start", "x" * 301], ["start", "a\x1bb"], ["start", "r", "--sources", "bogus"],
    ["start", "r", "--sources", ""], ["start", "r", "--project", "../etc"],
    ["start", "r", "--project", "myapp", "--sources", "journal"], ["start", "-x"],
    ["renew", "../../upgrade-root/holds.json"], ["end", "01JF3Z8V4QK7W2M5N6P8R9S0TA"],
    ["renew"], ["end", "a", "b"], ["list", "extra"], ["bogus"], [], ["--dry-run"],
    ["list", "--dry-run"],
])
def test_hostile_or_wrong_input_changes_nothing(box, args, capsys) -> None:
    assert _run(args) == 2
    assert "ERROR:" in capsys.readouterr().err
    assert not store.record_path(box).exists() and box.audit_log.read_text() == ""


def test_a_forged_sudo_user_is_refused(box, monkeypatch) -> None:
    monkeypatch.setenv("SUDO_USER", "alice\nroot")
    assert _run(["start", "r"]) == 2
    assert not store.record_path(box).exists()


def test_an_unwritable_audit_log_leaves_no_hold(box, capsys) -> None:
    box.audit_log.unlink()
    assert _run(["start", "r"]) == 1
    assert "nothing changed" in capsys.readouterr().err
    assert store.load(box) == () and box.applied == []


def test_a_corrupt_record_is_reported_not_taken_for_no_holds(box, capsys) -> None:
    box.upgrade_root.mkdir(mode=0o700, exist_ok=True)
    store.record_path(box).write_text("{")
    assert _run(["list"]) == 1
    assert "prunes nothing" in capsys.readouterr().err
    assert _run(["start", "r"]) == 1
    assert store.record_path(box).read_text() == "{"


def test_not_root_is_refused_with_the_sudo_form(box, monkeypatch, capsys) -> None:
    monkeypatch.setattr(hold_cmd, "running_as_root", lambda: False)
    assert _run(["list"]) == 1
    assert "sudo boxmunge-server hold list" in capsys.readouterr().err


@pytest.mark.parametrize("args", [["list"], ["start", "x"], ["renew", "x"], ["end", "x"]])
def test_the_deploy_shell_cannot_run_hold(args, capsys) -> None:
    from boxmunge.shell import ALLOWED_COMMANDS, run_command
    assert "hold" not in ALLOWED_COMMANDS
    assert run_command("hold", args) == 1
    err = capsys.readouterr().err
    assert "hold is operator-only" in err and f"sudo boxmunge-server hold {' '.join(args)}" in err


@pytest.mark.parametrize("project", ["system", "caddy", "myapp-staging"])
def test_reserved_project_has_a_hold_specific_remedy(box, capsys, project):
    assert _run(["start", "retain", "--project", project]) == 2
    err = capsys.readouterr().err
    assert "existing project's name from project-list" in err
    assert "omit --project for a box-wide hold" in err
    assert "Choose another name" not in err
    assert not _audit(box) and box.applied == []
