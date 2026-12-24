# SPDX-License-Identifier: Apache-2.0
"""Every consumer of a snapshot goes through snapshot_trust: restore's and
test-restore's flags and exit codes, the MCP tool and the API listing, and
the callers that may never weaken the check (rollback, self-test).
snapshot_trust's own refusals: tests/test_snapshot_trust.py."""
from __future__ import annotations

from unittest.mock import patch

import pytest

from boxmunge.commands import restore, rollback, self_test_cmd
from boxmunge.commands.restore import cmd_restore, run_restore
from boxmunge.commands.test_restore_cmd import cmd_test_restore, run_test_restore
from boxmunge.mcp_server import call_tool
from boxmunge.snapshot_trust import EXIT_REFUSED, TrustOptions
from boxmunge.upgrade_state import write_probation
from tests.fake_system_container import FakeSystemContainer, fake_age
from tests.snapshot_signing_helpers import foreign_key, sign_snapshot
from tests.test_commands.test_restore_cmd import _setup_project

pytestmark = pytest.mark.usefixtures("owner_session")

P = "myapp"
SIGNED = "myapp-2026-03-29T020000.tar.gz.age"   # _setup_project's, signed
UNSIGNED = "myapp-2026-03-30T020000.tar.gz.age"
KEY = "bmsig-ed25519:" + "A" * 43


@pytest.fixture
def box(paths):
    _setup_project(paths)
    (paths.project_backups(P) / UNSIGNED).write_bytes(b"from off-site")
    return paths


@pytest.fixture
def age(box, monkeypatch):
    FakeSystemContainer(box, handler=fake_age(box)).install(monkeypatch)


def _exit(main, argv: list[str]) -> int:
    with pytest.raises(SystemExit) as excinfo:
        main(argv)
    return excinfo.value.code


# -- restore ---------------------------------------------------------------------

def test_restore_refuses_an_unsigned_snapshot_before_the_prompt_or_the_lock(box, capsys):
    with patch.object(restore, "confirm") as prompt, \
            patch.object(restore, "project_lock") as lock:
        assert run_restore(P, box, snapshot=UNSIGNED) == EXIT_REFUSED
    prompt.assert_not_called()
    lock.assert_not_called()
    err = capsys.readouterr().err
    assert f"{UNSIGNED} has no signature file" in err
    assert f"restore {P} {UNSIGNED} --allow-unsigned" in err
    assert "This restore stopped nothing and restored nothing" in err


def test_restore_prompt_shows_who_signed_it(box, capsys):
    with patch.object(restore, "confirm", return_value=False):
        assert run_restore(P, box, snapshot=SIGNED) == 1
    out = capsys.readouterr().out
    assert f"Will restore {P} from {SIGNED}" in out and "Signed by this box's key" in out
    assert "Snapshots of" not in out   # named: no listing


def test_restore_without_a_name_lists_each_snapshots_status_then_picks_the_signed_one(
        box, capsys):
    with patch.object(restore, "confirm", return_value=False):
        assert run_restore(P, box) == 1
    captured = capsys.readouterr()
    assert f"  {SIGNED}  [signed]" in captured.out and f"  {UNSIGNED}  [unsigned]" in captured.out
    assert f"Will restore {P} from {SIGNED}" in captured.out
    assert f"Passed over {UNSIGNED}: {UNSIGNED} has no signature file" in captured.err


def test_restore_under_the_lock_checks_again_with_the_runs_flags(box):
    seen: list = []
    with patch.object(restore, "_run_restore_inner",
                      lambda *a, **k: seen.append(a[2]) or 0):
        assert run_restore(P, box, snapshot=UNSIGNED, yes=True,
                           trust=TrustOptions(allow_unsigned=True)) == 0
        assert run_restore(P, box, snapshot=None, yes=True) == 0
    assert [(v.name, v.status) for v in seen] == [(UNSIGNED, "unsigned"), (SIGNED, "signed")]


def test_restore_locked_refuses_before_writing_or_stopping_anything(box, capsys):
    with patch.object(restore, "clear_probation_if_active") as probation, \
            patch.object(restore, "sweep_stale_dumps") as sweep, \
            patch.object(restore, "_run_restore_inner") as inner:
        assert restore.restore_locked(P, box, UNSIGNED) == EXIT_REFUSED
    for step in (probation, sweep, inner):
        step.assert_not_called()


@pytest.mark.parametrize("canary", [False, True])
def test_a_restore_ends_probation_unless_it_is_the_self_tests(box, canary):
    box.upgrade_state.mkdir(parents=True, exist_ok=True)
    write_probation(box, "0.14.1", "a")
    before = box.probation.read_bytes()
    with patch.object(restore, "_run_restore_inner", return_value=0) as inner:
        assert run_restore(P, box, yes=True, canary=canary) == 0
    inner.assert_called_once()
    assert box.probation.exists() is canary
    if canary:
        assert box.probation.read_bytes() == before


def test_restore_cli_passes_the_flags_for_this_run(box):
    with patch.object(restore, "run_restore", return_value=0) as run:
        assert _exit(cmd_restore, [P, UNSIGNED, "--allow-unsigned", "--trust-key", KEY]) == 0
    assert run.call_args.kwargs["trust"] == TrustOptions(allow_unsigned=True, trust_key=KEY)
    with patch.object(restore, "run_restore", return_value=0) as run:
        assert _exit(cmd_restore, [P]) == 0
    assert run.call_args.kwargs["trust"] == TrustOptions()


@pytest.mark.parametrize("main", [cmd_restore, cmd_test_restore])
def test_a_trust_key_that_is_not_a_key_is_a_usage_error_that_does_not_repeat_it(
        box, capsys, main):
    bad = "bmsig-ed25519:\x1b[31mnot-a-key"
    with patch.object(restore, "run_restore") as run:
        assert _exit(main, [P, "--trust-key", bad]) == 2
    run.assert_not_called()
    err = capsys.readouterr().err
    assert "--trust-key must be a signing key" in err and "\x1b" not in err


# -- test-restore ----------------------------------------------------------------

def test_test_restore_refuses_with_the_refusal_exit_code(box, age, capsys):
    assert run_test_restore(P, box, UNSIGNED) == EXIT_REFUSED
    err = capsys.readouterr().err
    assert "FAIL:" in err and f"test-restore {P} {UNSIGNED} --allow-unsigned" in err


def test_test_restore_picks_the_newest_signed_and_takes_the_flags(box, age, capsys):
    assert run_test_restore(P, box) == 0
    assert f"Testing restore of {SIGNED}" in capsys.readouterr().out
    assert run_test_restore(P, box, UNSIGNED, TrustOptions(allow_unsigned=True)) == 0
    assert "UNSIGNED" in capsys.readouterr().out


def test_test_restore_cli_flags(box):
    with patch("boxmunge.commands.test_restore_cmd.run_test_restore", return_value=0) as run:
        assert _exit(cmd_test_restore, [P, UNSIGNED, "--allow-unsigned"]) == 0
    assert run.call_args.args[2:] == (UNSIGNED, TrustOptions(allow_unsigned=True))


# -- the callers that pass no override ---------------------------------------------

def test_rollback_and_self_test_never_weaken_the_check():
    """Neither passes trust: the snapshot each restores must verify as it is."""
    with patch.object(rollback, "restore_locked", return_value=0) as locked:
        assert rollback._restore_data(P, object(), SIGNED, "txn-1")
    assert "trust" not in locked.call_args.kwargs
    with patch.object(restore, "run_restore", return_value=1) as run:
        self_test_cmd._step_restore(self_test_cmd.SelfTestReport(), object())
    assert set(run.call_args.kwargs) == {"yes", "canary"}


# -- MCP and API -------------------------------------------------------------------

@pytest.mark.parametrize("override", [{"allow_unsigned": True}, {"trust_key": KEY}])
def test_mcp_restore_takes_no_override(override):
    with patch.object(restore, "run_restore") as run:
        result = call_tool("restore", {"project": P, "confirm": True, **override})
    run.assert_not_called()
    assert result["success"] is False and result["exit_code"] == 2


def test_mcp_restore_reports_a_refusal_in_its_json(box):
    with patch("boxmunge.mcp_tools._get_paths", return_value=box):
        result = call_tool("restore", {"project": P, "confirm": True, "snapshot": UNSIGNED})
    assert (result["success"], result["exit_code"]) == (False, EXIT_REFUSED)
    assert any("has no signature file" in m for m in result["messages"])


def test_backups_list_carries_each_snapshots_status(box, tmp_path):
    from tests.api.fakes import make_invoker
    from boxmunge.api.principal import Principal
    foreign = "myapp-2026-03-31T020000.tar.gz.age"
    (box.project_backups(P) / foreign).write_bytes(b"other box")
    sign_snapshot(box, P, foreign, key_path=foreign_key(tmp_path / "k")[0])
    result = make_invoker(box).invoke("backups.list", {"project": P}, Principal.operator())
    assert {s["name"]: s["status"] for s in result.data["snapshots"]} == {
        SIGNED: "signed", UNSIGNED: "unsigned", foreign: "untrusted"}
