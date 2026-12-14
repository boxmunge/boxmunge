# SPDX-License-Identifier: Apache-2.0
"""`upgrade-check`: the target release's own readiness check, through the shim."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from boxmunge.commands.upgrade_check_cmd import cmd_upgrade_check, run_upgrade_check
from boxmunge.paths import BoxPaths
from tests.test_upgrade_check_result import finding, k3, readiness

RUN = "boxmunge.commands.upgrade_check_cmd.subprocess.Popen"
DISCOVER = "boxmunge.upgrade_target.discover_update"


def _box(tmp_path: Path, *, version: str = "0.11.8+abc", optout: bool = False) -> BoxPaths:
    paths = BoxPaths(root=tmp_path / "bm")
    paths.config.mkdir(parents=True)
    paths.config_file.write_text("hostname: t\n"
                                 + ("version_check:\n  enabled: false\n" if optout else ""))
    paths.version_file.write_text(version + "\n")
    return paths


def _shim(doc, rc: int, stderr: str = "") -> MagicMock:
    """A started shim that ends with `rc`, having printed `doc`."""
    stdout = doc if isinstance(doc, str) else json.dumps(doc) + "\n"
    proc = MagicMock(returncode=rc)
    proc.communicate.return_value = (stdout.encode(), stderr.encode())
    return proc


BLOCKED = k3("blocked", reasons=["the readiness check found what blocks the upgrade"],
             readiness=readiness([("app", [finding("project.image_missing", "block",
                                                   "image gone", "prod-deploy app --redeploy")]),
                                  ("web", [])]))


def test_pass_runs_the_shims_check_verb_and_exits_0(tmp_path, capsys) -> None:
    paths = _box(tmp_path)
    with patch(RUN, return_value=_shim(k3(), 0)) as run:
        assert run_upgrade_check(paths, "0.12.0", as_json=False) == 0
    assert run.call_args[0][0] == ["sudo", "-n", str(paths.bin / "boxmunge-upgrade"),
                                   "check", "0.12.0"]
    assert run.call_args[1]["stdin"] is subprocess.DEVNULL
    captured = capsys.readouterr()
    assert captured.out.startswith("Result: PASS (complete)")
    assert "several minutes" in captured.err


def test_a_shim_that_gives_no_verdict_in_time_is_cant_verify_and_left_alone(
        tmp_path, capsys) -> None:
    """deploy cannot signal the root shim, which ends within its own limits."""
    from boxmunge.commands.upgrade_check_cmd import SHIM_TIMEOUT_SECS
    proc = MagicMock()
    proc.communicate.side_effect = subprocess.TimeoutExpired("sudo", SHIM_TIMEOUT_SECS)
    with patch(RUN, return_value=proc):
        assert run_upgrade_check(_box(tmp_path), "0.12.0", as_json=True) == 1
    assert proc.communicate.call_args[1] == {"timeout": SHIM_TIMEOUT_SECS}
    proc.kill.assert_not_called()
    proc.terminate.assert_not_called()
    doc = json.loads(capsys.readouterr().out)
    assert (doc["result"], doc["stage"]) == ("cant_verify", "shim")
    assert f"{SHIM_TIMEOUT_SECS} s" in doc["reasons"][0]
    assert "upgrade-check again" in doc["reasons"][0]


def test_the_time_limit_is_over_the_shims_own_worst_case() -> None:
    """Three prerequisites at 60 s, the venv 900 s, the readiness check and
    the dry run 300 s each, and a bundle download at curl's 600 s."""
    from boxmunge.commands.upgrade_check_cmd import SHIM_TIMEOUT_SECS
    assert SHIM_TIMEOUT_SECS > 3 * 60 + 900 + 300 + 300 + 600


def test_exit_code_0_only_on_pass(tmp_path) -> None:
    paths = _box(tmp_path)
    with patch(RUN, return_value=_shim(BLOCKED, 1)):
        assert run_upgrade_check(paths, "0.12.0", as_json=False) == 1
    with patch(RUN, return_value=_shim(k3("cant_verify", "refused", reasons=["busy"],
                                          readiness=None, dry_run=None, prerequisites=[]), 1)):
        assert run_upgrade_check(paths, "0.12.0", as_json=False) == 1
    with patch(RUN, return_value=_shim("", 0)):
        assert run_upgrade_check(paths, "0.12.0", as_json=False) == 1


def test_blocked_renders_every_project_and_the_rule(tmp_path, capsys) -> None:
    with patch(RUN, return_value=_shim(BLOCKED, 1)):
        run_upgrade_check(_box(tmp_path), "0.12.0", as_json=False)
    out = capsys.readouterr().out
    assert "app: blocked" in out and "web: pass, nothing to do" in out
    assert "Fix: prod-deploy app --redeploy" in out
    assert "do not upgrade" in out


def test_json_prints_the_k3_object_again(tmp_path, capsys) -> None:
    with patch(RUN, return_value=_shim(BLOCKED, 1)):
        assert run_upgrade_check(_box(tmp_path), "0.12.0", as_json=True) == 1
    captured = capsys.readouterr()
    doc = json.loads(captured.out)
    assert doc["check"] == 1 and doc["result"] == "blocked"
    assert doc["readiness"]["projects"][0]["findings"][0]["id"] == "project.image_missing"
    assert captured.err == ""


def test_the_shim_dying_early_is_cant_verify_quoting_stderr(tmp_path, capsys) -> None:
    with patch(RUN, return_value=_shim("", 1, "boxmunge-upgrade: FATAL: no systemd-run\n")):
        assert run_upgrade_check(_box(tmp_path), "0.12.0", as_json=False) == 1
    out = capsys.readouterr().out
    assert out.startswith("Result: CAN'T VERIFY (shim)")
    assert "FATAL: no systemd-run" in out


def test_a_verdict_for_another_release_is_cant_verify(tmp_path, capsys) -> None:
    with patch(RUN, return_value=_shim(k3(readiness=readiness(release="0.11.9")), 0)):
        assert run_upgrade_check(_box(tmp_path), "0.12.0", as_json=False) == 1
    assert "0.11.9" in capsys.readouterr().out


def test_opted_out_without_version_exits_2_and_asks_nobody(tmp_path, capsys) -> None:
    with patch(DISCOVER, side_effect=AssertionError("discovery was asked")), \
         patch(RUN, side_effect=AssertionError("sudo was called")):
        assert run_upgrade_check(_box(tmp_path, optout=True), None, as_json=True) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "version_check.enabled: false" in captured.err and "--version" in captured.err


def test_the_newest_from_discovery_is_checked(tmp_path) -> None:
    with patch(DISCOVER, return_value={"action": "upgrade", "version": "0.12.0"}), \
         patch(RUN, return_value=_shim(k3(), 0)) as run:
        assert run_upgrade_check(_box(tmp_path), None, as_json=False) == 0
    assert run.call_args[0][0][-1] == "0.12.0"


def test_an_up_to_date_box_has_nothing_to_check(tmp_path, capsys) -> None:
    with patch(DISCOVER, return_value={"action": "up_to_date"}), \
         patch(RUN, side_effect=AssertionError("sudo was called")):
        assert run_upgrade_check(_box(tmp_path), None, as_json=False) == 2
    err = capsys.readouterr().err
    assert "newest release" in err and "`upgrade-howto`" in err


@pytest.mark.parametrize("version", ["0.11.8", "0.11.7"])
def test_a_release_not_newer_than_the_box_is_refused(tmp_path, capsys, version) -> None:
    with patch(RUN, side_effect=AssertionError("sudo was called")):
        assert run_upgrade_check(_box(tmp_path), version, as_json=False) == 2
    err = capsys.readouterr().err
    assert "already runs 0.11.8" in err and "--version X.Y.Z" in err


def test_a_pre_release_box_checks_its_release(tmp_path) -> None:
    answer = {**readiness(), "installed": "0.12.0-rc.1"}
    with patch(RUN, return_value=_shim(k3(installed="0.12.0-rc.1", readiness=answer), 0)):
        assert run_upgrade_check(_box(tmp_path, version="0.12.0-rc.1"), "0.12.0",
                                 as_json=False) == 0


def test_cmd_parses_version_and_json() -> None:
    with patch("boxmunge.commands.upgrade_check_cmd.run_upgrade_check", return_value=1) as run, \
         pytest.raises(SystemExit) as done:
        cmd_upgrade_check(["--json", "--version", "0.12.0"])
    assert done.value.code == 1
    assert run.call_args[0][1:] == ("0.12.0",) and run.call_args[1] == {"as_json": True}


@pytest.mark.parametrize("as_json", [False, True])
def test_0128_check_cli_shows_the_real_readiness_floor_refusal(
        tmp_path, monkeypatch, capsys, as_json) -> None:
    from boxmunge import readiness as rules
    from boxmunge.readiness_contract import to_json
    from boxmunge.upgrade_floor import BRIDGE_COMMAND
    from tests.readiness_helpers import make_box

    paths = make_box(tmp_path / "bm", installed="0.12.8")
    monkeypatch.setattr(rules, "get_build_version", lambda: "0.13.0")
    answer = to_json(rules.evaluate(paths))
    [floor] = answer["box"]
    verdict = k3("blocked", "dry_run", target="0.13.0", installed="0.12.8",
                 prerequisites=[], readiness=answer,
                 reasons=[floor["message"]], dry_run={"ok": False, "output": floor["message"]})
    monkeypatch.setattr("boxmunge.commands.upgrade_check_cmd.BoxPaths", lambda: paths)
    args = ["--version", "0.13.0"] + (["--json"] if as_json else [])
    with patch(RUN, return_value=_shim(verdict, 1)) as run, pytest.raises(SystemExit) as done:
        cmd_upgrade_check(args)
    assert done.value.code == 1
    assert run.call_args[0][0][-2:] == ["check", "0.13.0"]
    out = capsys.readouterr().out
    assert BRIDGE_COMMAND in out
    if as_json:
        assert json.loads(out)["readiness"] == answer
    else:
        assert "Result: BLOCKED" in out and "box.upgrade_floor" in out


def test_a_malformed_version_is_refused_before_anything_is_read(tmp_path, capsys) -> None:
    paths = BoxPaths(root=tmp_path / "nothing-here")
    assert run_upgrade_check(paths, "0.12", as_json=False) == 2
    assert "'0.12' is not a release X.Y.Z" in capsys.readouterr().err


@pytest.mark.parametrize("args", [["0.12.0"], ["--version"], ["--force"], ["--dry-run"]])
def test_cmd_usage_errors_exit_2(args: list[str]) -> None:
    with pytest.raises(SystemExit) as done:
        cmd_upgrade_check(args)
    assert done.value.code == 2


@pytest.mark.parametrize("as_json", [False, True])
@pytest.mark.parametrize("state", ["local", "remote", "remapped", "stopped", "rolling-back"])
def test_bridge_check_required_migration_preparation(tmp_path, capsys, as_json, state) -> None:
    paths = _box(tmp_path, version="0.12.10")
    with paths.config_file.open("a") as f:
        if state == "remote":
            f.write("backup_remote: archive:box\n")
        elif state != "local":  # remapped; or a migration or rollback stopped after its switch
            f.write("userns:\n  name: boxmunge-remap\n  offset: 1048576\n")
    if state in ("stopped", "rolling-back"):
        paths.userns_marker.write_text("userns-migrate (to resume) or userns-rollback\n"
                                       if state == "stopped" else "userns-rollback\n")
    kind = "fact" if state == "remapped" else "required"
    answer = k3(installed="0.12.10", target="0.13.0",
                readiness={**readiness(release="0.13.0"), "installed": "0.12.10"})
    with patch(RUN, return_value=_shim(answer, 0)):
        assert run_upgrade_check(paths, "0.13.0", as_json=as_json) == 0
    out = capsys.readouterr().out
    if as_json:
        item = json.loads(out)["userns"]
        assert item["kind"] == kind
        text = item["message"]
    else:
        assert f"[{kind}] Docker user-namespace remapping" in out
        assert out.splitlines()[-1].startswith("Result is PASS")
        text = out
    if state in ("local", "remote", "stopped"):
        from boxmunge.userns.upgrade_notice import OUTAGE
        assert OUTAGE in text
    if state == "remapped":
        assert "already remapped" in text and "estimated downtime" not in text
    elif state in ("stopped", "rolling-back"):
        assert "stopped part-way" in text and "already remapped" not in text
        from boxmunge.userns.journal import interrupted_remedy
        from boxmunge.userns.marker import SHIM
        assert interrupted_remedy(f"{SHIM} ", rollback=state == "rolling-back") in text
        assert "upgrade refuses until" in text and "Ask the supervisor" in text
        assert "then re-run the upgrade" in text and "resumes a stopped one" not in text
    else:
        assert "measured on a small test box: about 95-180 s" in text
        assert "estimated downtime as a range" in text
        assert "three times" in text
        assert "orphan volume archives" in text and "10% headroom" in text
        if state == "local":
            assert "type exactly YES" in text and "--accept-no-offsite-backup" in text
        else:
            assert "remote is configured" in text and "type exactly YES" not in text
