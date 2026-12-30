# SPDX-License-Identifier: Apache-2.0
"""unban: root-only removal of one address's CrowdSec decisions."""
from __future__ import annotations

import json
import subprocess

import pytest

from boxmunge import crowdsec_decisions
from boxmunge.commands import unban_cmd as cmd

IP = "203.0.113.7"
ARGV = ["cscli", "decisions", "delete", "--ip", IP]


@pytest.fixture
def root(monkeypatch):
    monkeypatch.setattr(cmd, "running_as_root", lambda: True)
    monkeypatch.setattr(cmd, "BoxPaths", lambda: object())
    logged: list[tuple] = []
    monkeypatch.setattr(cmd, "log_operation", lambda *a, **k: logged.append(a[:2]))
    return logged


LIST_ARGV = ["cscli", "decisions", "list", "--ip", IP, "--all", "-o", "json"]


def _alerts(*decisions):
    return json.dumps([{"decisions": [{"scope": s, "value": v, "type": "ban"} for s, v in decisions]}])


def _run_returning(monkeypatch, stderr="", returncode=0, calls=None, listing="null"):
    """`decisions list` prints `listing`; `decisions delete` exits returncode with stderr."""
    def fake(argv, **kw):
        if calls is not None:
            calls.append((argv, kw))
        if argv[2] == "list":
            return subprocess.CompletedProcess(argv, 0, listing, "")
        return subprocess.CompletedProcess(argv, returncode, "", stderr)
    monkeypatch.setattr(crowdsec_decisions.subprocess, "run", fake)


def _fails(args, capsys, code=1):
    with pytest.raises(SystemExit) as e:
        cmd.cmd_unban(args)
    assert e.value.code == code
    return capsys.readouterr().err


def test_refuses_non_root(monkeypatch, capsys):
    monkeypatch.setattr(cmd, "running_as_root", lambda: False)
    assert "sudo boxmunge-server unban" in _fails([IP], capsys)


@pytest.mark.parametrize("bad", ["nope", "203.0.113.0/24", "fe80::1%eth0", "300.1.1.1"])
def test_bad_address_refused_before_running_anything(root, monkeypatch, capsys, bad):
    calls: list = []
    _run_returning(monkeypatch, calls=calls)
    assert bad in _fails([bad], capsys)
    assert calls == []


def test_ipv4_mapped_refused_naming_ipv4_form(root, monkeypatch, capsys):
    calls: list = []
    _run_returning(monkeypatch, calls=calls)
    err = _fails(["::ffff:203.0.113.7"], capsys)
    assert "give the IPv4 form: 203.0.113.7" in err and "stores" not in err
    assert calls == []


def test_range_mentioned_only_for_slash(root, capsys):
    assert "ranges" in _fails(["203.0.113.0/24"], capsys)
    assert "ranges" not in _fails(["nope"], capsys)


def test_nonzero_exit_without_output_shows_code(root, monkeypatch, capsys):
    _run_returning(monkeypatch, "", returncode=3)
    assert "exit 3" in _fails([IP], capsys)


def test_unparseable_shows_stdout_too(root, monkeypatch, capsys):
    def fake(argv, **kw):
        if argv[2] == "list":
            return subprocess.CompletedProcess(argv, 0, "null", "")
        return subprocess.CompletedProcess(argv, 0, "out-text", "err-text")
    monkeypatch.setattr(crowdsec_decisions.subprocess, "run", fake)
    err = _fails([IP], capsys)
    assert "out-text" in err and "err-text" in err


def test_missing_address_is_usage_error(root, capsys):
    _fails([], capsys, code=2)


def test_success(root, monkeypatch, capsys):
    calls: list = []
    _run_returning(monkeypatch, 'level=info msg="2 decision(s) deleted"\n', calls=calls)
    cmd.cmd_unban([IP])
    assert [c[0] for c in calls] == [LIST_ARGV, ARGV]
    assert calls[1][1]["check"] is False and calls[1][1]["timeout"] == 30
    assert calls[1][1].get("shell") is None
    assert capsys.readouterr().out.strip() == f"Unbanned {IP}: 2 decision(s) removed."
    assert root == [("unban", f"Unbanned {IP}: 2 decision(s) removed.")]


def test_ipv6_normalised(root, monkeypatch):
    calls: list = []
    _run_returning(monkeypatch, 'level=info msg="1 decision(s) deleted"', calls=calls)
    cmd.cmd_unban(["2001:DB8:0:0::1"])
    assert calls[-1][0][-1] == "2001:db8::1"


def test_zero_removed(root, monkeypatch, capsys):
    _run_returning(monkeypatch, 'level=info msg="0 decision(s) deleted"')
    assert f"No active CrowdSec decision for {IP}." in _fails([IP], capsys)
    assert root == []


def test_unparseable_output_is_error_showing_output(root, monkeypatch, capsys):
    _run_returning(monkeypatch, "something odd happened")
    assert "something odd happened" in _fails([IP], capsys)


def test_nonzero_exit_shows_stderr(root, monkeypatch, capsys):
    _run_returning(monkeypatch, "cscli: LAPI down", returncode=1)
    assert "cscli: LAPI down" in _fails([IP], capsys)


def test_range_decision_refused_naming_the_command_and_nothing_deleted(root, monkeypatch, capsys):
    calls: list = []
    listing = _alerts(("Ip", IP), ("Range", "203.0.113.0/24"), ("Range", "203.0.0.0/16"))
    _run_returning(monkeypatch, 'msg="1 decision(s) deleted"', calls=calls, listing=listing)
    err = _fails([IP], capsys)
    assert "sudo cscli decisions delete --range 203.0.113.0/24" in err
    assert "sudo cscli decisions delete --range 203.0.0.0/16" in err
    assert [c[0] for c in calls] == [LIST_ARGV] and root == []


def test_ip_decision_alone_is_deleted(root, monkeypatch, capsys):
    calls: list = []
    _run_returning(monkeypatch, 'msg="1 decision(s) deleted"', calls=calls, listing=_alerts(("Ip", IP)))
    cmd.cmd_unban([IP])
    assert calls[-1][0] == ARGV


def test_list_failure_and_garbage_are_errors_and_nothing_is_deleted(root, monkeypatch, capsys):
    calls: list = []
    _run_returning(monkeypatch, calls=calls, listing="not json")
    assert "unrecognised cscli output" in _fails([IP], capsys)
    assert [c[0] for c in calls] == [LIST_ARGV]


def test_cscli_missing(root, monkeypatch, capsys):
    def boom(argv, **kw):
        raise FileNotFoundError("cscli")
    monkeypatch.setattr(crowdsec_decisions.subprocess, "run", boom)
    assert "not found" in _fails([IP], capsys)


def test_cscli_timeout(root, monkeypatch, capsys):
    def boom(argv, **kw):
        raise subprocess.TimeoutExpired(argv, 30)
    monkeypatch.setattr(crowdsec_decisions.subprocess, "run", boom)
    assert "timed out" in _fails([IP], capsys)


def test_registered_and_listed():
    from boxmunge.cli import COMMANDS
    from boxmunge.commands.help import HELP_TEXT
    from boxmunge.commands.usage import USAGE
    assert COMMANDS["unban"] is cmd.cmd_unban
    assert "unban" in USAGE and "unban <ip>" in HELP_TEXT


def _api(monkeypatch, *codes):
    """cscli's exit codes, one per poll; the last repeats. The polls made."""
    left, polls = list(codes), []

    def fake(argv, **kw):
        polls.append(argv)
        code = left.pop(0) if len(left) > 1 else left[0]
        return subprocess.CompletedProcess(argv, code, "null", "connection refused" if code else "")
    monkeypatch.setattr(crowdsec_decisions.subprocess, "run", fake)
    return polls


def test_wait_for_api_is_not_taken_in_by_the_old_engine(monkeypatch):
    """It answers once or twice, goes away, and comes back: only steady answers count."""
    polls = _api(monkeypatch, 0, 0, 1, 1, 0)
    slept = []
    crowdsec_decisions.wait_for_api(sleep=slept.append, clock=lambda: 0.0)
    assert len(polls) == len(slept) == 4 + crowdsec_decisions.STEADY


def test_wait_for_api_gives_up_saying_why(monkeypatch):
    now = [0.0]
    _api(monkeypatch, 1)
    with pytest.raises(crowdsec_decisions.DecisionError, match="did not come back.*refused"):
        crowdsec_decisions.wait_for_api(sleep=lambda s: now.__setitem__(0, now[0] + s),
                                        clock=lambda: now[0])
    assert now[0] <= crowdsec_decisions.WAIT


def test_wait_for_api_ends_on_time_when_every_answer_hangs(monkeypatch):
    now = [0.0]

    def hang(argv, *, timeout, **kw):
        now[0] += timeout
        raise subprocess.TimeoutExpired(argv, timeout)
    monkeypatch.setattr(crowdsec_decisions.subprocess, "run", hang)
    with pytest.raises(crowdsec_decisions.DecisionError, match="timed out"):
        crowdsec_decisions.wait_for_api(sleep=lambda s: now.__setitem__(0, now[0] + s),
                                        clock=lambda: now[0])
    assert now[0] <= crowdsec_decisions.WAIT


@pytest.mark.parametrize(("state", "is_stopped"), [
    ("inactive", True), ("active", False), ("failed", False), ("activating", False)])
def test_only_a_unit_left_stopped_is_stopped(monkeypatch, state, is_stopped):
    monkeypatch.setattr(crowdsec_decisions.subprocess, "run",
                        lambda argv, **kw: subprocess.CompletedProcess(argv, 3, state + "\n", ""))
    assert crowdsec_decisions.stopped() is is_stopped
