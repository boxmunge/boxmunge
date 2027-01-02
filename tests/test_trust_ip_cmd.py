# SPDX-License-Identifier: Apache-2.0
"""trust-ip: one list for both ban tools, and a ban in force is lifted."""
from __future__ import annotations

from contextlib import contextmanager

import pytest
import yaml

from boxmunge import crowdsec_policy, fail2ban_trust
from boxmunge.commands import trust_ip_cmd as cmd
from boxmunge.crowdsec_decisions import DecisionError
from boxmunge.crowdsec_policy import CrowdsecPolicyError
from boxmunge.fail2ban_trust import Fail2banError
from boxmunge.health_checks.trusted_addresses import check_trusted_addresses
from boxmunge.settings_files import Busy

IP = "203.0.113.7"


@pytest.fixture
def box(paths, monkeypatch, tmp_path):
    """Root on a box where both tools are installed and only record what they are asked."""
    paths.config_file.parent.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text("# mine\nhostname: box.example.com\nssh_port: 922\n")
    did: list[tuple] = []
    did_locked: list[bool] = []

    @contextmanager
    def locked(*a, wait, **k):
        assert wait is False   # bounded: backup-remote set holds the lock at a prompt
        did_locked.append(True)
        yield
        did_locked.pop()
    monkeypatch.setattr(cmd, "running_as_root", lambda: True)
    monkeypatch.setattr(cmd, "BoxPaths", lambda: paths)
    monkeypatch.setattr(cmd, "held", locked)
    monkeypatch.setattr(cmd, "log_operation", lambda *a, **k: None)
    monkeypatch.setattr(cmd, "log_error", lambda *a, **k: None)
    monkeypatch.setattr(cmd.crowdsec_policy, "CROWDSEC_DIR", tmp_path)

    def policy(p):
        assert did_locked == [True]   # both tools change under the settings lock
        did.append(("cs-apply",))
        return ["x"]
    monkeypatch.setattr(cmd.crowdsec_policy, "apply", policy)
    monkeypatch.setattr(cmd.fail2ban_trust, "apply", lambda e: did.append(("f2b-apply", e)) or True)
    monkeypatch.setattr(cmd.fail2ban_trust, "lift", lambda ip: did.append(("f2b-lift", ip)) or 1)
    monkeypatch.setattr(cmd, "range_decisions", lambda ip: [])
    monkeypatch.setattr(cmd, "banned", lambda ip: False)
    monkeypatch.setattr(cmd, "stopped", lambda: False)
    monkeypatch.setattr(cmd, "wait_for_api", lambda: did.append(("cs-back",)))
    monkeypatch.setattr(cmd.time, "sleep", lambda s: None)
    monkeypatch.setattr(fail2ban_trust, "FAIL2BAN_DIR", tmp_path / "no-fail2ban")
    monkeypatch.setattr(cmd, "delete_decisions", lambda ip: did.append(("cs-lift", ip)) or 1)
    return paths, did


def allowlist(paths):
    return (yaml.safe_load(paths.config_file.read_text()).get("crowdsec") or {}).get("allowlist")


def fails(args, capsys, code=1):
    with pytest.raises(SystemExit) as e:
        cmd.cmd_trust_ip(args)
    assert e.value.code == code
    return capsys.readouterr().err


def test_add_records_applies_then_lifts(box, capsys):
    paths, did = box
    cmd.cmd_trust_ip(["add", IP])
    assert allowlist(paths) == [IP]
    assert did == [("f2b-apply", (IP,)), ("cs-apply",), ("cs-back",),
                   ("f2b-lift", IP), ("cs-lift", IP)]
    assert paths.config_file.read_text().startswith("# mine\nhostname: box.example.com\n")
    assert "Trusted 203.0.113.7" in capsys.readouterr().out


def test_adding_again_keeps_one_entry_and_still_lifts(box, capsys):
    paths, did = box
    cmd.cmd_trust_ip(["add", IP])
    did.clear()
    cmd.cmd_trust_ip(["add", IP])
    assert allowlist(paths) == [IP] and ("cs-lift", IP) in did
    assert "already on the list" in capsys.readouterr().out


def test_an_address_in_a_listed_range_is_not_added(box, capsys):
    paths, _ = box
    with paths.config_file.open("a") as f:
        f.write('crowdsec: {allowlist: ["203.0.113.0/24"]}\n')
    cmd.cmd_trust_ip(["add", IP])
    assert allowlist(paths) == ["203.0.113.0/24"]
    assert "in 203.0.113.0/24" in capsys.readouterr().out


def test_removing_the_last_removes_the_block(box):
    paths, did = box
    cmd.cmd_trust_ip(["add", IP])
    cmd.cmd_trust_ip(["add", "2001:DB8::1"])
    assert allowlist(paths) == [IP, "2001:db8::1"]
    cmd.cmd_trust_ip(["remove", IP])
    did.clear()
    cmd.cmd_trust_ip(["remove", "2001:db8::1"])
    assert "crowdsec" not in yaml.safe_load(paths.config_file.read_text())
    assert did == [("f2b-apply", ()), ("cs-apply",), ("cs-back",)]


def test_removing_what_is_not_listed_changes_nothing(box, capsys):
    paths, did = box
    before = paths.config_file.read_text()
    err = fails(["remove", IP], capsys)
    assert "not on the list" in err and "trust-ip apply" in err
    assert paths.config_file.read_text() == before and did == []


@pytest.mark.parametrize("bad", ["nope", "203.0.113.0/24", "fe80::1%eth0", "::ffff:203.0.113.7",
                                 "0.0.0.0", "127.0.0.1", "::1", "224.0.0.1", "fe80::1"])
def test_only_one_usable_address(box, capsys, bad):
    paths, did = box
    before = paths.config_file.read_text()
    fails(["add", bad], capsys)
    assert paths.config_file.read_text() == before and did == []


@pytest.mark.parametrize("block", [
    'crowdsec:\n  allowlist:\n    - "198.51.100.4"  # the office\n',
    'crowdsec:  # ask Ann first\n  allowlist:\n    - "198.51.100.4"\n',
    'crowdsec: {allowlist: ["198.51.100.4"]}  # office\n'])
def test_comments_in_the_block_are_never_lost(box, capsys, block):
    paths, did = box
    with paths.config_file.open("a") as f:
        f.write(block)
    before = paths.config_file.read_text()
    err = fails(["add", IP], capsys)
    assert "comments" in err and "trust-ip apply" in err
    assert paths.config_file.read_text() == before and did == []


def test_one_tool_failing_does_not_stop_the_other_and_exits_1(box, monkeypatch, capsys):
    _, did = box

    def boom(entries):
        raise Fail2banError("f2b broke")
    monkeypatch.setattr(cmd.fail2ban_trust, "apply", boom)
    err = fails(["add", IP], capsys)
    assert "f2b broke" in err and f"run: sudo boxmunge-server trust-ip add {IP}" in err
    assert ("cs-apply",) in did and ("cs-lift", IP) in did


def test_crowdsec_failures_exit_1(box, monkeypatch, capsys):
    def policy(paths):
        raise CrowdsecPolicyError("cs broke")

    def decisions(ip):
        raise DecisionError("lapi down")
    monkeypatch.setattr(cmd.crowdsec_policy, "apply", policy)
    monkeypatch.setattr(cmd, "range_decisions", decisions)
    err = fails(["add", IP], capsys)
    assert "cs broke" in err and "may still ban" in err and "lapi down" in err


def test_a_range_ban_is_named_not_lifted(box, monkeypatch, capsys):
    _, did = box
    monkeypatch.setattr(cmd, "range_decisions", lambda ip: ["203.0.113.0/24"])
    err = fails(["add", IP], capsys)
    assert "still blocked" in err and "sudo cscli decisions delete --range 203.0.113.0/24" in err
    assert ("cs-lift", IP) not in did


def test_without_crowdsec_fail2ban_still_follows(box, monkeypatch, tmp_path):
    _, did = box
    monkeypatch.setattr(cmd.crowdsec_policy, "CROWDSEC_DIR", tmp_path / "absent")
    cmd.cmd_trust_ip(["add", IP])
    assert did == [("f2b-apply", (IP,)), ("f2b-lift", IP)]


def test_changes_need_root(box, monkeypatch, capsys):
    monkeypatch.setattr(cmd, "running_as_root", lambda: False)
    for args in (["add", IP], ["remove", IP], ["apply"]):
        assert f"sudo boxmunge-server trust-ip {' '.join(args)}" in fails(args, capsys)


@pytest.mark.parametrize("args", [[], ["bogus"], ["add"], ["list", IP], ["add", IP, IP]])
def test_usage_errors(box, capsys, args):
    fails(args, capsys, code=2)


def test_list_and_health(box, capsys):
    paths, _ = box
    cmd.cmd_trust_ip(["list"])
    assert "No address is trusted" in capsys.readouterr().out
    check = check_trusted_addresses(paths)
    assert check.status == "ok" and "trust-ip add" in check.detail
    cmd.cmd_trust_ip(["add", IP])
    capsys.readouterr()
    cmd.cmd_trust_ip(["list"])
    assert capsys.readouterr().out == IP + "\n"
    assert check_trusted_addresses(paths).detail.startswith("1 address")


def test_a_failed_remove_says_how_to_finish(box, monkeypatch, capsys):
    cmd.cmd_trust_ip(["add", IP])

    def boom(entries):
        raise Fail2banError("f2b broke")
    monkeypatch.setattr(cmd.fail2ban_trust, "apply", boom)
    assert "run: sudo boxmunge-server trust-ip apply" in fails(["remove", IP], capsys)


def test_a_ban_the_old_engine_makes_after_the_lift_is_lifted_too(box, monkeypatch, capsys):
    _, did = box
    answers = [True, False]
    monkeypatch.setattr(cmd, "banned", lambda ip: answers.pop(0))
    cmd.cmd_trust_ip(["add", IP])
    assert did.count(("cs-lift", IP)) == 2
    monkeypatch.setattr(cmd, "banned", lambda ip: ip == IP)
    assert "banned 203.0.113.7 again" in fails(["add", IP], capsys)


def test_a_crowdsec_that_does_not_come_back_exits_1(box, monkeypatch, capsys):
    def gone():
        raise DecisionError("did not come back")
    monkeypatch.setattr(cmd, "wait_for_api", gone)
    assert "did not come back" in fails(["add", IP], capsys)


def test_a_stopped_crowdsec_is_not_a_failure_but_is_said(box, monkeypatch, capsys):
    _, did = box
    monkeypatch.setattr(cmd, "stopped", lambda: True)
    cmd.cmd_trust_ip(["add", IP])
    out = capsys.readouterr().out
    assert "reads the list when it starts" in out and f"trust-ip add {IP}" in out
    assert ("cs-apply",) in did and ("cs-back",) not in did and ("cs-lift", IP) not in did


@pytest.mark.parametrize("args", [["add", IP], ["remove", IP], ["apply"]])
def test_a_held_settings_lock_ends_with_a_message(box, monkeypatch, capsys, args):
    _, did = box

    def busy(*a, **k):
        raise Busy("another change to the box settings is in progress")
    monkeypatch.setattr(cmd, "held", busy)
    assert "in progress" in fails(args, capsys)
    assert did == []


def test_apply_with_nothing_to_change_still_asks_crowdsec(box, monkeypatch, capsys):
    cmd.cmd_trust_ip(["add", IP])
    monkeypatch.setattr(cmd.crowdsec_policy, "apply", lambda p: [])

    def down(ip):
        raise DecisionError("lapi down")
    monkeypatch.setattr(cmd, "banned", down)
    assert "lapi down" in fails(["apply"], capsys)


def test_health_warns_when_a_tool_is_behind(box, monkeypatch, tmp_path):
    paths, _ = box
    f2b, cs = tmp_path / "f2b", tmp_path / "parsers" / "s02-enrich"
    (f2b / "jail.d").mkdir(parents=True)
    cs.mkdir(parents=True)
    monkeypatch.setattr(fail2ban_trust, "FAIL2BAN_DIR", f2b)
    assert check_trusted_addresses(paths).status == "ok"
    cmd.cmd_trust_ip(["add", IP])
    cmd.cmd_trust_ip(["add", "2001:db8::1"])
    check = check_trusted_addresses(paths)
    assert check.status == "warn" and "fail2ban and CrowdSec" in check.detail
    entries = (IP, "2001:db8::1")
    (f2b / "jail.d" / fail2ban_trust.NAME).write_text(fail2ban_trust.trusted_text({}, entries))
    assert "CrowdSec does not" in check_trusted_addresses(paths).detail
    (cs / "boxmunge-operator-allowlist.yaml").write_text(
        crowdsec_policy.allowlist_text(crowdsec_policy.CrowdsecPolicy(entries)))
    assert check_trusted_addresses(paths).status == "ok"
    cmd.cmd_trust_ip(["remove", IP])
    cmd.cmd_trust_ip(["remove", "2001:db8::1"])
    assert check_trusted_addresses(paths).status == "warn"   # exempt there, not listed here


def test_registered_and_not_for_the_deploy_shell():
    from boxmunge.cli import COMMANDS
    from boxmunge.commands.usage import USAGE
    from boxmunge.shell import ALLOWED_COMMANDS, OPERATOR_ONLY_COMMANDS
    assert COMMANDS["trust-ip"] is cmd.cmd_trust_ip and "trust-ip" in USAGE
    assert "trust-ip" in OPERATOR_ONLY_COMMANDS and "trust-ip" not in ALLOWED_COMMANDS
