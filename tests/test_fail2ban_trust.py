# SPDX-License-Identifier: Apache-2.0
"""fail2ban follows the trusted addresses without losing the operator's own."""
from __future__ import annotations

import subprocess

import pytest

from boxmunge import fail2ban_trust as f2b

IP = "203.0.113.7"


@pytest.fixture
def etc(tmp_path):
    (tmp_path / "jail.d").mkdir()
    (tmp_path / "jail.conf").write_text(
        "[INCLUDES]\nbefore = paths-debian.conf\n[DEFAULT]\n#ignoreip = 127.0.0.1/8 ::1\n"
        "bantime = 10m\n[sshd]\nport = ssh\nlogpath = %(sshd_log)s\n")
    return tmp_path


@pytest.fixture
def calls(monkeypatch):
    seen: list[list[str]] = []

    def run(argv, **kw):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 0, "1\n", "")
    monkeypatch.setattr(f2b.subprocess, "run", run)
    return seen


def own(etc):
    return etc / "jail.d" / f2b.NAME


def test_nothing_trusted_writes_nothing_and_does_not_reload(etc, calls):
    assert f2b.apply((), directory=etc) is False
    assert not own(etc).exists() and calls == []


def test_written_and_reloaded_once(etc, calls):
    assert f2b.apply((IP, "2001:db8::/48"), directory=etc) is True
    assert "[DEFAULT]\nignoreip = 203.0.113.7 2001:db8::/48\n" in own(etc).read_text()
    assert ["fail2ban-client", "reload"] in calls
    calls.clear()
    assert f2b.apply((IP, "2001:db8::/48"), directory=etc) is False
    assert calls == []


def test_the_operators_own_ignoreip_is_kept_per_section_last_file_wins(etc, calls):
    (etc / "jail.local").write_text("[DEFAULT]\nignoreip = 127.0.0.1/8, ::1\n   198.51.100.4\n"
                                    "[web]\nignoreip = 192.0.2.1\n")
    (etc / "jail.d" / "mine.local").write_text("[web]\nignoreip = %(known/x)s 192.0.2.2\n")
    f2b.apply((IP,), directory=etc)
    text = own(etc).read_text()
    assert f"[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 198.51.100.4 {IP}\n" in text
    assert f"[web]\nignoreip = %(known/x)s 192.0.2.2 {IP}\n" in text
    assert "[sshd]" not in text   # it inherits [DEFAULT]


def test_our_file_is_read_after_boxmunges_and_the_operators():
    assert sorted([f2b.NAME, "boxmunge-sshd.local", "mine.local"])[-1] == f2b.NAME


def test_removing_the_last_address_removes_the_file(etc, calls):
    f2b.apply((IP,), directory=etc)
    calls.clear()
    assert f2b.apply((), directory=etc) is True
    assert not own(etc).exists() and ["fail2ban-client", "reload"] in calls


def test_a_failed_reload_puts_the_file_back_so_the_next_run_retries(etc, monkeypatch):
    def run(argv, **kw):
        return subprocess.CompletedProcess(argv, 255 if argv[1] == "reload" else 0, "", "no socket")
    monkeypatch.setattr(f2b.subprocess, "run", run)
    for _ in range(2):
        with pytest.raises(f2b.Fail2banError, match="no socket"):
            f2b.apply((IP,), directory=etc)
        assert not own(etc).exists()


def test_a_stopped_fail2ban_gets_the_file_and_no_command(etc, monkeypatch):
    seen = []

    def run(argv, **kw):
        seen.append(argv[0])
        return subprocess.CompletedProcess(argv, 3, "", "")
    monkeypatch.setattr(f2b.subprocess, "run", run)
    assert f2b.apply((IP,), directory=etc) is True
    assert own(etc).exists() and f2b.lift(IP) == 0
    assert set(seen) == {"systemctl"}


def test_missing_fail2ban_is_an_error_only_with_something_to_trust(tmp_path):
    assert f2b.apply((), directory=tmp_path) is False
    with pytest.raises(f2b.Fail2banError, match="not installed"):
        f2b.apply((IP,), directory=tmp_path)


def test_unreadable_config_is_named_and_nothing_written(etc, calls):
    (etc / "jail.local").write_text("ignoreip = 1\n")
    with pytest.raises(f2b.Fail2banError, match="jail.local"):
        f2b.apply((IP,), directory=etc)
    assert not own(etc).exists()


def test_lift_counts_and_refuses_odd_output(calls, monkeypatch):
    assert f2b.lift(IP) == 1
    assert calls[-1] == ["fail2ban-client", "unban", IP]
    monkeypatch.setattr(f2b, "_client", lambda *a: "what")
    with pytest.raises(f2b.Fail2banError, match="unrecognised"):
        f2b.lift(IP)
