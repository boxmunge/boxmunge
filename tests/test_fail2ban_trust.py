# SPDX-License-Identifier: Apache-2.0
"""fail2ban follows the trusted addresses without losing the operator's own.

fail2ban-client is a stand-in here: `jails` says what its dump shows for a
directory. What the real parser reads is in tests/integration/test_trust_ip_trixie.py."""
from __future__ import annotations

import configparser
import subprocess
from pathlib import Path

import pytest

from boxmunge import fail2ban_trust as f2b

IP = "203.0.113.7"


class Fake:
    def __init__(self, etc):
        self.etc, self.calls, self.fail, self.up = etc, [], set(), True
        self.jails = {"sshd": ["127.0.0.1/8"], "web": []}
        self.default = ["192.0.2.9"]
        self.reads_ours = True

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        if argv[0] == "systemctl":
            return subprocess.CompletedProcess(argv, 0 if self.up else 3, "", "")
        if argv[-1] in self.fail:
            return subprocess.CompletedProcess(argv, 255, "", "no socket")
        if argv[-1] == "-d":
            assert Path(argv[2]) != self.etc   # only ever a copy
            return subprocess.CompletedProcess(argv, 0, self.dump(Path(argv[2])), "")
        return subprocess.CompletedProcess(argv, 0, "1\n", "")

    def dump(self, directory):
        ours = configparser.ConfigParser()
        if self.reads_ours:
            ours.read(directory / "jail.d" / f2b.NAME)
        own_default = ours.defaults().get("ignoreip", "").split()
        out = ["WARNING noise", "['set', 'syslogsocket', 'auto']"]
        assert (directory / "jail.d" / f"zy-{f2b._PROBE}.local").exists()
        for jail, own in {**self.jails, f2b._PROBE: self.default}.items():
            if jail in ours:
                items = ours[jail]["ignoreip"].split()
            else:   # the probe sets none of its own: it shows [DEFAULT]'s, the last one read
                items = own_default if jail == f2b._PROBE and own_default else own
            out.append(str(["add", jail, "systemd"]))
            out += [str(["set", jail, "addignoreip", *items])] if items else []
        return "\n".join(out)

    def reloads(self):
        return self.calls.count(["fail2ban-client", "reload"])


@pytest.fixture
def etc(tmp_path):
    (tmp_path / "fail2ban" / "jail.d").mkdir(parents=True)
    return tmp_path / "fail2ban"


@pytest.fixture
def fake(etc, monkeypatch):
    client = Fake(etc)
    monkeypatch.setattr(f2b.subprocess, "run", client)
    return client


def own(etc):
    return etc / "jail.d" / f2b.NAME


def test_nothing_trusted_writes_nothing_and_runs_nothing(etc, fake):
    assert f2b.apply((), directory=etc) is False
    assert not own(etc).exists() and fake.calls == []


def test_each_jail_keeps_its_own_and_gains_the_trusted(etc, fake):
    assert f2b.apply((IP, "2001:db8::/48"), directory=etc) is True
    text = own(etc).read_text()
    assert f"[sshd]\nignoreip = 127.0.0.1/8 {IP} 2001:db8::/48\n" in text
    assert f"[web]\nignoreip = {IP} 2001:db8::/48\n" in text
    assert f2b.listed(etc) == [IP, "2001:db8::/48"] and fake.reloads() == 1
    assert f2b.apply((IP, "2001:db8::/48"), directory=etc) is False and fake.reloads() == 1


def test_a_change_to_the_operators_own_is_followed(etc, fake):
    """Our file repeats theirs, so it must be left out of what is read as theirs."""
    f2b.apply((IP,), directory=etc)
    fake.jails["sshd"] = ["198.51.100.4"]
    assert f2b.apply((IP,), directory=etc) is True
    assert f"ignoreip = 198.51.100.4 {IP}\n" in own(etc).read_text()
    assert "127.0.0.1" not in own(etc).read_text()


def test_a_loss_is_refused_and_nothing_goes_live(etc, fake):
    f2b.apply((IP,), directory=etc)
    before = own(etc).read_text()
    fake.reads_ours = False   # something read after ours wins
    with pytest.raises(f2b.Fail2banError, match="jail sshd would not exempt .*198.51.100.9.*nothing was changed"):
        f2b.apply((IP, "198.51.100.9"), directory=etc)
    assert own(etc).read_text() == before and fake.reloads() == 1


def test_a_configuration_fail2ban_cannot_read_changes_nothing(etc, fake):
    fake.fail, fake.up = {"-d"}, False
    with pytest.raises(f2b.Fail2banError, match="no socket"):
        f2b.apply((IP,), directory=etc)
    assert not own(etc).exists()


def test_no_copy_is_left_behind(etc, fake):
    f2b.apply((IP,), directory=etc)
    fake.fail = {"-d"}
    with pytest.raises(f2b.Fail2banError):
        f2b.apply((), directory=etc) and f2b.apply((IP,), directory=etc)
    assert [p.name for p in etc.parent.iterdir()] == ["fail2ban"]


def test_a_copy_an_interrupted_run_left_is_removed(etc, fake):
    left = etc.parent / f"{f2b._SCRATCH}abc"
    (left / "jail.d").mkdir(parents=True)
    f2b.apply((), directory=etc)
    assert not left.exists()


def test_default_covers_a_jail_enabled_later_and_the_probe_stays_out(etc, fake):
    f2b.apply((IP,), directory=etc)
    text = own(etc).read_text()
    assert f"[DEFAULT]\nignoreip = 192.0.2.9 {IP}\n" in text and "probe" not in text
    assert [p.name for p in (etc / "jail.d").iterdir()] == [f2b.NAME]


def test_our_file_is_read_after_boxmunges_and_the_operators():
    assert sorted([f2b.NAME, "boxmunge-sshd.local", "mine.local"])[-1] == f2b.NAME


def test_removing_the_last_address_removes_the_file(etc, fake):
    f2b.apply((IP,), directory=etc)
    assert f2b.apply((), directory=etc) is True
    assert not own(etc).exists() and fake.reloads() == 2


def test_a_failed_reload_puts_the_file_back_so_the_next_run_retries(etc, fake):
    fake.fail = {"reload"}
    for _ in range(2):
        with pytest.raises(f2b.Fail2banError, match="no socket"):
            f2b.apply((IP,), directory=etc)
        assert not own(etc).exists()


def test_a_stopped_fail2ban_gets_the_file_and_no_reload(etc, fake):
    fake.up = False
    assert f2b.apply((IP,), directory=etc) is True
    assert own(etc).exists() and f2b.lift(IP) == 0 and fake.reloads() == 0


def test_missing_fail2ban_is_an_error_only_with_something_to_trust(tmp_path):
    assert f2b.apply((), directory=tmp_path) is False
    with pytest.raises(f2b.Fail2banError, match="not installed"):
        f2b.apply((IP,), directory=tmp_path)


def test_lift_counts_and_refuses_odd_output(fake, monkeypatch):
    assert f2b.lift(IP) == 1
    assert fake.calls[-1] == ["fail2ban-client", "unban", IP]
    monkeypatch.setattr(f2b, "_client", lambda *a: "what")
    with pytest.raises(f2b.Fail2banError, match="unrecognised"):
        f2b.lift(IP)
