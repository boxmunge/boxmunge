# SPDX-License-Identifier: Apache-2.0
"""build_account: the boxmunge-build account the build workers run as is
usable only as a system account of its own, and a build fails naming the fix
otherwise. The user and group databases and /etc are faked."""
from __future__ import annotations

from types import SimpleNamespace as NS

import pytest

from boxmunge import build_account as ba
from boxmunge.docker_run import DockerError

GOOD = NS(pw_name="boxmunge-build", pw_uid=990, pw_gid=991, pw_shell="/usr/sbin/nologin")
OWN_GROUP = NS(gr_name="boxmunge-build", gr_gid=991, gr_mem=[])


BLOCK = "boxmunge-build:1048576:65536\n"


def _box(monkeypatch, tmp_path, user=GOOD, groups=(OWN_GROUP,), others=(), subuid=BLOCK, subgid=BLOCK):
    users = ([user] if user else []) + list(others)
    def getpwnam(name):
        for u in users:
            if u.pw_name == name:
                return u
        raise KeyError(name)
    def getgrnam(name):
        for g in groups:
            if g.gr_name == name:
                return g
        raise KeyError(name)
    monkeypatch.setattr(ba, "pwd", NS(getpwnam=getpwnam, getpwall=lambda: users))
    monkeypatch.setattr(ba, "grp", NS(getgrnam=getgrnam, getgrall=lambda: list(groups)))
    (tmp_path / "subuid").write_text(subuid)
    (tmp_path / "subgid").write_text(subgid)
    monkeypatch.setattr(ba, "_ETC", tmp_path)


def test_a_system_account_of_its_own_is_usable(monkeypatch, tmp_path) -> None:
    # The first login account's usual range is no longer the build steps'.
    _box(monkeypatch, tmp_path, subuid="debian:100000:65536\n" + BLOCK, subgid="990:1048576:65536\n")
    assert ba.account_problem() is None and ba.step_ids_problem(1048576) is None
    assert ba.worker_ids() == (990, 991, 1048576)  # its gid, not its uid twice


@pytest.mark.parametrize("change, says", [
    (dict(user=None), "does not exist"),
    (dict(groups=()), "no group of that name"),
    (dict(user=NS(**{**GOOD.__dict__, "pw_gid": 100})), "usermod -g boxmunge-build"),
    (dict(user=NS(**{**GOOD.__dict__, "pw_uid": 1})), "from 2 to 65534"),
    (dict(user=NS(**{**GOOD.__dict__, "pw_uid": 0})), "from 2 to 65534"),
    (dict(user=NS(**{**GOOD.__dict__, "pw_uid": 70000})), "from 2 to 65534"),
    (dict(user=NS(**{**GOOD.__dict__, "pw_gid": 0}), groups=(NS(gr_name="boxmunge-build", gr_gid=0, gr_mem=[]),)),
     "from 2 to 65534"),
    (dict(others=(NS(pw_name="app", pw_uid=990, pw_gid=5, pw_shell="/bin/sh"),)), "shares uid 990 with app"),
    (dict(groups=(OWN_GROUP, NS(gr_name="docker", gr_gid=991, gr_mem=[]))), "shares gid 991 with docker"),
    (dict(groups=(OWN_GROUP, NS(gr_name="docker", gr_gid=998, gr_mem=["boxmunge-build"]))),
     "also in group(s) docker"),
    (dict(user=NS(**{**GOOD.__dict__, "pw_shell": "/bin/bash"})), "login shell /bin/bash"),
    (dict(subuid="", subgid=""), "no build-step ids reserved"),
    (dict(subgid=""), "other than one aligned block"),
    (dict(subgid="boxmunge-build:1114112:65536\n"), "other than one aligned block"),
    (dict(subuid=BLOCK + "boxmunge-build:1114112:65536\n"), "other than one aligned block"),
    (dict(subuid="boxmunge-build:100000:65536\n", subgid="boxmunge-build:100000:65536\n"),
     "other than one aligned block"),
    (dict(subuid="boxmunge-build:1048576:1000\n", subgid="boxmunge-build:1048576:1000\n"),
     "other than one aligned block"),
    (dict(subuid="boxmunge-build:1048577:65536\n", subgid="boxmunge-build:1048577:65536\n"),
     "other than one aligned block"),
    (dict(subuid="boxmunge-build:4294967296:65536\n", subgid="boxmunge-build:4294967296:65536\n"),
     "other than one aligned block"),
    # The gid field names a user too: 991 is not the account (L3).
    (dict(subgid="991:1048576:65536\n"), "other than one aligned block"),
    (dict(subuid="not a line\n"), "is not 'name:start:count'"),
])
def test_an_unusable_account_is_named_and_fails_the_build(monkeypatch, tmp_path, change, says) -> None:
    _box(monkeypatch, tmp_path, **change)
    assert says in (ba.account_problem() or "")
    with pytest.raises(DockerError, match="Cannot start a build worker"):
        ba.worker_ids()


@pytest.mark.parametrize("subuid, others, warns", [
    ("deploy:1040000:10000\n", (), True),
    ("x:1114111:10\n", (), True),
    ("debian:100000:65536\n", (), False),
    ("x:1114112:65536\n", (), False),
    ("", (NS(pw_name="odd", pw_uid=1050000, pw_gid=5, pw_shell="/bin/sh"),), True),
])
def test_another_account_in_the_build_steps_block_is_named(monkeypatch, tmp_path, subuid, others,
                                                           warns) -> None:
    _box(monkeypatch, tmp_path, subuid=BLOCK + subuid, others=others)
    assert (ba.step_ids_problem(1048576) is not None) is warns


def test_a_block_is_reserved_only_where_nothing_else_is(monkeypatch, tmp_path) -> None:
    # The box's remap range, a login account's range, and a host id in the next block.
    _box(monkeypatch, tmp_path, subuid="boxmunge-remap:1048576:65536\ndebian:100000:65536\n",
         subgid="boxmunge-remap:1048576:65536\n",
         others=(NS(pw_name="odd", pw_uid=1114200, pw_gid=5, pw_shell="/bin/sh"),))
    assert ba.block_to_reserve() == 1179648
    _box(monkeypatch, tmp_path)
    assert ba.block_to_reserve() is None  # it holds one: account_problem judges it


def test_the_bootstrap_entry_prints_the_block_or_nothing(monkeypatch, tmp_path, capsys) -> None:
    _box(monkeypatch, tmp_path, subuid="", subgid="")
    assert ba._main(["--block-to-reserve"]) == 0 and capsys.readouterr().out == "1048576\n"
    assert ba._main([]) == 1 and "no build-step ids reserved" in capsys.readouterr().err
    _box(monkeypatch, tmp_path)
    assert ba._main(["--block-to-reserve"]) == 0 and capsys.readouterr().out == ""
    assert ba._main([]) == 0
