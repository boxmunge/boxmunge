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


def _box(monkeypatch, tmp_path, user=GOOD, groups=(OWN_GROUP,), others=(), subuid="", subgid=""):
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
    _box(monkeypatch, tmp_path, subuid="deploy:200000:65536\n")
    assert ba.account_problem() is None and ba.step_ids_problem() is None
    assert ba.worker_ids() == (990, 991)  # its gid, not its uid twice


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
    (dict(subuid="boxmunge-build:300000:65536\n"), "subordinate ids in /etc/subuid"),
    (dict(subgid="991:300000:65536\n"), "subordinate ids in /etc/subgid"),
])
def test_an_unusable_account_is_named_and_fails_the_build(monkeypatch, tmp_path, change, says) -> None:
    _box(monkeypatch, tmp_path, **change)
    assert says in (ba.account_problem() or "")
    with pytest.raises(DockerError, match="Cannot start a build worker"):
        ba.worker_ids()


@pytest.mark.parametrize("subuid, warns", [
    ("deploy:100000:65536\n", True), ("x:165535:10\n", True), ("x:99000:1001\n", True),
    ("x:165536:65536\n", False), ("x:34464:65536\n", False), ("boxmunge-remap:1048576:65536\n", False),
])
def test_another_accounts_ids_over_the_build_steps_are_named(monkeypatch, tmp_path, subuid, warns) -> None:
    _box(monkeypatch, tmp_path, subuid=subuid)
    assert (ba.step_ids_problem() is not None) is warns
