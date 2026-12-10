# SPDX-License-Identifier: Apache-2.0
"""The installed frontend serves only as a plugin's mapped host UID, with
that GID and no supplementary groups."""
import os

import pytest

from boxmunge.api import apid

UID = 16 * 65536 + 62000


@pytest.fixture
def activated(monkeypatch):
    monkeypatch.setenv("LISTEN_PID", str(os.getpid()))
    monkeypatch.setenv("LISTEN_FDS", "1")
    served = []
    monkeypatch.setattr(apid, "_serve", lambda *a, **kw: served.append(a))
    return served


def _as(monkeypatch, uid, gid, groups):
    for name, value in (("getuid", uid), ("geteuid", uid), ("getgid", gid), ("getegid", gid)):
        monkeypatch.setattr(apid.os, name, lambda value=value: value)
    monkeypatch.setattr(apid.os, "getgroups", lambda: list(groups))


@pytest.mark.parametrize("uid", [0, 62000, 65536 + 61999, 65536 + 62128, 2 * 65536 + 1000])
def test_a_uid_outside_the_plugin_range_is_refused(activated, monkeypatch, capsys, uid):
    _as(monkeypatch, uid, uid, [])
    with pytest.raises(SystemExit) as exc:
        apid.main(["--installed-uid", str(uid)])
    assert exc.value.code == 2 and "is not a plugin's mapped host UID" in capsys.readouterr().err
    assert activated == []


@pytest.mark.parametrize("ids", [(UID + 1, UID, []), (UID, 0, []), (UID, UID, [0]), (UID, UID, [UID])])
def test_wrong_ids_or_any_supplementary_group_are_refused(activated, monkeypatch, capsys, ids):
    _as(monkeypatch, *ids)
    with pytest.raises(SystemExit) as exc:
        apid.main(["--installed-uid", str(UID)])
    assert exc.value.code == 2 and "no supplementary groups" in capsys.readouterr().err
    assert activated == []


@pytest.mark.parametrize("uid", [UID, 16 * 65536 + 62127, 65536 + 62000])  # both ends of the range
def test_the_plugin_identity_serves(activated, monkeypatch, uid):
    _as(monkeypatch, uid, uid, [])
    monkeypatch.setattr("boxmunge.api.frontend.Client", lambda: object())
    apid.main(["--installed-uid", str(uid)])
    assert len(activated) == 1
