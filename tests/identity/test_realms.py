# SPDX-License-Identifier: Apache-2.0
"""realms.json: shape, permissions, atomic writes and refusals that name reconcile."""
import json
import os

import pytest

from boxmunge.identity import realms
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError


@pytest.fixture
def paths(tmp_path):
    p = BoxPaths(tmp_path)
    p.config.mkdir(parents=True)
    return p


def _sample() -> dict:
    data = realms.empty()
    entry = realms.new_entry("rlm_01jf00000000000000000000aa", "auth.example.com", 3)
    entry["members"]["shop"] = realms.new_member("cl_01jf00000000000000000000aa", None)
    data["realms"]["shop"] = entry
    return data


def test_round_trip_and_mode(paths):
    realms.save(paths, _sample())
    assert realms.load(paths) == _sample()
    st = os.stat(realms.realms_path(paths))
    assert st.st_mode & 0o777 == 0o600
    assert os.stat(realms.identity_dir(paths)).st_mode & 0o777 == 0o700
    assert [n for n in os.listdir(realms.identity_dir(paths)) if n.startswith(".")] == []


def test_missing_file_is_none(paths):
    assert realms.load(paths) is None


@pytest.mark.parametrize("body", [b"{", b'{"schema_version": 2, "realms": {}}',
                                  b'{"schema_version": 1, "realms": {"x": {}}}', b"[]"])
def test_truncated_or_unknown_shape_refuses_naming_reconcile(paths, body):
    realms.save(paths, _sample())
    realms.realms_path(paths).write_bytes(body)
    with pytest.raises(realms.RealmsFileError, match="identity reconcile"):
        realms.load(paths)


def test_wrong_mode_refused(paths):
    realms.save(paths, _sample())
    os.chmod(realms.realms_path(paths), 0o644)
    with pytest.raises(realms.RealmsFileError, match="0600"):
        realms.load(paths)


def test_symlink_refused(paths, tmp_path):
    realms.identity_dir(paths).mkdir(mode=0o700)
    target = tmp_path / "elsewhere.json"
    target.write_text(json.dumps(_sample()))
    os.symlink(target, realms.realms_path(paths))
    with pytest.raises(realms.RealmsFileError):
        realms.load(paths)


def test_save_refuses_bad_shape(paths):
    with pytest.raises(ValueError):
        realms.save(paths, {"schema_version": 1})


def test_auth_hosts(paths):
    realms.save(paths, _sample())
    assert realms.auth_hosts(paths) == {"auth.example.com": "shop"}


def test_auth_hosts_unreadable_is_state_error(paths):
    realms.save(paths, _sample())
    realms.realms_path(paths).write_bytes(b"{")
    with pytest.raises(StateError):
        realms.auth_hosts(paths)


def test_realm_of_refuses_double_membership(paths):
    data = _sample()
    other = realms.new_entry("rlm_01jf00000000000000000000bb", "auth.example.com", 1)
    other["members"]["shop"] = realms.new_member(None, None)
    data["realms"]["other"] = other
    with pytest.raises(realms.RealmsFileError, match="several realms"):
        realms.realm_of(data, "shop")
