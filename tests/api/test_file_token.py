# SPDX-License-Identifier: Apache-2.0
"""Access documents are reused only while their files are unchanged."""
import os

import pytest

from boxmunge.api import file_token
from boxmunge.api.file_token import ACCESS, FileMemo
from boxmunge.plugin_access import BoxConsent
from tests.api.test_plugin_access_enforcement import installed, request  # noqa: F401


@pytest.fixture(autouse=True)
def settled(monkeypatch):
    """Files these tests write are seconds old as far as the racy rule knows."""
    real = file_token._now_ns
    monkeypatch.setattr(file_token, "_now_ns", lambda: real() + 10 * file_token.RACY_NS)


def test_a_just_changed_input_is_never_kept(memo, monkeypatch):
    m, path, loads, load = memo
    monkeypatch.setattr(file_token, "_now_ns", lambda: os.lstat(path).st_mtime_ns + 1)
    m.get("k", [path], load)
    m.get("k", [path], load)
    assert len(loads) == 2
    monkeypatch.setattr(file_token, "_now_ns", lambda: os.lstat(path).st_ctime_ns + file_token.RACY_NS + 1)
    m.get("k", [path], load)
    m.get("k", [path], load)
    assert len(loads) == 3


@pytest.fixture
def memo(tmp_path):
    path = tmp_path / "doc.yml"
    path.write_text("a: 1\n")
    loads = []

    def load():
        loads.append(path.read_text())
        return path.read_text()
    return FileMemo(), path, loads, load


def test_unchanged_files_reuse_the_last_load(memo):
    m, path, loads, load = memo
    assert m.get("k", [path.parent, path], load) == m.get("k", [path.parent, path], load) == "a: 1\n"
    assert len(loads) == 1


@pytest.mark.parametrize("change", ["rewrite", "replace", "chmod", "remove"])
def test_any_change_to_an_input_reloads(memo, change):
    m, path, loads, load = memo
    m.get("k", [path], load)
    if change == "rewrite":
        path.write_text("a: 2\n")
    elif change == "replace":
        other = path.with_suffix(".new")
        other.write_text("a: 1\n")
        os.replace(other, path)
    elif change == "chmod":
        path.chmod(0o600)
    else:
        path.unlink()
        path.write_text("a: 1\n")
    m.get("k", [path], load)
    assert len(loads) == 2


def test_an_unreadable_token_always_reloads(memo, monkeypatch):
    m, path, loads, load = memo
    monkeypatch.setattr(file_token, "path_token", lambda p: None)
    m.get("k", [path], load)
    m.get("k", [path], load)
    assert len(loads) == 2


def test_errors_are_never_kept(memo):
    m, path, loads, _ = memo
    calls = []

    def failing():
        calls.append(1)
        raise ValueError("unreadable")
    for _ in range(2):
        with pytest.raises(ValueError):
            m.get("k", [path], failing)
    assert len(calls) == 2


def test_keys_never_share(memo):
    m, path, loads, load = memo
    m.get(("a", 1), [path], load)
    m.get(("b", 1), [path], load)
    assert len(loads) == 2


def test_a_revoked_consent_refuses_the_next_read_immediately(installed, paths):  # noqa: F811
    app, calls, _ = installed
    BoxConsent.add(paths, 'shop', 'dashboard', 'observe', 'root')
    params = {'project': 'shop', 'name': 'summary'}
    assert request(app, 'app.data', params)[0] == 200
    before = ACCESS.loads
    assert request(app, 'app.data', params)[0] == 200
    assert ACCESS.loads == before                    # nothing changed: nothing re-read
    access = paths.config / 'plugin-access.yml'
    access.write_text('version: 1\nentries: {}\n')   # revoke, with no time passing
    access.chmod(0o644)
    status, result = request(app, 'app.data', params)
    assert status == 403, result


def test_a_swapped_plugins_file_is_picked_up_at_once(installed, paths):  # noqa: F811
    import yaml
    app, calls, registration = installed
    assert request(app, 'status.get', {})[0] == 200
    swapped = paths.config / 'plugins.yml.new'
    registration['plugins']['dashboard']['phase'] = 'removing'
    swapped.write_text(yaml.safe_dump(registration))
    swapped.chmod(0o644)
    os.replace(swapped, paths.config / 'plugins.yml')
    status, result = request(app, 'status.get', {})
    assert status == 403 and 'not active' in result['error']['message'], result
